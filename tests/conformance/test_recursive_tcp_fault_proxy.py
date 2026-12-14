import asyncio
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch


PROXY_PATH = Path(__file__).with_name("recursive-tcp-fault-proxy.py")
SPEC = importlib.util.spec_from_file_location("recursive_tcp_fault_proxy", PROXY_PATH)
assert SPEC is not None and SPEC.loader is not None
PROXY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROXY)


class FaultPlanParsingTests(unittest.TestCase):
    def test_fault_qname_extractor_reads_only_the_question_section(self):
        question = b"\x07Large-A\x07Forward\x04Test\0" + b"\x00\x10\x00\x01"
        message = b"\x12\x34\x01\x00\x00\x01\0\0\0\0\0\0" + question
        frame = len(message).to_bytes(2, "big") + message
        self.assertEqual(PROXY.query_qname(frame), "large-a.forward.test.")

    def test_fault_qname_extractor_rejects_malformed_question(self):
        self.assertIsNone(PROXY.query_qname(b"\0\x0c" + bytes(12)))
        self.assertIsNone(PROXY.query_qname(b"\0\x10" + bytes(12) + b"\xc0\x0c\0\1\0\1"))

    def test_legacy_plan_uses_default_action(self):
        self.assertEqual(
            PROXY.parse_fault_plan("request:7,response:257", "rst"),
            [("request", 7, "rst"), ("response", 257, "rst")],
        )

    def test_plan_can_mix_reset_and_orderly_close(self):
        self.assertEqual(
            PROXY.parse_fault_plan("request:7:rst,response:257:eof", "rst"),
            [("request", 7, "rst"), ("response", 257, "eof")],
        )

    def test_fault_qname_patterns_are_ordered_case_insensitive_and_count_checked(self):
        self.assertEqual(
            PROXY.parse_fault_qname_patterns("Large-A.Test.,large-b.test.", 2),
            ["large-a.test.", "large-b.test."],
        )
        for value, count in (("large-a.test.", 2), ("large-a.test.,", 2), ("", 1)):
            with self.subTest(value=value, count=count), self.assertRaises(ValueError):
                PROXY.parse_fault_qname_patterns(value, count)

    def test_per_fault_action_overrides_default_without_reordering(self):
        self.assertEqual(
            PROXY.parse_fault_plan("response:257:eof,request:7", "rst"),
            [("response", 257, "eof"), ("request", 7, "rst")],
        )

    def test_malformed_direction_offset_and_action_are_rejected(self):
        for plan in (
            "request",
            "request:nope",
            "other:7",
            "request:-1",
            "request:65537",
            "request:7:fin",
            "request:7:rst:extra",
        ):
            with self.subTest(plan=plan), self.assertRaises(ValueError):
                PROXY.parse_fault_plan(plan, "rst")

    def test_empty_plan_and_invalid_default_action_are_rejected(self):
        with self.assertRaises(ValueError):
            PROXY.parse_fault_plan("", "rst")
        with self.assertRaises(ValueError):
            PROXY.parse_fault_plan("request:7", "invalid")


class FaultDelayTests(unittest.IsolatedAsyncioTestCase):
    async def assert_delayed_fault_on_socket(self, direction):
        loop = asyncio.get_running_loop()
        response = b"\x00\x12" + bytes(range(18))
        observed_delay = []

        async def upstream_handler(reader, writer):
            try:
                if direction == "request":
                    partial = await reader.readexactly(12)
                    self.assertEqual(len(partial), 12)
                    started = loop.time()
                    await reader.read()
                    observed_delay.append(loop.time() - started)
                else:
                    await PROXY.read_frame(reader)
                    writer.write(response)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        upstream = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
        upstream_port = upstream.sockets[0].getsockname()[1]
        proxy = PROXY.FaultProxy(
            ("127.0.0.1", upstream_port),
            [(direction, 12, "eof")],
            fault_delay_ms=100,
        )
        listener = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
        proxy_port = listener.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            writer.write(response)
            await writer.drain()
            if direction == "response":
                self.assertEqual(await reader.readexactly(12), response[:12])
                started = loop.time()
                self.assertEqual(await asyncio.wait_for(reader.read(), timeout=1), b"")
                observed_delay.append(loop.time() - started)
            else:
                self.assertEqual(await asyncio.wait_for(reader.read(), timeout=1), b"")
                for _ in range(20):
                    if observed_delay:
                        break
                    await asyncio.sleep(0.005)
            writer.close()
            await writer.wait_closed()
        finally:
            listener.close()
            upstream.close()
            await listener.wait_closed()
            await upstream.wait_closed()

        self.assertEqual(len(observed_delay), 1)
        self.assertGreaterEqual(observed_delay[0], 0.08)

    async def test_partial_request_and_response_remain_open_until_delay(self):
        await self.assert_delayed_fault_on_socket("request")
        await self.assert_delayed_fault_on_socket("response")

    async def test_delay_holds_truncated_stream_before_close(self):
        proxy = PROXY.FaultProxy(("127.0.0.1", 5300), [], fault_delay_ms=12)
        with patch.object(PROXY.asyncio, "sleep", new_callable=AsyncMock) as sleep:
            await proxy.wait_before_fault_close()
        sleep.assert_awaited_once_with(0.012)

    async def test_zero_delay_does_not_sleep(self):
        proxy = PROXY.FaultProxy(("127.0.0.1", 5300), [])
        with patch.object(PROXY.asyncio, "sleep", new_callable=AsyncMock) as sleep:
            await proxy.wait_before_fault_close()
        sleep.assert_not_awaited()


class SequentialFaultQnameIntegrationTests(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def query_frame(qname, message_id):
        labels = qname.rstrip(".").split(".")
        wire_name = b"".join(
            bytes([len(label)]) + label.encode("ascii") for label in labels
        ) + b"\0"
        message = (
            message_id.to_bytes(2, "big")
            + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + wire_name
            + b"\x00\x01\x00\x01"
        )
        return len(message).to_bytes(2, "big") + message

    @patch("builtins.print")
    async def test_nonmatching_pipelined_qname_does_not_block_out_of_order_targets(
        self, log
    ):
        async def upstream_handler(reader, writer):
            try:
                frame = await PROXY.read_frame(reader)
                response = bytearray(frame)
                response[4] |= 0x80
                writer.write(response)
                await writer.drain()
            except asyncio.IncompleteReadError:
                pass
            except ConnectionResetError:
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        upstream = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
        upstream_port = upstream.sockets[0].getsockname()[1]
        proxy = PROXY.FaultProxy(
            ("127.0.0.1", upstream_port),
            [("request", 12, "eof"), ("response", 12, "rst")],
            fault_qname_patterns=["large-a.test.", "large-b.test."],
        )
        listener = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
        proxy_port = listener.sockets[0].getsockname()[1]

        async def open_query(qname, message_id):
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            writer.write(self.query_frame(qname, message_id))
            await writer.drain()
            return reader, writer

        async def read_closed(reader):
            try:
                return await reader.read()
            except ConnectionResetError:
                return b""

        async def close_writer(writer):
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionResetError:
                pass

        try:
            reader, writer = await open_query("large-c.test.", 1)
            clean = await asyncio.wait_for(PROXY.read_frame(reader), timeout=1)
            self.assertEqual(PROXY.query_qname(clean), "large-c.test.")
            writer.write(self.query_frame("large-b.test.", 2))
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(read_closed(reader), timeout=1), b"")
            await close_writer(writer)

            reader, writer = await open_query("large-a.test.", 3)
            self.assertEqual(await asyncio.wait_for(read_closed(reader), timeout=1), b"")
            await close_writer(writer)

            reader, writer = await open_query("large-c.test.", 4)
            recovered = await asyncio.wait_for(PROXY.read_frame(reader), timeout=1)
            self.assertEqual(PROXY.query_qname(recovered), "large-c.test.")
            await close_writer(writer)
            self.assertEqual(proxy.fault_index, 2)
            self.assertEqual(proxy.faults_injected, 2)
            self.assertTrue(proxy.recovered)
            injected = [
                call.args[0]
                for call in log.call_args_list
                if call.args and str(call.args[0]).startswith("INJECTED ")
            ]
            self.assertEqual(len(injected), 2)
            self.assertIn(
                "INJECTED direction=response cut=12 action=rst ", injected[0]
            )
            self.assertIn("qname=large-b.test.", injected[0])
            self.assertIn("INJECTED direction=request cut=12 action=eof ", injected[1])
            self.assertIn("qname=large-a.test.", injected[1])
        finally:
            listener.close()
            upstream.close()
            await listener.wait_closed()
            await upstream.wait_closed()


class SequentialFaultReservationTests(unittest.TestCase):
    def test_concurrent_handlers_reserve_distinct_fault_actions(self):
        proxy = PROXY.FaultProxy(
            ("127.0.0.1", 5300),
            [("response", 2, "eof"), ("response", 2, "rst")],
            fault_delay_ms=750,
        )

        reservations = [proxy.reserve_fault(), proxy.reserve_fault(), proxy.reserve_fault()]

        self.assertEqual(
            reservations,
            [("response", 2, "eof"), ("response", 2, "rst"), None],
        )
        self.assertEqual(proxy.fault_index, 2)
        self.assertEqual(proxy.faults_injected, 0)

    def test_fault_entries_are_reserved_by_their_qname_even_out_of_plan_order(self):
        proxy = PROXY.FaultProxy(
            ("127.0.0.1", 5300),
            [("request", 12, "eof"), ("response", 32, "rst")],
            fault_qname_patterns=PROXY.parse_fault_qname_patterns(
                "large-a.test.,large-b.test.", 2
            ),
        )

        self.assertEqual(proxy.reserve_fault("large-b.test."), ("response", 32, "rst"))
        self.assertEqual(proxy.fault_index, 1)
        self.assertEqual(proxy.reserve_fault("LARGE-A.TEST."), ("request", 12, "eof"))
        self.assertIsNone(proxy.reserve_fault("large-b.test."))
        self.assertEqual(proxy.fault_index, 2)


class SimultaneousFaultBarrierTests(unittest.IsolatedAsyncioTestCase):
    async def test_faults_are_not_released_until_every_response_is_ready(self):
        plans = [("response", 7, "rst"), ("response", 257, "eof")]
        barrier = PROXY.SimultaneousFaultBarrier(plans)
        first = asyncio.create_task(barrier.rendezvous())
        await asyncio.sleep(0)
        self.assertFalse(first.done())
        second = asyncio.create_task(barrier.rendezvous())
        self.assertEqual(await asyncio.gather(first, second), plans)

    async def test_no_fault_is_reserved_after_batch_is_full(self):
        barrier = PROXY.SimultaneousFaultBarrier(
            [("response", 7, "rst"), ("response", 257, "rst")]
        )
        tasks = [asyncio.create_task(barrier.rendezvous()) for _ in range(3)]
        values = await asyncio.gather(*tasks)
        self.assertEqual(sum(value is not None for value in values), 2)
        self.assertEqual(sum(value is None for value in values), 1)

    def test_simultaneous_batch_requires_at_least_two_faults(self):
        with self.assertRaises(ValueError):
            PROXY.SimultaneousFaultBarrier([("response", 7, "rst")])

    async def test_simultaneous_mixed_direction_batch_is_supported(self):
        barrier = PROXY.SimultaneousFaultBarrier(
            [("request", 7, "rst"), ("response", 257, "eof")]
        )
        request_fault = barrier.reserve()
        response_fault = barrier.reserve()
        self.assertEqual(request_fault, ("request", 7, "rst"))
        self.assertEqual(response_fault, ("response", 257, "eof"))
        request_ready = asyncio.create_task(barrier.await_ready(request_fault))
        await asyncio.sleep(0)
        self.assertFalse(request_ready.done())
        await barrier.await_ready(response_fault)
        await request_ready


if __name__ == "__main__":
    unittest.main()
