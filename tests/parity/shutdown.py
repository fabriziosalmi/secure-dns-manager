#!/usr/bin/env python3
"""Verify the full container drains an accepted DNS/TCP connection on SIGTERM."""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import time


compose_file = os.environ["RDNS_PARITY_COMPOSE_FILE"]
project = os.environ["RDNS_PARITY_PROJECT"]
dns_port = int(os.environ["RDNS_PARITY_DNS_PORT"])
compose = [
    "docker",
    "compose",
    "--project-name",
    project,
    "--env-file",
    os.environ["RDNS_PARITY_ENV_FILE"],
    "-f",
    compose_file,
]


def receive_exact(stream: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        part = stream.recv(length - len(chunks))
        if not part:
            raise RuntimeError("DNS/TCP peer closed before sending the full response")
        chunks.extend(part)
    return bytes(chunks)


print(
    "Prediction: after a successful DNS/TCP response, closing the held peer "
    "after SIGTERM lets the process exit in under 2 s; hard bound 11.5 s."
)

deadline = time.monotonic() + 10
client = None
while time.monotonic() < deadline:
    try:
        client = socket.create_connection(("127.0.0.1", dns_port), timeout=1)
        break
    except OSError:
        time.sleep(0.1)
if client is None:
    raise RuntimeError("could not connect to the published DNS/TCP listener")

with client:
    client.settimeout(3)
    # A minimal DNS query with QDCOUNT=0 is malformed and receives FORMERR
    # without depending on external DNS or fixture-zone contents.
    query = struct.pack("!HHHHHH", 0x5347, 0x0100, 0, 0, 0, 0)
    client.sendall(struct.pack("!H", len(query)) + query)
    response_len = struct.unpack("!H", receive_exact(client, 2))[0]
    response = receive_exact(client, response_len)
    if len(response) < 12 or response[:2] != query[:2] or not response[2] & 0x80:
        raise RuntimeError("DNS/TCP probe did not receive a valid DNS response")

    container_id = subprocess.check_output(
        compose + ["ps", "-q", "rdns"], text=True
    ).strip()
    if not container_id:
        raise RuntimeError("Compose did not return the running rDNS container id")

    # Start the Docker wait before signaling so container shutdown latency is
    # not inflated by starting a second Docker Compose process after SIGTERM.
    waiter = subprocess.Popen(
        ["docker", "wait", container_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.05)
    signal_started = time.monotonic()
    subprocess.run(
        ["docker", "kill", "--signal=SIGTERM", container_id],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    signal_returned = time.monotonic()
    # The DNS request has completed; the accepted keep-alive connection is
    # still open so shutdown must drain its connection task after this close.

wait_stdout, wait_stderr = waiter.communicate(timeout=12)
if waiter.returncode != 0:
    raise RuntimeError(f"docker wait failed: {wait_stderr.strip()}")
try:
    exit_status = int(wait_stdout.strip())
except ValueError as error:
    raise RuntimeError(f"docker wait returned an invalid exit status: {wait_stdout!r}") from error
if exit_status != 0:
    raise RuntimeError(f"rDNS exited with status {exit_status} during graceful shutdown")
elapsed = time.monotonic() - signal_returned
wall_elapsed = time.monotonic() - signal_started
if wall_elapsed > 11.5:
    raise RuntimeError(f"rDNS container exceeded 11.5 s shutdown bound: {wall_elapsed:.3f} s")
logs = subprocess.check_output(compose + ["logs", "--no-color", "rdns"], text=True)
if "Shutting down" not in logs:
    raise RuntimeError("rDNS logs do not confirm that SIGTERM reached graceful shutdown")
if "did not drain before shutdown deadline" in logs:
    raise RuntimeError("rDNS needed the shutdown timeout fallback instead of draining")

print(
    "PASS: SIGTERM drained the accepted DNS/TCP connection; "
    f"container exit after docker kill returned={elapsed:.3f} s, "
    f"total SIGTERM-to-exit wall time={wall_elapsed:.3f} s"
)
