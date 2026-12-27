---
description: "Run rdns next to Active Directory: forward the AD zones to the domain controllers or hold a read-only copy, with reverse zones and SRV records."
---

# Active Directory

Keep the Active Directory (AD) zones on the domain controllers (DCs) and let `rdns` answer clients for everything else. `rdns` cannot replace AD-integrated DNS: it has no GSS-TSIG, which secure dynamic updates from Windows need.

There are two ways to make the AD names resolve through `rdns`.

| | Forward zone | Secondary zone |
| --- | --- | --- |
| Where the data is | Only on the DCs | A read-only copy in `rdns` |
| All DCs unreachable | Cached answers only | Answers until the SOA expire time |
| Changes visible | When the cached TTL ends | At the next SOA refresh, or on NOTIFY |
| Work on the DCs | None | Allow zone transfers |
| `server.mode` | `resolver` or `both` | `both` |

Start with a forward zone. Use a secondary zone when clients must keep resolving AD names while the DCs are unreachable.

The examples use the domain `corp.local`, the network `10.0.0.0/24`, DCs at `10.0.0.10` and `10.0.0.11`, and `rdns` at `10.0.0.53`.

In both cases, let the clients recurse. By default only the host itself may:

```toml
[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "10.0.0.0/24"]
```

## Forward the zones

```toml
[[resolver.forward_zones]]
name = "corp.local"
forwarders = ["10.0.0.10", "10.0.0.11"]
dnssec = false

[[resolver.forward_zones]]
name = "0.0.10.in-addr.arpa"
forwarders = ["10.0.0.10", "10.0.0.11"]
dnssec = false
```

- The first entry covers every name below `corp.local`, including the SRV records under `_msdcs.corp.local`.
- Add one entry for each reverse zone the DCs hold.
- `dnssec = false` turns validation off for that zone only. Without it, an unsigned AD zone usually answers `SERVFAIL`; see [Forward a private zone](/use-cases#forward-a-private-zone-to-its-own-servers) for the reason and the risk.
- With PostgreSQL and the management API, the **Forward zones** page of the web UI does the same without a restart; see [Forward zones](/api#forward-zones-mgmt-018).

## Or hold a read-only copy

```toml
[server]
mode = "both"

[[authoritative.secondary_zones]]
zone = "corp.local"
primaries = ["10.0.0.10:53", "10.0.0.11:53"]

[[authoritative.secondary_zones]]
zone = "_msdcs.corp.local"
primaries = ["10.0.0.10:53", "10.0.0.11:53"]

[[authoritative.secondary_zones]]
zone = "0.0.10.in-addr.arpa"
primaries = ["10.0.0.10:53", "10.0.0.11:53"]
```

- List `_msdcs.corp.local` separately when the DCs hold it as its own zone, as they normally do for the forest root domain. A copy of `corp.local` then contains only the delegation, and clients could not find the DCs.
- Do not create the same zones in PostgreSQL or as zone files.
- The copy is kept in memory. After a restart, `rdns` needs a reachable DC to load it again.
- `rdns` refreshes at the interval in the zone's SOA record. To refresh on NOTIFY instead, set `[authoritative.transfer]` `enabled = true` and `allow_notify = ["10.0.0.10/32", "10.0.0.11/32"]`.

On a DC, allow the transfer to `rdns` only, for each zone:

```powershell
Set-DnsServerPrimaryZone -Name "corp.local" `
  -SecureSecondaries TransferToSecureServers -SecondaryServers 10.0.0.53 `
  -Notify NotifyServers -NotifyServers 10.0.0.53
```

The transfer is limited by address and is neither signed nor encrypted.

## Avoid a forwarding loop

The DCs can use `rdns` as their forwarder for public names. Then forward to them only zones they really hold. If `rdns` forwards `0.0.10.in-addr.arpa` to a DC that has no such zone, the DC sends the query back to `rdns`, and the two repeat it until it times out.

Keep the DCs themselves pointed at the DCs for DNS, not at `rdns`.

## Dynamic updates

Domain members send their updates to the primary server named in the zone's SOA record, which `rdns` returns unchanged. They must therefore reach the DCs on port 53, UDP and TCP, even when `rdns` is their only configured resolver. `rdns` refuses updates for its copy of a zone. With `allow_update_forwarding` it passes them on to the DCs, but that does not help domain members whose zone takes only secure updates: `rdns` does not pass on the key negotiation (GSS-TSIG) that those need.

## Check it

Replace the names and addresses with yours:

```sh
dig @10.0.0.53 dc1.corp.local A
dig @10.0.0.53 _ldap._tcp.dc._msdcs.corp.local SRV
dig @10.0.0.53 _kerberos._tcp.corp.local SRV
dig @10.0.0.53 -x 10.0.0.10
```

Each must return `NOERROR` with an answer. Then test one client before you change DHCP for the rest:

```powershell
nltest /dsgetdc:corp.local /force
```

| Result | Likely cause |
| --- | --- |
| `SERVFAIL` on every AD name | `dnssec = false` is missing, or no DC answers |
| `NXDOMAIN` on every AD name | The zone is not configured in `rdns`, so the query went to the public DNS |
| Host names resolve, `_msdcs` names do not | `_msdcs.corp.local` is missing from the secondary zones |
| `REFUSED` | The client's network is not in `security.allow_recursion` |
