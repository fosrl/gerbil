# gerbil - agent guide

gerbil manages WireGuard on an exit node and relays traffic between clients and
sites that have no direct connection.

| Topic | File |
| --- | --- |
| How newt and olm learn their public address from gerbil | `docs/address-reflection.md` |
| Carrying WireGuard over TCP 443 for networks that block UDP | `docs/tcp-relay.md` |
| Metrics and tracing | `docs/observability.md` |

New packets on the UDP port have to be dropped harmlessly by older gerbils.
