# TCP relay

Some networks block UDP, or everything but TCP 443. Sites (newt) and clients (olm)
on them can't use WireGuard's own transport, so gerbil also takes their packets
over a TLS connection on the SNI port. The whole design, including how the other
side decides to use it, is in `docs/tcp-relay.md` in the pangolin repo.

| File | What it does |
| --- | --- |
| `tcprelay.go` | Registers `relay.gerbil.invalid` on the SNI proxy, terminates TLS and upgrades HTTP |
| `relay/tcp.go` | Framing, and passing packets to the relay or to WireGuard |

## Protocol

1. TLS with the server name `relay.gerbil.invalid`. The certificate is self-signed
   and not checked.
2. `GET /relay` or `GET /wireguard` with `Upgrade: pangolin-relay`, answered with
   `101 Switching Protocols`.
3. Frames in both directions: a 2 byte big endian length, then one packet of at most
   1500 bytes. An empty frame is a ping and gets an empty frame back.

| Path | Same as sending to | Used by |
| --- | --- | --- |
| `/relay` | the relay port, UDP 21820: hole punches and relayed WireGuard | clients and sites |
| `/wireguard` | the WireGuard port, UDP 51820 | a site's tunnel to this node |

TLS isn't what protects the traffic. WireGuard packets and hole punches are
encrypted and authenticated the same way as over UDP, and an unauthenticated sender
can do no more here than on the UDP ports.

## Client addresses

The relay identifies clients by ip:port. A TCP client gets a made up one,
`[fd70:6774:6370:<random>]:1`, for as long as it is connected. Pangolin records it
as the client's endpoint, like it would a UDP address. Using the real address would
mix clients up: another one behind the same NAT can have a UDP socket with the same
port.

## Limits

- A connection that can't keep up has its packets dropped after 128 are waiting, so
  that the traffic inside slows down instead of the delay growing. The kernel holds
  back at most 64 KB more (Linux).
- Every connection counts towards `GERBIL_MAX_SNI_CONNECTIONS` (4096) and
  `GERBIL_MAX_SNI_CONNECTIONS_PER_IP` (256). Behind Traefik they all come from
  Traefik's address, so raise the per IP limit for more than 256 sites and clients on
  TCP.
- Connections are closed after 3 minutes without a frame.

Turn it off with `--disable-tcp-relay` or `DISABLE_TCP_RELAY=true`.
