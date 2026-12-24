# Address reflection

Sites (newt) and clients (olm) can ask gerbil which address and port it sees them
at. They use it to learn the public IPv6 endpoint of the socket their WireGuard
uses, since their hole punches usually go over IPv4. The whole design is in
`docs/direct-connections.md` in the pangolin repo.

The code is in `relay/reflect.go`, called from `packetWorker` in `relay/relay.go`.

- Request, on the relay's UDP port, 96 bytes:
  `{"ephemeralPublicKey":"reflect","id":"<base64 of 8 bytes>","pad":"000..."}`
- Reply: `PANGOLIN_ADDR_RSP`, the 8 id bytes, then `ip:port` as text

Why it looks like this:

- It is shaped like a hole punch with an invalid key, so gerbils without this
  feature drop it silently.
- The reply is never longer than the request. Otherwise a spoofed source address
  could be used to amplify traffic. The padding makes room for the longest reply.
- Each source address and port gets 2 requests per second, counted apart from its
  hole punches.
- There is no authentication: a sender only learns its own address.

There is no setting for whether gerbil has IPv6. In a container without IPv6,
Docker forwards IPv6 packets from the bridge's IPv4 address, so gerbil answers with
that. Newt and olm ignore any answer that isn't a public IPv6 address. Giving
gerbil real IPv6 only matters for sites and clients behind NAT66.

Requests are counted in the UDP packet metric with the type `reflect`.
