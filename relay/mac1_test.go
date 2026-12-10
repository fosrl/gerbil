package relay

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// realInitiation has a wireguard-go device send a handshake initiation to a
// peer with public key responder and returns the packet.
func realInitiation(t *testing.T, responder wgtypes.Key) []byte {
	t.Helper()
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer sink.Close()

	initiator, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tunDev := tuntest.NewChannelTUN()
	dev := device.NewDevice(tunDev.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.99.0.2/32\n",
		hex.EncodeToString(initiator[:]), hex.EncodeToString(responder[:]), sink.LocalAddr())); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("device up: %v", err)
	}
	// Traffic for the peer makes the device start a handshake.
	tunDev.Outbound <- tuntest.Ping(netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("10.99.0.1"))

	_ = sink.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := sink.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no handshake initiation from wireguard-go: %v", err)
	}
	if n != wgHandshakeInitiationSize || buf[0] != WireGuardMessageTypeHandshakeInitiation {
		t.Fatalf("got %d bytes of type %d, want a %d byte initiation", n, buf[0], wgHandshakeInitiationSize)
	}
	return buf[:n]
}

func randomDestinations(t *testing.T, n int) []PeerDestination {
	t.Helper()
	dests := make([]PeerDestination, n)
	for i := range dests {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		dests[i] = PeerDestination{
			DestinationIP:   fmt.Sprintf("100.89.%d.%d", i/250, i%250+1),
			DestinationPort: 50000 + i,
			PublicKey:       k.PublicKey().String(),
		}
	}
	return dests
}

func TestHandshakeDestinationsPicksResponder(t *testing.T) {
	responderKey, _ := wgtypes.GeneratePrivateKey()
	responder := responderKey.PublicKey()
	initiation := realInitiation(t, responder)

	dests := randomDestinations(t, 750)
	dests[417].PublicKey = responder.String()
	dests = append(dests, PeerDestination{DestinationIP: "100.89.9.9", DestinationPort: 1}) // no key
	withMAC1Keys(dests)

	got, matched := handshakeDestinations(initiation, dests)
	if !matched || len(got) != 1 || got[0].DestinationPort != dests[417].DestinationPort {
		t.Fatalf("handshakeDestinations = %v (matched %v), want only destination 417", got, matched)
	}
}

func TestHandshakeDestinationsFallsBackToAll(t *testing.T) {
	responderKey, _ := wgtypes.GeneratePrivateKey()
	initiation := realInitiation(t, responderKey.PublicKey())

	tests := map[string][]PeerDestination{
		"no keys":           {{DestinationIP: "100.89.0.1", DestinationPort: 1}, {DestinationIP: "100.89.0.2", DestinationPort: 2}},
		"no matching key":   withMAC1Keys(randomDestinations(t, 20)),
		"bad key":           withMAC1Keys([]PeerDestination{{DestinationIP: "100.89.0.1", DestinationPort: 1, PublicKey: "not-a-key"}}),
		"responder unkeyed": append(withMAC1Keys(randomDestinations(t, 5)), PeerDestination{DestinationIP: "100.89.0.9", DestinationPort: 9}),
	}
	for name, dests := range tests {
		got, matched := handshakeDestinations(initiation, dests)
		if matched || len(got) != len(dests) {
			t.Errorf("%s: got %d destinations (matched %v), want all %d", name, len(got), matched, len(dests))
		}
	}

	// Anything that isn't a full initiation can't be checked.
	dests := withMAC1Keys(randomDestinations(t, 3))
	if got, matched := handshakeDestinations(initiation[:100], dests); matched || len(got) != 3 {
		t.Errorf("short packet: got %d destinations (matched %v), want all 3", len(got), matched)
	}
}

// End to end through the relay: with keys, only the responder gets the
// initiation; without them, every destination does, as before.
func TestRelayRoutesInitiationByMAC1(t *testing.T) {
	responderKey, _ := wgtypes.GeneratePrivateKey()
	responder := responderKey.PublicKey()
	otherKey, _ := wgtypes.GeneratePrivateKey()
	initiation := realInitiation(t, responder)

	for _, keyed := range []bool{true, false} {
		t.Run(fmt.Sprintf("keyed=%v", keyed), func(t *testing.T) {
			listen := func() *net.UDPConn {
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatalf("listen: %v", err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			target, other, client := listen(), listen(), listen()

			relayKey, _ := wgtypes.GeneratePrivateKey()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := NewUDPProxyServer(ctx, "127.0.0.1:0", "http://127.0.0.1:0", relayKey, "")
			if err := s.Start(); err != nil {
				t.Fatalf("start relay: %v", err)
			}
			defer s.Stop()

			dest := func(c *net.UDPConn, key wgtypes.Key) PeerDestination {
				a := c.LocalAddr().(*net.UDPAddr)
				d := PeerDestination{DestinationIP: a.IP.String(), DestinationPort: a.Port}
				if keyed {
					d.PublicKey = key.String()
				}
				return d
			}
			clientAddr := client.LocalAddr().(*net.UDPAddr)
			s.UpdateProxyMapping(clientAddr.IP.String(), clientAddr.Port, []PeerDestination{
				dest(other, otherKey.PublicKey()), dest(target, responder),
			})

			if _, err := client.WriteToUDP(initiation, s.conn.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatalf("send initiation: %v", err)
			}

			received := func(c *net.UDPConn) bool {
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 1500)
				n, _, err := c.ReadFromUDP(buf)
				return err == nil && n == len(initiation)
			}
			if !received(target) {
				t.Fatal("responder did not receive the initiation")
			}
			if got := received(other); got != !keyed {
				t.Fatalf("other destination received the initiation: %v, want %v", got, !keyed)
			}
		})
	}
}

func TestUpdateDestinationKeepsKey(t *testing.T) {
	relayKey, _ := wgtypes.GeneratePrivateKey()
	s := NewUDPProxyServer(context.Background(), "127.0.0.1:0", "", relayKey, "")
	siteKey, _ := wgtypes.GeneratePrivateKey()
	old := PeerDestination{DestinationIP: "100.89.0.1", DestinationPort: 1000, PublicKey: siteKey.PublicKey().String()}
	s.UpdateProxyMapping("203.0.113.1", 5000, []PeerDestination{old})
	stored, _ := s.proxyMappings.Load("203.0.113.1:5000")
	before := stored.(*proxyMappingEntry).mapping.Destinations

	// An older server moves the site without sending its key.
	s.UpdateDestinationInMappings(old, PeerDestination{DestinationIP: "100.89.0.2", DestinationPort: 2000})

	stored, _ = s.proxyMappings.Load("203.0.113.1:5000")
	got := stored.(*proxyMappingEntry).mapping.Destinations[0]
	if got.DestinationIP != "100.89.0.2" || got.PublicKey != old.PublicKey || got.mac1 == nil {
		t.Fatalf("moved destination = %+v, want the new address with the old key", got)
	}
	if before[0].DestinationIP != "100.89.0.1" {
		t.Fatal("the update changed the slice the mapping was stored with")
	}
}

// One initiation against a client with 750 keyed sites on the exit node, the
// size of the mapping that prompted this.
func BenchmarkHandshakeDestinations750(b *testing.B) {
	t := &testing.T{}
	responderKey, _ := wgtypes.GeneratePrivateKey()
	initiation := realInitiation(t, responderKey.PublicKey())
	dests := randomDestinations(t, 750)
	dests[749].PublicKey = responderKey.PublicKey().String()
	withMAC1Keys(dests)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := handshakeDestinations(initiation, dests); !ok {
			b.Fatal("no match")
		}
	}
}
