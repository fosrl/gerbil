package relay

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type testPeer struct {
	key  wgtypes.Key
	tun  *tuntest.ChannelTUN
	dev  *device.Device
	port int
}

func newTestPeer(t *testing.T) *testPeer {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	p := &testPeer{key: key, tun: tuntest.NewChannelTUN()}
	p.dev = device.NewDevice(p.tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(p.dev.Close)
	p.set(t, fmt.Sprintf("private_key=%s\nlisten_port=0\n", hex.EncodeToString(key[:])))
	if err := p.dev.Up(); err != nil {
		t.Fatalf("device up: %v", err)
	}
	p.port = p.getInt(t, "listen_port")
	return p
}

func (p *testPeer) set(t *testing.T, cfg string) {
	t.Helper()
	if err := p.dev.IpcSet(cfg); err != nil {
		t.Fatalf("configure device: %v", err)
	}
}

func (p *testPeer) get(t *testing.T, name string) string {
	t.Helper()
	cfg, err := p.dev.IpcGet()
	if err != nil {
		t.Fatalf("read device config: %v", err)
	}
	for _, line := range strings.Split(cfg, "\n") {
		if v, ok := strings.CutPrefix(line, name+"="); ok {
			return v
		}
	}
	return ""
}

func (p *testPeer) getInt(t *testing.T, name string) int {
	var n int
	fmt.Sscan(p.get(t, name), &n)
	return n
}

func (p *testPeer) addPeer(t *testing.T, peer wgtypes.Key, endpoint, allowedIP string) {
	t.Helper()
	pub := peer.PublicKey()
	cfg := fmt.Sprintf("public_key=%s\nallowed_ip=%s\n", hex.EncodeToString(pub[:]), allowedIP)
	if endpoint != "" {
		cfg += "endpoint=" + endpoint + "\n"
	}
	p.set(t, cfg)
}

func (p *testPeer) ping(dst, src string) {
	p.tun.Outbound <- tuntest.Ping(netip.MustParseAddr(dst), netip.MustParseAddr(src))
}

func (p *testPeer) expectPacket(t *testing.T, what string) {
	t.Helper()
	select {
	case <-p.tun.Inbound:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: nothing arrived", what)
	}
}

// countingListener counts the packets a destination that isn't the peer
// being talked to receives.
func countingListener(t *testing.T) (*net.UDPConn, *atomic.Int64) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	var n atomic.Int64
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := c.ReadFromUDP(buf); err != nil {
				return
			}
			n.Add(1)
		}
	}()
	return c, &n
}

func startTestRelay(t *testing.T) *UDPProxyServer {
	t.Helper()
	relayKey, _ := wgtypes.GeneratePrivateKey()
	ctx, cancel := context.WithCancel(context.Background())
	s := NewUDPProxyServer(ctx, "127.0.0.1:0", "http://127.0.0.1:0", relayKey, "")
	if err := s.Start(); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() { s.Stop(); cancel() })
	return s
}

// A site that starts the handshake (after it lost its keys, or because it
// had traffic first) used to get the client's response broadcast to every
// destination, and the client's data after it too until the relay rebuilt
// the session from traffic patterns.
func TestRelaySiteInitiatedHandshake(t *testing.T) {
	for _, keyed := range []bool{true, false} {
		t.Run(fmt.Sprintf("keyed=%v", keyed), func(t *testing.T) { testSiteInitiatedHandshake(t, keyed) })
	}
}

func testSiteInitiatedHandshake(t *testing.T, keyed bool) {
	s := startTestRelay(t)
	relayAddr := s.conn.LocalAddr().String()
	client, site := newTestPeer(t), newTestPeer(t)
	decoy, decoyPackets := countingListener(t)
	otherSite, _ := wgtypes.GeneratePrivateKey()

	client.addPeer(t, site.key, relayAddr, "10.99.0.2/32")
	site.addPeer(t, client.key, "", "10.99.0.1/32")
	dests := []PeerDestination{
		{DestinationIP: "127.0.0.1", DestinationPort: decoy.LocalAddr().(*net.UDPAddr).Port},
		{DestinationIP: "127.0.0.1", DestinationPort: site.port},
	}
	if keyed {
		dests[0].PublicKey = otherSite.PublicKey().String()
		dests[1].PublicKey = site.key.PublicKey().String()
	}
	s.UpdateProxyMapping("127.0.0.1", client.port, dests)

	// The client connects first, so the site learns the relay's address.
	client.ping("10.99.0.2", "10.99.0.1")
	site.expectPacket(t, "client to site")
	relayEndpoint := site.get(t, "endpoint")
	if relayEndpoint == "" {
		t.Fatal("site has no endpoint for the client")
	}
	time.Sleep(100 * time.Millisecond)
	before := decoyPackets.Load() // the client's initiation, when unkeyed

	// The site forgets its keys and starts a handshake of its own.
	clientPub := client.key.PublicKey()
	site.set(t, fmt.Sprintf("public_key=%s\nremove=true\n", hex.EncodeToString(clientPub[:])))
	site.addPeer(t, client.key, relayEndpoint, "10.99.0.1/32")
	site.ping("10.99.0.1", "10.99.0.2")
	client.expectPacket(t, "site to client after the site's handshake")
	for i := 0; i < 5; i++ {
		client.ping("10.99.0.2", "10.99.0.1")
		site.expectPacket(t, "client to site on the site's session")
	}

	time.Sleep(100 * time.Millisecond)
	if n := decoyPackets.Load() - before; n != 0 {
		t.Fatalf("the other destination received %d packets of the site's session, want 0", n)
	}
}

// Cookie replies used to be dropped: the relay couldn't read their index.
func TestRelayRoutesCookieReply(t *testing.T) {
	s := startTestRelay(t)
	target, targetPackets := countingListener(t)
	decoy, decoyPackets := countingListener(t)
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer client.Close()

	clientAddr := client.LocalAddr().(*net.UDPAddr)
	targetAddr := target.LocalAddr().(*net.UDPAddr)
	s.UpdateProxyMapping("127.0.0.1", clientAddr.Port, []PeerDestination{
		{DestinationIP: "127.0.0.1", DestinationPort: decoy.LocalAddr().(*net.UDPAddr).Port},
		{DestinationIP: "127.0.0.1", DestinationPort: targetAddr.Port},
	})
	// As if the target had sent an initiation with sender index 7.
	s.sessionsByReceiverIndex.Store(uint32(7), &WireGuardSession{DestAddr: targetAddr, LastSeen: time.Now(), pending: true})

	cookie := make([]byte, 64)
	cookie[0] = WireGuardMessageTypeCookieReply
	binary.LittleEndian.PutUint32(cookie[4:8], 7)
	if _, err := client.WriteToUDP(cookie, s.conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("send: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for targetPackets.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if targetPackets.Load() != 1 || decoyPackets.Load() != 0 {
		t.Fatalf("target got %d, other got %d; want 1 and 0", targetPackets.Load(), decoyPackets.Load())
	}
}

// realResponse has a wireguard-go device answer an initiation from another
// one and returns the response.
func realResponse(t *testing.T) (response []byte, initiator wgtypes.Key) {
	t.Helper()
	responder, init := newTestPeer(t), newTestPeer(t)
	capture, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer capture.Close()
	init.addPeer(t, responder.key, capture.LocalAddr().String(), "10.99.0.1/32")
	responder.addPeer(t, init.key, "", "10.99.0.2/32")
	init.ping("10.99.0.1", "10.99.0.2")

	buf := make([]byte, 1500)
	_ = capture.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := capture.ReadFromUDP(buf)
	if err != nil || buf[0] != WireGuardMessageTypeHandshakeInitiation {
		t.Fatalf("no initiation: %v", err)
	}
	if _, err := capture.WriteToUDP(buf[:n], &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: responder.port}); err != nil {
		t.Fatalf("forward initiation: %v", err)
	}
	for {
		n, _, err = capture.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no response: %v", err)
		}
		if buf[0] == WireGuardMessageTypeHandshakeResponse {
			return append([]byte(nil), buf[:n]...), init.key
		}
	}
}

func TestHandshakeDestinationsMatchesResponse(t *testing.T) {
	response, initiator := realResponse(t)
	dests := randomDestinations(t, 100)
	dests[63].PublicKey = initiator.PublicKey().String()
	withMAC1Keys(dests)
	got, matched := handshakeDestinations(response, dests)
	if !matched || len(got) != 1 || got[0].DestinationPort != dests[63].DestinationPort {
		t.Fatalf("handshakeDestinations = %v (matched %v), want only destination 63", got, matched)
	}
}

func TestPendingSessionExpiry(t *testing.T) {
	now := time.Now()
	pending := &WireGuardSession{LastSeen: now.Add(-3 * time.Minute), pending: true}
	answered := &WireGuardSession{LastSeen: now.Add(-3 * time.Minute)}
	if !pending.expired(now) || answered.expired(now) {
		t.Fatalf("expired: pending %v answered %v, want true false", pending.expired(now), answered.expired(now))
	}
	pending.confirm()
	if pending.expired(now.Add(3 * time.Minute)) {
		t.Fatal("a confirmed session expired like a pending one")
	}
}
