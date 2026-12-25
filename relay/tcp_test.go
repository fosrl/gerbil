package relay

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func countSyncMap(m interface{ Range(func(k, v any) bool) }) (n int) {
	m.Range(func(_, _ any) bool { n++; return true })
	return n
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what)
}

// A client on TCP reaches a site that knows nothing about TCP, gets its answers
// back, and leaves nothing behind.
func TestTCPClientRelaysToSite(t *testing.T) {
	s := startTestRelay(t)
	site, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()

	near, far := net.Pipe()
	defer near.Close()
	served := make(chan struct{})
	go func() { s.ServeTCPClient(far, far); close(served) }()

	var clientAddr *net.UDPAddr
	eventually(t, "client was not registered", func() bool {
		s.tcpClients.Range(func(key, _ any) bool {
			clientAddr, _ = net.ResolveUDPAddr("udp", key.(string))
			return false
		})
		return clientAddr != nil
	})
	if !isTCPClientAddr(clientAddr) {
		t.Fatalf("%s is not a TCP client address", clientAddr)
	}
	s.UpdateProxyMapping(clientAddr.IP.String(), clientAddr.Port, []PeerDestination{
		{DestinationIP: "127.0.0.1", DestinationPort: site.LocalAddr().(*net.UDPAddr).Port},
	})

	initiation := make([]byte, 148)
	initiation[0] = WireGuardMessageTypeHandshakeInitiation
	_ = near.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := near.Write(append(binary.BigEndian.AppendUint16(nil, 148), initiation...)); err != nil {
		t.Fatal(err)
	}
	_ = site.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, relayAddr, err := site.ReadFromUDP(buf)
	if err != nil || n != 148 {
		t.Fatalf("site read %d bytes, %v", n, err)
	}

	response := make([]byte, 92)
	response[0] = WireGuardMessageTypeHandshakeResponse
	if _, err := site.WriteToUDP(response, relayAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(near, buf[:94]); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(buf); got != 92 || buf[2] != WireGuardMessageTypeHandshakeResponse {
		t.Fatalf("client got a frame of %d bytes, type %d", got, buf[2])
	}

	near.Close()
	<-served
	if n := countSyncMap(&s.tcpClients) + countSyncMap(&s.proxyMappings) + countSyncMap(&s.connections); n != 0 || s.connectionCount.Load() != 0 {
		t.Fatalf("%d entries and %d sockets left after the client disconnected", n, s.connectionCount.Load())
	}
}

func TestTCPClientOversizedFrame(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	c := newTCPClient(far)
	go func() { _, _ = near.Write([]byte{0xff, 0xff}) }()
	if err := c.readLoop(far, func([]byte) { t.Error("oversized frame was handled") }); err == nil {
		t.Fatal("oversized frame did not end the connection")
	}
}

// A client that stops reading must not hold up the relay.
func TestTCPClientSendDoesNotBlock(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	c := newTCPClient(far)
	defer c.close()
	done := make(chan struct{})
	go func() {
		for range tcpQueueSize * 3 {
			c.send(make([]byte, 1400))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("send blocked")
	}
}
