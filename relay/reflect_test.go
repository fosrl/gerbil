package relay

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// reflectTestRequest is what newt sends for the id "12345678". Its format must not change:
// newts and gerbils are updated separately.
var reflectTestRequest = []byte(`{"ephemeralPublicKey":"reflect","id":"MTIzNDU2Nzg=","pad":"00000000000000000000000000000000000"}`)

func TestReflectRequestIsAnsweredWithSourceAddress(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := NewUDPProxyServer(ctx, "[::1]:0", "http://127.0.0.1:0", key, "")
	if err := s.Start(); err != nil {
		t.Skipf("IPv6 loopback not available: %v", err)
	}
	defer s.Stop()
	client, err := net.DialUDP("udp6", nil, s.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	for range 5 {
		if _, err := client.Write(reflectTestRequest); err != nil {
			t.Fatal(err)
		}
	}
	want := "PANGOLIN_ADDR_RSP12345678" + client.LocalAddr().String()
	buf := make([]byte, 1500)
	replies := 0
	for {
		_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := client.Read(buf)
		if err != nil {
			break
		}
		if string(buf[:n]) != want {
			t.Fatalf("reply = %q, want %q", buf[:n], want)
		}
		replies++
	}
	if replies != 2 {
		t.Errorf("got %d replies to 5 requests at once, want the limit of 2", replies)
	}
}

func TestReflectReplyIsNeverLongerThanRequest(t *testing.T) {
	longest := &net.UDPAddr{IP: net.ParseIP("2001:db8:1111:2222:3333:4444:5555:6666"), Port: 65535}
	if reply := buildReflectResponse(reflectTestRequest, longest); reply == nil || len(reply) > len(reflectTestRequest) {
		t.Errorf("reply to the longest address is %d bytes, request is %d", len(reply), len(reflectTestRequest))
	}
	unpadded := []byte(`{"ephemeralPublicKey":"reflect","id":"MTIzNDU2Nzg="}`)
	if reply := buildReflectResponse(unpadded, longest); reply != nil {
		t.Errorf("answered a %d byte request with %d bytes", len(unpadded), len(reply))
	}
	for _, bad := range []string{`{"ephemeralPublicKey":"reflect",`, `{"ephemeralPublicKey":"reflect","id":"MTIz"}`} {
		if reply := buildReflectResponse([]byte(bad), longest); reply != nil {
			t.Errorf("answered malformed request %q", bad)
		}
	}
}
