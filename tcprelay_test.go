package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/fosrl/gerbil/proxy"
	"github.com/fosrl/gerbil/relay"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// dialRelay connects to the TCP relay the way newt's tcprelay package does.
func dialRelay(t *testing.T, port int, path string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{ServerName: relaySNI, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", path, relaySNI, relayUpgrade)
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	return conn, r
}

func writeFrame(t *testing.T, w io.Writer, packet []byte) {
	t.Helper()
	if _, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)); err != nil {
		t.Fatal(err)
	}
}

func readFrame(t *testing.T, r io.Reader) []byte {
	t.Helper()
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, binary.BigEndian.Uint16(header[:]))
	if _, err := io.ReadFull(r, packet); err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestTCPRelayOverSNIPort(t *testing.T) {
	// Stands in for the WireGuard interface
	wg, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := wg.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = wg.WriteToUDP(append([]byte("wg:"), buf[:n]...), addr)
		}
	}()

	key, _ := wgtypes.GeneratePrivateKey()
	port := freePort(t)
	sni, err := proxy.NewSNIProxy(port, "http://127.0.0.1:1", "pk", "127.0.0.1", 1, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	udp := relay.NewUDPProxyServer(context.Background(), "127.0.0.1:0", "http://127.0.0.1:1", key, "")
	srv, err := startTCPRelay(sni, udp, wg.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := sni.Start(); err != nil {
		t.Fatal(err)
	}
	defer sni.Stop()

	conn, r := dialRelay(t, port, "/wireguard")
	writeFrame(t, conn, nil)
	if got := readFrame(t, r); len(got) != 0 {
		t.Fatalf("ping answered with %q, want an empty frame", got)
	}
	writeFrame(t, conn, []byte("hello"))
	if got := readFrame(t, r); string(got) != "wg:hello" {
		t.Fatalf("got %q from WireGuard", got)
	}

	// The reflect request shows which address the relay knows this client by
	conn, r = dialRelay(t, port, "/relay")
	request := []byte(`{"ephemeralPublicKey":"reflect","id":"AQIDBAUGBwg=","pad":"`)
	request = append(append(request, bytes.Repeat([]byte("0"), 40)...), `"}`...)
	writeFrame(t, conn, request)
	if got := readFrame(t, r); !bytes.HasPrefix(got, []byte("PANGOLIN_ADDR_RSP\x01\x02\x03\x04\x05\x06\x07\x08[fd70:6774:6370:")) {
		t.Fatalf("reflect reply %q", got)
	}
	conn.Close() // so that sni.Stop doesn't wait for it
}
