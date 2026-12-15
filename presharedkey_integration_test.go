package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TestPresharedKeyHandshake drives the real peer code (addPeerInternal, ensureWireguardPeers)
// against a userspace WireGuard device and checks that a handshake with a second device only
// completes when both ends hold the same preshared key.
//
// The device is reached through its UAPI socket in /var/run/wireguard, which needs root. wgctrl
// also probes the kernel for a device of that name first, which needs CAP_NET_ADMIN and makes
// the kernel load the wireguard module if it is not loaded yet. So the test only runs when
// GERBIL_WG_INTEGRATION=1, and is meant for a throwaway container or VM, e.g.:
//
//	docker run --rm --network none --cap-add NET_ADMIN -e GERBIL_WG_INTEGRATION=1 \
//	    -v "$PWD":/src -w /src golang go test -run TestPresharedKeyHandshake .
func TestPresharedKeyHandshake(t *testing.T) {
	if os.Getenv("GERBIL_WG_INTEGRATION") != "1" {
		t.Skip("set GERBIL_WG_INTEGRATION=1 and run as root with CAP_NET_ADMIN in a scratch container")
	}

	const iface = "gbpsk0"
	hexKey := func(k wgtypes.Key) string { return hex.EncodeToString(k[:]) }
	newKey := func() wgtypes.Key {
		t.Helper()
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return k
	}
	newDevice := func() *device.Device {
		dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		return dev
	}

	// The Gerbil side: a userspace device served on a UAPI socket, so wgctrl finds it by name
	// exactly as it finds the kernel interface in production.
	gerbilDev := newDevice()
	uapiFile, err := ipc.UAPIOpen(iface)
	if err != nil {
		t.Fatalf("UAPIOpen: %v", err)
	}
	uapi, err := ipc.UAPIListen(iface, uapiFile)
	if err != nil {
		t.Fatalf("UAPIListen: %v", err)
	}
	t.Cleanup(func() { uapi.Close() })
	go func() {
		for {
			c, err := uapi.Accept()
			if err != nil {
				return
			}
			go gerbilDev.IpcHandle(c)
		}
	}()

	oldIface, oldClient := interfaceName, wgClient
	interfaceName = iface
	wgClient, err = wgctrl.New()
	if err != nil {
		t.Fatalf("wgctrl.New: %v", err)
	}
	t.Cleanup(func() {
		wgClient.Close()
		interfaceName, wgClient = oldIface, oldClient
	})

	gerbilKey := newKey()
	gerbilPort := 51900
	if err := wgClient.ConfigureDevice(iface, wgtypes.Config{PrivateKey: &gerbilKey, ListenPort: &gerbilPort}); err != nil {
		t.Fatalf("configure gerbil device: %v", err)
	}
	if err := gerbilDev.Up(); err != nil {
		t.Fatalf("bring gerbil device up: %v", err)
	}

	// startSite brings up the other end of a tunnel the way Newt configures it, and returns
	// the site's public key.
	startSite := func(psk *wgtypes.Key) string {
		t.Helper()
		siteKey := newKey()
		config := fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=100.89.128.1/32\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=1\n",
			hexKey(siteKey), hexKey(gerbilKey.PublicKey()), gerbilPort)
		if psk != nil {
			config += "preshared_key=" + hexKey(*psk) + "\n"
		}
		site := newDevice()
		if err := site.IpcSet(config); err != nil {
			t.Fatalf("configure site device: %v", err)
		}
		if err := site.Up(); err != nil {
			t.Fatalf("bring site device up: %v", err)
		}
		return siteKey.PublicKey().String()
	}

	peerState := func(publicKey string) wgtypes.Peer {
		t.Helper()
		dev, err := wgClient.Device(iface)
		if err != nil {
			t.Fatalf("read device: %v", err)
		}
		for _, p := range dev.Peers {
			if p.PublicKey.String() == publicKey {
				return p
			}
		}
		t.Fatalf("peer %s not found", publicKey)
		return wgtypes.Peer{}
	}
	handshook := func(publicKey string, wait time.Duration) bool {
		t.Helper()
		deadline := time.Now().Add(wait)
		for time.Now().Before(deadline) {
			if !peerState(publicKey).LastHandshakeTime.IsZero() {
				return true
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}

	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatalf("generate preshared key: %v", err)
	}

	// Same preshared key on both ends: the handshake completes.
	matching := startSite(&psk)
	if err := addPeerInternal(Peer{PublicKey: matching, AllowedIPs: []string{"100.89.128.4/32"}, PresharedKey: psk.String()}); err != nil {
		t.Fatalf("add peer with preshared key: %v", err)
	}
	if got := peerState(matching).PresharedKey; got != psk {
		t.Fatalf("preshared key on device = %v, want %v", got, psk)
	}
	if !handshook(matching, 10*time.Second) {
		t.Fatal("no handshake although both ends hold the same preshared key")
	}

	// Preshared key on the site only: the handshake must not complete.
	siteOnly := startSite(&psk)
	if err := addPeerInternal(Peer{PublicKey: siteOnly, AllowedIPs: []string{"100.89.128.8/32"}}); err != nil {
		t.Fatalf("add peer without preshared key: %v", err)
	}
	if handshook(siteOnly, 4*time.Second) {
		t.Fatal("handshake completed although only the site holds a preshared key")
	}

	// Preshared key on Gerbil only: the handshake must not complete either.
	gerbilOnly := startSite(nil)
	if err := addPeerInternal(Peer{PublicKey: gerbilOnly, AllowedIPs: []string{"100.89.128.12/32"}, PresharedKey: psk.String()}); err != nil {
		t.Fatalf("add peer with preshared key: %v", err)
	}
	if handshook(gerbilOnly, 4*time.Second) {
		t.Fatal("handshake completed although only Gerbil holds a preshared key")
	}

	// No preshared key on either end still works, as before.
	plain := startSite(nil)
	if err := addPeerInternal(Peer{PublicKey: plain, AllowedIPs: []string{"100.89.128.16/32"}}); err != nil {
		t.Fatalf("add peer without preshared key: %v", err)
	}
	if !handshook(plain, 10*time.Second) {
		t.Fatal("no handshake without preshared keys")
	}

	// ensureWireguardPeers reconciles the key of a peer that already exists: it can be
	// changed, removed and added without the peer being recreated.
	other, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatalf("generate preshared key: %v", err)
	}
	for _, want := range []wgtypes.Key{other, {}, psk} {
		wantStr := ""
		if want != (wgtypes.Key{}) {
			wantStr = want.String()
		}
		if err := ensureWireguardPeers([]Peer{{PublicKey: matching, AllowedIPs: []string{"100.89.128.4/32"}, PresharedKey: wantStr}}); err != nil {
			t.Fatalf("ensureWireguardPeers: %v", err)
		}
		state := peerState(matching)
		if state.PresharedKey != want {
			t.Fatalf("preshared key after ensureWireguardPeers = %v, want %v", state.PresharedKey, want)
		}
		if len(state.AllowedIPs) != 1 {
			t.Fatalf("allowed IPs after preshared key update = %v, want them untouched", state.AllowedIPs)
		}
	}
}
