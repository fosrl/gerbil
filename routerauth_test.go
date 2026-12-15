package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fosrl/gerbil/proxy"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// pinnedClient trusts only the given Ed25519 public key, the way Pangolin
// does, and sends routerSNI.
func pinnedClient(pub ed25519.PublicKey) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         routerSNI,
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				cert, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				if got, ok := cert.PublicKey.(ed25519.PublicKey); !ok || !got.Equal(pub) {
					return errors.New("unexpected key")
				}
				return nil
			},
		},
	}}
}

func TestRouterOverSNIPort(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "path=%s auth=%q token=%q body=%s", r.URL.Path, r.Header.Get("Authorization"), r.Header.Get(routerAuthHeader), body)
	}))
	defer backend.Close()

	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	auth := &RouterAuth{Token: "secret-token", TLSSeed: base64.StdEncoding.EncodeToString(seed)}

	// The backend listens on 127.0.0.1; gerbil itself is 127.0.0.2.
	if err := setRouterDestinations("127.0.0.2/8"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setRouterDestinations("0.0.0.0/32") })

	port := freePort(t)
	sni, err := proxy.NewSNIProxy(port, "http://127.0.0.1:1", "pk", "127.0.0.1", 1, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := startRouterTLS(sni, auth)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := sni.Start(); err != nil {
		t.Fatal(err)
	}
	defer sni.Stop()

	url := fmt.Sprintf("https://127.0.0.1:%d/router/v1/chat/completions", port)
	sendTo := func(client *http.Client, token, dest string) (*http.Response, error) {
		req, _ := http.NewRequest("POST", url, strings.NewReader("hello"))
		req.Header.Set(pangolinDestHeader, dest)
		// The destination's own credentials, which must pass through.
		req.Header.Set("Authorization", "Bearer provider-key")
		if token != "" {
			req.Header.Set(routerAuthHeader, token)
		}
		return client.Do(req)
	}
	send := func(client *http.Client, token string) (*http.Response, error) {
		return sendTo(client, token, backend.URL)
	}

	t.Run("valid token reaches the destination", func(t *testing.T) {
		resp, err := send(pinnedClient(pub), "secret-token")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		if want := `path=/v1/chat/completions auth="Bearer provider-key" token="" body=hello`; string(body) != want {
			t.Fatalf("got %q, want %q", body, want)
		}
	})

	for name, token := range map[string]string{"missing token": "", "wrong token": "nope"} {
		t.Run(name, func(t *testing.T) {
			resp, err := send(pinnedClient(pub), token)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status %d, want 401", resp.StatusCode)
			}
		})
	}

	t.Run("client pinned to another key refuses the server", func(t *testing.T) {
		other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		if _, err := send(pinnedClient(other), "secret-token"); err == nil {
			t.Fatal("expected a TLS error")
		}
	})

	t.Run("destinations outside the WireGuard network are refused", func(t *testing.T) {
		_, backendPort, _ := net.SplitHostPort(strings.TrimPrefix(backend.URL, "http://"))
		for _, dest := range []string{
			"http://10.0.0.1:80",
			"http://169.254.169.254:80",
			"http://127.0.0.2:3003",
			"http://localhost:" + backendPort,
			"file://127.0.0.1:" + backendPort,
		} {
			resp, err := sendTo(pinnedClient(pub), "secret-token", dest)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: status %d, want 403 or 400", dest, resp.StatusCode)
			}
		}
	})

	t.Run("other paths are not served", func(t *testing.T) {
		req, _ := http.NewRequest("POST", fmt.Sprintf("https://127.0.0.1:%d/peer", port), nil)
		req.Header.Set(routerAuthHeader, "secret-token")
		resp, err := pinnedClient(pub).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status %d, want 404", resp.StatusCode)
		}
	})
}

func TestRouterDestinationAllowed(t *testing.T) {
	if err := setRouterDestinations("100.89.128.1/20"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setRouterDestinations("0.0.0.0/32") })

	for dest, want := range map[string]bool{
		"100.89.137.5:443":         true,
		"100.89.143.255:8080":      true,
		"[::ffff:100.89.137.5]:80": true,
		"100.89.128.1:443":         false, // gerbil itself
		"100.89.144.1:443":         false, // next block
		"10.0.0.1:80":              false,
		"169.254.169.254:80":       false,
		"127.0.0.1:3003":           false,
		"example.com:443":          false,
		"100.89.137.5":             false, // no port
	} {
		if got := routerDestinationAllowed(dest); got != want {
			t.Errorf("routerDestinationAllowed(%q) = %v, want %v", dest, got, want)
		}
	}
}
