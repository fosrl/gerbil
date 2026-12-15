package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestParsePresharedKey(t *testing.T) {
	got, err := parsePresharedKey("")
	if err != nil {
		t.Fatalf("empty preshared key: %v", err)
	}
	if got != (wgtypes.Key{}) {
		t.Fatalf("empty preshared key = %v, want the zero key", got)
	}

	want, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	got, err = parsePresharedKey(want.String())
	if err != nil {
		t.Fatalf("valid preshared key: %v", err)
	}
	if got != want {
		t.Fatalf("preshared key = %v, want %v", got, want)
	}

	for _, bad := range []string{"not-base64!", "c2hvcnQ="} {
		if _, err := parsePresharedKey(bad); err == nil {
			t.Fatalf("parsePresharedKey(%q) succeeded, want an error", bad)
		}
	}
}

func TestPeerPresharedKeyJSON(t *testing.T) {
	var peer Peer
	if err := json.Unmarshal([]byte(`{"publicKey":"pk","allowedIps":["100.89.128.4/32"]}`), &peer); err != nil {
		t.Fatalf("unmarshal without preshared key: %v", err)
	}
	if peer.PresharedKey != "" {
		t.Fatalf("PresharedKey = %q, want empty when the field is absent", peer.PresharedKey)
	}

	out, err := json.Marshal(peer)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(out), "presharedKey") {
		t.Fatalf("marshalled peer %s contains presharedKey, want it omitted when empty", out)
	}

	if err := json.Unmarshal([]byte(`{"publicKey":"pk","allowedIps":[],"presharedKey":"psk"}`), &peer); err != nil {
		t.Fatalf("unmarshal with preshared key: %v", err)
	}
	if peer.PresharedKey != "psk" {
		t.Fatalf("PresharedKey = %q, want %q", peer.PresharedKey, "psk")
	}
}

func TestHandleAddPeerRejectsInvalidPresharedKey(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/peer", strings.NewReader(`{"publicKey":"pk","allowedIps":[],"presharedKey":"not-a-key"}`))
	rec := httptest.NewRecorder()
	handleAddPeer(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestLoadRemoteConfigSendsCapabilities(t *testing.T) {
	var got remoteConfigRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode request: %v", err)
		}
		_, _ = w.Write([]byte(`{"listenPort":51820,"ipAddress":"100.89.128.1/24","peers":[{"publicKey":"pk","allowedIps":[],"presharedKey":"psk"}]}`))
	}))
	defer srv.Close()

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cfg, err := loadRemoteConfig(srv.URL, key, "", false)
	if err != nil {
		t.Fatalf("loadRemoteConfig: %v", err)
	}
	if !slices.Contains(got.Capabilities, capabilityPresharedKey) {
		t.Fatalf("capabilities = %v, want them to include %q", got.Capabilities, capabilityPresharedKey)
	}
	if len(cfg.Peers) != 1 || cfg.Peers[0].PresharedKey != "psk" {
		t.Fatalf("peers = %+v, want one peer with its preshared key", cfg.Peers)
	}
}

func TestLoadRemoteConfigSendsSharedSecret(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, strings.Join(r.Header.Values(sharedSecretHeader), ","))
		_, _ = w.Write([]byte(`{"listenPort":51820,"ipAddress":"100.89.128.1/24","peers":[]}`))
	}))
	defer srv.Close()

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	defer func(old string) { sharedSecret = old }(sharedSecret)
	for _, secret := range []string{"", "a-shared-secret"} {
		sharedSecret = secret
		if _, err := loadRemoteConfig(srv.URL, key, "", false); err != nil {
			t.Fatalf("loadRemoteConfig: %v", err)
		}
	}
	if len(got) != 2 || got[0] != "" || got[1] != "a-shared-secret" {
		t.Fatalf("secret headers = %q, want none then the secret", got)
	}
}

func TestLoadRemoteConfigDoesNotFollowRedirectsWithSecret(t *testing.T) {
	var seen []string
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		seen = append(seen, r.Header.Values(sharedSecretHeader)...)
		_, _ = w.Write([]byte(`{"listenPort":51820,"ipAddress":"100.89.128.1/24","peers":[]}`))
	}))
	defer other.Close()
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, status)
		}))
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		old := sharedSecret
		sharedSecret = "a-shared-secret"
		_, err = loadRemoteConfig(srv.URL, key, "", false)
		sharedSecret = old
		srv.Close()
		if err == nil {
			t.Fatalf("status %d: loadRemoteConfig followed a redirect while carrying the secret", status)
		}
	}
	if hits != 0 || len(seen) != 0 {
		t.Fatalf("redirect target got %d request(s) and secret headers %q, want none", hits, seen)
	}
}

func TestSharedSecretExposed(t *testing.T) {
	for rawURL, want := range map[string]bool{
		"https://pangolin.example.com/api/v1": false,
		"http://pangolin.example.com/api/v1":  true,
		"http://203.0.113.7:3001/api/v1":      true,
		"http://pangolin:3001/api/v1":         false,
		"http://localhost:3001/api/v1":        false,
		"http://127.0.0.1:3001/api/v1":        false,
		"http://[::1]:3001/api/v1":            false,
		"http://10.0.0.5:3001/api/v1":         false,
	} {
		if got := sharedSecretExposed(rawURL); got != want {
			t.Errorf("sharedSecretExposed(%q) = %v, want %v", rawURL, got, want)
		}
	}
}
