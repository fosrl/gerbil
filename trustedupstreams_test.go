package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestMergeTrustedUpstreams(t *testing.T) {
	got := mergeTrustedUpstreams(
		[]string{" a.example.com", "", "b.example.com"},
		[]string{"b.example.com", "c.example.com ", "  "},
	)
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("mergeTrustedUpstreams = %v, want %v", got, want)
	}
}

func TestLoadRemoteConfigTrustedUpstreams(t *testing.T) {
	var got []remoteConfigRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req remoteConfigRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		got = append(got, req)
		if req.TrustedUpstreamsOnly {
			_, _ = w.Write([]byte(`{"trustedUpstreams":["node-1.example.com","node-2.example.com"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"listenPort":51820,"ipAddress":"100.89.128.1/24","peers":[],"trustedUpstreams":["node-1.example.com","node-2.example.com"]}`))
	}))
	defer srv.Close()

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"node-1.example.com", "node-2.example.com"}

	for _, only := range []bool{false, true} {
		cfg, err := loadRemoteConfig(srv.URL, key, "10.0.0.1:3004", only)
		if err != nil {
			t.Fatalf("loadRemoteConfig(trustedUpstreamsOnly=%v): %v", only, err)
		}
		if !slices.Equal(cfg.TrustedUpstreams, want) {
			t.Fatalf("TrustedUpstreams = %v, want %v", cfg.TrustedUpstreams, want)
		}
	}

	if len(got) != 2 || got[0].TrustedUpstreamsOnly || !got[1].TrustedUpstreamsOnly {
		t.Fatalf("requests = %+v, want trustedUpstreamsOnly false then true", got)
	}
	if got[0].PublicKey != key.PublicKey().String() || got[0].ReachableAt != "10.0.0.1:3004" {
		t.Fatalf("request = %+v, want publicKey and reachableAt set", got[0])
	}
}

func TestLoadRemoteConfigRejectsErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"An error occurred..."}`))
	}))
	defer srv.Close()

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadRemoteConfig(srv.URL, key, "", true); err == nil {
		t.Fatal("expected an error for a 500 response, got nil")
	}
}
