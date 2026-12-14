package main

import (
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"listenPort":51820,"ipAddress":"100.89.128.1/24","peers":[],"trustedUpstreams":["node-1.example.com","node-2.example.com"]}`))
	}))
	defer srv.Close()

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadRemoteConfig(srv.URL, key, "")
	if err != nil {
		t.Fatalf("loadRemoteConfig: %v", err)
	}
	want := []string{"node-1.example.com", "node-2.example.com"}
	if !slices.Equal(cfg.TrustedUpstreams, want) {
		t.Fatalf("TrustedUpstreams = %v, want %v", cfg.TrustedUpstreams, want)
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
	if _, err := loadRemoteConfig(srv.URL, key, ""); err == nil {
		t.Fatal("expected an error for a 500 response, got nil")
	}
}
