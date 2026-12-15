package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/fosrl/gerbil/logger"
	"github.com/fosrl/gerbil/proxy"
)

// routerSNI is the TLS server name that Pangolins on other nodes use to reach
// this gerbil's /router/* proxy through the public SNI port. The SNI proxy
// hands connections for it to the router TLS server instead of routing them.
// .invalid never resolves and cannot be registered (RFC 2606), so no
// resource's hostname can collide with it. Must match Pangolin's
// GERBIL_ROUTER_SNI.
const routerSNI = "router.gerbil.invalid"

// RouterAuth is sent by Pangolin in the remote config. With it, gerbil serves
// /router/* over TLS on the public SNI port (as routerSNI) so the AI gateway
// on another node can reach it without a private network.
type RouterAuth struct {
	// Token is what callers must send in routerAuthHeader.
	Token string `json:"token"`
	// TLSSeed is the Ed25519 seed of the TLS key. Pangolin derives the same
	// key and accepts only that public key from this node, so the
	// certificate needs no CA. Base64, 32 bytes.
	TLSSeed string `json:"tlsSeed"`
}

func routerTLSConfig(seedB64 string) (*tls.Config, error) {
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil {
		return nil, fmt.Errorf("decode tlsSeed: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("tlsSeed is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: routerSNI},
		DNSNames:     []string{routerSNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

// routerAuthHeader carries the router token. It is separate from
// Authorization, which belongs to the destination (an AI provider's API key,
// or a client's own credentials) and is forwarded untouched. Must match
// Pangolin's GERBIL_ROUTER_AUTH_HEADER.
const routerAuthHeader = "p-router-auth"

// requireRouterToken rejects requests whose routerAuthHeader isn't token.
func requireRouterToken(token string, next http.HandlerFunc) http.HandlerFunc {
	want := []byte(token)
	return func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get(routerAuthHeader))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		// Not for the destination.
		r.Header.Del(routerAuthHeader)
		next(w, r)
	}
}

// startRouterTLS registers routerSNI on the SNI proxy and serves /router/*
// behind the router token on it. The returned server is shut down by the
// caller.
func startRouterTLS(sni *proxy.SNIProxy, auth *RouterAuth) (*http.Server, error) {
	if strings.TrimSpace(auth.Token) == "" {
		return nil, errors.New("empty token")
	}
	tlsConfig, err := routerTLSConfig(auth.TLSSeed)
	if err != nil {
		return nil, err
	}

	listener := proxy.NewInternalListener(&net.TCPAddr{})
	sni.SetInternalRoute(routerSNI, listener)

	mux := http.NewServeMux()
	mux.HandleFunc("/router/", httpMetricsMiddleware("router_tls", requireRouterToken(auth.Token, handleRouter)))

	server := &http.Server{
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		// No write timeout: responses are streamed for as long as the model
		// takes.
	}
	go func() {
		if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Router TLS server stopped: %v", err)
		}
	}()
	return server, nil
}
