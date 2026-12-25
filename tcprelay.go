package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/fosrl/gerbil/logger"
	"github.com/fosrl/gerbil/proxy"
	"github.com/fosrl/gerbil/relay"
)

const (
	// relaySNI is the TLS server name sites and clients use to reach the TCP
	// relay on the public SNI port. Must match newt's tcprelay package and
	// Pangolin's GERBIL_RELAY_SNI. See routerSNI for why it is under .invalid.
	relaySNI = "relay.gerbil.invalid"
	// relayUpgrade is the protocol the HTTP connection is upgraded to.
	relayUpgrade = "pangolin-relay"
)

// startTCPRelay registers relaySNI on the SNI proxy and serves the TCP relay on
// it: /relay takes what would otherwise go to the UDP relay port, and
// /wireguard what would go to WireGuard on wgPort. The returned server is closed
// by the caller.
//
// The certificate is self-signed and not checked by the other end. TLS is only
// there to pass firewalls: everything inside is already encrypted and
// authenticated, by WireGuard or against this node's key, as it is over UDP.
func startTCPRelay(sni *proxy.SNIProxy, udp *relay.UDPProxyServer, wgPort int) (*http.Server, error) {
	cert, err := relayCertificate()
	if err != nil {
		return nil, err
	}

	listener := proxy.NewInternalListener(&net.TCPAddr{})
	sni.SetInternalRoute(relaySNI, listener)

	mux := http.NewServeMux()
	mux.HandleFunc("/relay", upgradeRelay(func(_ *http.Request, conn net.Conn, r io.Reader) {
		udp.ServeTCPClient(conn, r)
	}))
	mux.HandleFunc("/wireguard", upgradeRelay(func(req *http.Request, conn net.Conn, r io.Reader) {
		relay.ServeTCPWireGuard(req.Context(), conn, r, wgPort)
	}))

	server := &http.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("TCP relay server stopped: %v", err)
		}
	}()
	return server, nil
}

// upgradeRelay answers the upgrade request and hands the connection to serve,
// which returns once it is done with it.
func upgradeRelay(serve func(req *http.Request, conn net.Conn, r io.Reader)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if !strings.EqualFold(req.Header.Get("Upgrade"), relayUpgrade) {
			w.Header().Set("Upgrade", relayUpgrade)
			http.Error(w, "Upgrade Required", http.StatusUpgradeRequired)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, "Upgrade not possible", http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Time{})
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", relayUpgrade); err != nil {
			return
		}
		serve(req, conn, rw.Reader)
	}
}

func relayCertificate() (tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: relaySNI},
		DNSNames:     []string{relaySNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}
