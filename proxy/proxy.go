package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/gerbil/internal/metrics"
	"github.com/fosrl/gerbil/logger"
	"github.com/patrickmn/go-cache"
)

// defaultMaxSNIConnections caps the number of concurrent client connections
// the SNI proxy will accept. Without a cap, a burst of connections (a
// scanner sweep, a client reconnect storm) spawns unbounded goroutines each
// holding copy buffers and sockets, exhausting container memory faster than
// GC/backpressure can catch up.
// Sized conservatively since each connection now holds up to two pooled
// 32KB copy buffers once the buffer pool is actually honored (see
// bufferedReader/bufferedWriter below). Overridable via
// GERBIL_MAX_SNI_CONNECTIONS.
const defaultMaxSNIConnections = 4096

var maxSNIConnections = loadMaxSNIConnections()

func loadMaxSNIConnections() int64 {
	if v := os.Getenv("GERBIL_MAX_SNI_CONNECTIONS"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultMaxSNIConnections
}

// defaultMaxSNIConnectionsPerIP caps concurrent connections from a single
// source IP, independent of the global maxSNIConnections budget. Without
// this, one noisy/misbehaving client (or a single scanning host) can
// consume the entire global budget and lock out every other customer
// sharing this proxy. Overridable via GERBIL_MAX_SNI_CONNECTIONS_PER_IP.
const defaultMaxSNIConnectionsPerIP = 256

var maxSNIConnectionsPerIP = loadMaxSNIConnectionsPerIP()

func loadMaxSNIConnectionsPerIP() int64 {
	if v := os.Getenv("GERBIL_MAX_SNI_CONNECTIONS_PER_IP"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultMaxSNIConnectionsPerIP
}

// RouteRecord represents a routing configuration
type RouteRecord struct {
	Hostname   string
	TargetHost string
	TargetPort int
}

// RouteAPIResponse represents the response from the route API
type RouteAPIResponse struct {
	Endpoints []string `json:"endpoints"`
}

// ProxyProtocolInfo holds information parsed from incoming PROXY protocol header
type ProxyProtocolInfo struct {
	Protocol     string // TCP4 or TCP6
	SrcIP        string
	DestIP       string
	SrcPort      int
	DestPort     int
	OriginalConn net.Conn // The original connection after PROXY protocol parsing
}

// SNIProxy represents the main proxy server
type SNIProxy struct {
	port            int
	cache           *cache.Cache
	listener        net.Listener
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	localProxyAddr  string
	localProxyPort  int
	remoteConfigURL string
	publicKey       string
	proxyProtocol   bool // Enable PROXY protocol v1

	// New fields for fast local SNI lookup
	localSNIs     map[string]struct{}
	localSNIsLock sync.RWMutex

	// Local overrides for domains that should always use local proxy
	localOverrides map[string]struct{}

	// Track active tunnels by SNI
	activeTunnels     map[string]*activeTunnel
	activeTunnelsLock sync.Mutex

	// Trusted upstream proxies that can send PROXY protocol. trustedUpstreams
	// holds the configured names plus every IP they resolved to, and is what
	// incoming connections are checked against. trustedUpstreamIPs keeps the
	// last successful resolution per name so a failed lookup during a refresh
	// keeps trusting the IPs that name had before. Both are replaced, never
	// mutated, under trustedUpstreamsLock.
	trustedUpstreams     map[string]struct{}
	trustedUpstreamIPs   map[string][]string
	trustedUpstreamsLock sync.RWMutex

	// Reusable HTTP client for API requests
	httpClient *http.Client

	// Buffer pool for connection piping
	bufferPool *sync.Pool

	// activeConnections tracks concurrent client connections so
	// acceptConnections can enforce maxSNIConnections.
	activeConnections atomic.Int64

	// perIPConnections tracks concurrent connections per source IP (map[string]*atomic.Int64)
	// so acceptConnections can enforce maxSNIConnectionsPerIP and stop one
	// client from starving the rest. Entries are removed once a given IP's
	// count returns to zero, so this stays bounded by currently-connected
	// distinct IPs (itself bounded by maxSNIConnections) rather than growing
	// with every IP ever seen.
	perIPConnections sync.Map

	// internalRoutes sends connections for reserved SNI names to in-process
	// listeners instead of to Traefik or another exit node. Set with
	// SetInternalRoute before Start.
	internalRoutes map[string]*InternalListener
}

type activeTunnel struct {
	conns []net.Conn
}

// readOnlyConn is a wrapper for io.Reader that implements net.Conn
type readOnlyConn struct {
	reader io.Reader
}

func (conn readOnlyConn) Read(p []byte) (int, error)         { return conn.reader.Read(p) }
func (conn readOnlyConn) Write(p []byte) (int, error)        { return 0, io.ErrClosedPipe }
func (conn readOnlyConn) Close() error                       { return nil }
func (conn readOnlyConn) LocalAddr() net.Addr                { return nil }
func (conn readOnlyConn) RemoteAddr() net.Addr               { return nil }
func (conn readOnlyConn) SetDeadline(t time.Time) error      { return nil }
func (conn readOnlyConn) SetReadDeadline(t time.Time) error  { return nil }
func (conn readOnlyConn) SetWriteDeadline(t time.Time) error { return nil }

// parseProxyProtocolHeader parses a PROXY protocol v1 header from the connection
func (p *SNIProxy) parseProxyProtocolHeader(conn net.Conn) (*ProxyProtocolInfo, net.Conn, error) {
	// Check if the connection comes from a trusted upstream
	remoteHost, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return nil, conn, fmt.Errorf("failed to parse remote address: %w", err)
	}

	// Resolve the remote IP to hostname to check if it's trusted
	// For simplicity, we'll check the IP directly in trusted upstreams
	// In production, you might want to do reverse DNS lookup
	if !p.isTrustedUpstream(remoteHost) {
		// Not from trusted upstream, return original connection
		return nil, conn, nil
	}

	// Set read timeout for PROXY protocol parsing
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, conn, fmt.Errorf("failed to set read deadline: %w", err)
	}

	// Read the first line (PROXY protocol header)
	buffer := make([]byte, 512) // PROXY protocol header should be much smaller
	n, err := conn.Read(buffer)
	if err != nil {
		// If we can't read from trusted upstream, treat as regular connection
		logger.Debug("Could not read from trusted upstream %s, treating as regular connection: %v", remoteHost, err)
		// Clear read timeout before returning
		if clearErr := conn.SetReadDeadline(time.Time{}); clearErr != nil {
			logger.Debug("Failed to clear read deadline: %v", clearErr)
		}
		return nil, conn, nil
	}

	// Find the end of the first line (CRLF)
	headerEnd := bytes.Index(buffer[:n], []byte("\r\n"))
	if headerEnd == -1 {
		// No PROXY protocol header found, treat as regular TLS connection
		// Return the connection with the buffered data prepended
		logger.Debug("No PROXY protocol header from trusted upstream %s, treating as regular TLS connection", remoteHost)

		// Clear read timeout
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			logger.Debug("Failed to clear read deadline: %v", err)
		}

		// Create a reader that includes the buffered data + original connection
		newReader := io.MultiReader(bytes.NewReader(buffer[:n]), conn)
		wrappedConn := &proxyProtocolConn{
			Conn:   conn,
			reader: newReader,
		}
		return nil, wrappedConn, nil
	}

	headerLine := string(buffer[:headerEnd])
	remainingData := buffer[headerEnd+2 : n]

	// Parse PROXY protocol line: "PROXY TCP4/TCP6 srcIP destIP srcPort destPort"
	parts := strings.Fields(headerLine)
	if len(parts) != 6 || parts[0] != "PROXY" {
		// Check for PROXY UNKNOWN
		if len(parts) == 2 && parts[0] == "PROXY" && parts[1] == "UNKNOWN" {
			// PROXY UNKNOWN - use original connection info, but keep any
			// bytes that arrived after the header (the TLS ClientHello).
			if err := conn.SetReadDeadline(time.Time{}); err != nil {
				return nil, conn, fmt.Errorf("failed to clear read deadline: %w", err)
			}
			if len(remainingData) == 0 {
				return nil, conn, nil
			}
			wrappedConn := &proxyProtocolConn{
				Conn:   conn,
				reader: io.MultiReader(bytes.NewReader(remainingData), conn),
			}
			return nil, wrappedConn, nil
		}
		// Invalid PROXY protocol, but might be regular TLS - treat as such
		logger.Debug("Invalid PROXY protocol from trusted upstream %s, treating as regular TLS connection: %s", remoteHost, headerLine)

		// Clear read timeout
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			logger.Debug("Failed to clear read deadline: %v", err)
		}

		// Return the connection with all buffered data prepended
		newReader := io.MultiReader(bytes.NewReader(buffer[:n]), conn)
		wrappedConn := &proxyProtocolConn{
			Conn:   conn,
			reader: newReader,
		}
		return nil, wrappedConn, nil
	}

	protocol := parts[1]
	srcIP := parts[2]
	destIP := parts[3]
	srcPort, err := strconv.Atoi(parts[4])
	if err != nil {
		return nil, conn, fmt.Errorf("invalid source port in PROXY header: %s", parts[4])
	}
	destPort, err := strconv.Atoi(parts[5])
	if err != nil {
		return nil, conn, fmt.Errorf("invalid destination port in PROXY header: %s", parts[5])
	}

	// Create a new reader that includes remaining data + original connection
	var newReader io.Reader
	if len(remainingData) > 0 {
		newReader = io.MultiReader(bytes.NewReader(remainingData), conn)
	} else {
		newReader = conn
	}

	// Create a wrapper connection that reads from the combined reader
	wrappedConn := &proxyProtocolConn{
		Conn:   conn,
		reader: newReader,
	}

	proxyInfo := &ProxyProtocolInfo{
		Protocol:     protocol,
		SrcIP:        srcIP,
		DestIP:       destIP,
		SrcPort:      srcPort,
		DestPort:     destPort,
		OriginalConn: wrappedConn,
	}

	// Clear read timeout
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, conn, fmt.Errorf("failed to clear read deadline: %w", err)
	}

	return proxyInfo, wrappedConn, nil
}

// proxyProtocolConn wraps a connection to read from a custom reader
type proxyProtocolConn struct {
	net.Conn
	reader io.Reader
}

func (c *proxyProtocolConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

// buildProxyProtocolHeaderFromInfo creates a PROXY protocol v1 header using ProxyProtocolInfo
func (p *SNIProxy) buildProxyProtocolHeaderFromInfo(proxyInfo *ProxyProtocolInfo, targetAddr net.Addr) string {
	targetTCP, ok := targetAddr.(*net.TCPAddr)
	if !ok {
		// Fallback for unknown address types
		return "PROXY UNKNOWN\r\n"
	}

	// Use the original client information from the PROXY protocol
	var targetIP string
	var protocol string

	// Parse source IP to determine protocol family
	srcIP := net.ParseIP(proxyInfo.SrcIP)
	if srcIP == nil {
		return "PROXY UNKNOWN\r\n"
	}
	srcIPStr := proxyInfo.SrcIP

	if srcIP4 := srcIP.To4(); srcIP4 != nil {
		// Source is IPv4, use TCP4 protocol. Write it in dotted form: an
		// IPv4-mapped IPv6 source ("::ffff:a.b.c.d", as sent in a TCP6 line
		// by a dual-stack upstream) is not a valid TCP4 address.
		protocol = "TCP4"
		srcIPStr = srcIP4.String()
		if targetTCP.IP.To4() != nil {
			// Target is also IPv4, use as-is
			targetIP = targetTCP.IP.String()
		} else {
			// Target is IPv6, but we need IPv4 for consistent protocol family
			if targetTCP.IP.IsLoopback() {
				targetIP = "127.0.0.1"
			} else {
				targetIP = "127.0.0.1" // Safe fallback
			}
		}
	} else {
		// Source is IPv6, use TCP6 protocol
		protocol = "TCP6"
		if targetTCP.IP.To4() != nil {
			// Target is IPv4, convert to IPv6 representation
			targetIP = "::ffff:" + targetTCP.IP.String()
		} else {
			// Target is also IPv6, use as-is
			targetIP = targetTCP.IP.String()
		}
	}

	return fmt.Sprintf("PROXY %s %s %s %d %d\r\n",
		protocol,
		srcIPStr,
		targetIP,
		proxyInfo.SrcPort,
		targetTCP.Port)
}

// buildProxyProtocolHeader creates a PROXY protocol v1 header
func buildProxyProtocolHeader(clientAddr, targetAddr net.Addr) string {
	clientTCP, ok := clientAddr.(*net.TCPAddr)
	if !ok {
		// Fallback for unknown address types
		return "PROXY UNKNOWN\r\n"
	}

	targetTCP, ok := targetAddr.(*net.TCPAddr)
	if !ok {
		// Fallback for unknown address types
		return "PROXY UNKNOWN\r\n"
	}

	// Determine protocol family based on client IP and normalize target IP accordingly
	var protocol string
	var targetIP string

	if clientTCP.IP.To4() != nil {
		// Client is IPv4, use TCP4 protocol
		protocol = "TCP4"
		if targetTCP.IP.To4() != nil {
			// Target is also IPv4, use as-is
			targetIP = targetTCP.IP.String()
		} else {
			// Target is IPv6, but we need IPv4 for consistent protocol family
			// Use the IPv4 loopback if target is IPv6 loopback, otherwise use 127.0.0.1
			if targetTCP.IP.IsLoopback() {
				targetIP = "127.0.0.1"
			} else {
				// For non-loopback IPv6 targets, we could try to extract embedded IPv4
				// or fall back to a sensible IPv4 address based on the target
				targetIP = "127.0.0.1" // Safe fallback
			}
		}
	} else {
		// Client is IPv6, use TCP6 protocol
		protocol = "TCP6"
		if targetTCP.IP.To4() != nil {
			// Target is IPv4, convert to IPv6 representation
			targetIP = "::ffff:" + targetTCP.IP.String()
		} else {
			// Target is also IPv6, use as-is
			targetIP = targetTCP.IP.String()
		}
	}

	return fmt.Sprintf("PROXY %s %s %s %d %d\r\n",
		protocol,
		clientTCP.IP.String(),
		targetIP,
		clientTCP.Port,
		targetTCP.Port)
}

// NewSNIProxy creates a new SNI proxy instance
func NewSNIProxy(port int, remoteConfigURL, publicKey, localProxyAddr string, localProxyPort int, localOverrides []string, proxyProtocol bool, trustedUpstreams []string) (*SNIProxy, error) {
	ctx, cancel := context.WithCancel(context.Background())

	// Create local overrides map
	overridesMap := make(map[string]struct{})
	for _, domain := range localOverrides {
		if domain != "" {
			overridesMap[domain] = struct{}{}
		}
	}

	proxy := &SNIProxy{
		port:            port,
		cache:           cache.New(3*time.Second, 10*time.Minute),
		ctx:             ctx,
		cancel:          cancel,
		localProxyAddr:  localProxyAddr,
		localProxyPort:  localProxyPort,
		remoteConfigURL: remoteConfigURL,
		publicKey:       publicKey,
		proxyProtocol:   proxyProtocol,
		localSNIs:       make(map[string]struct{}),
		localOverrides:  overridesMap,
		activeTunnels:   make(map[string]*activeTunnel),
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		bufferPool: &sync.Pool{
			New: func() interface{} {
				buf := make([]byte, 32*1024)
				return &buf
			},
		},
	}

	proxy.SetTrustedUpstreams(ctx, trustedUpstreams)

	return proxy, nil
}

// trustedUpstreamLookupTimeout bounds each DNS lookup done by
// SetTrustedUpstreams so one slow name cannot stall a refresh.
const trustedUpstreamLookupTimeout = 5 * time.Second

// SetTrustedUpstreams replaces the set of upstreams allowed to send PROXY
// protocol headers. Each entry is a hostname or IP; hostnames are resolved now
// and their IPs trusted too. If a hostname fails to resolve, the IPs from its
// last successful lookup are kept. It is safe to call while the proxy is
// serving, but calls must not run concurrently with each other.
func (p *SNIProxy) SetTrustedUpstreams(ctx context.Context, upstreams []string) {
	p.trustedUpstreamsLock.RLock()
	previousIPs := p.trustedUpstreamIPs
	p.trustedUpstreamsLock.RUnlock()

	trusted := make(map[string]struct{})
	resolved := make(map[string][]string)

	for _, upstream := range upstreams {
		upstream = strings.TrimSpace(upstream)
		if upstream == "" {
			continue
		}
		trusted[upstream] = struct{}{}

		if ip := net.ParseIP(upstream); ip != nil {
			trusted[ip.String()] = struct{}{}
			continue
		}

		lookupCtx, cancel := context.WithTimeout(ctx, trustedUpstreamLookupTimeout)
		addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, upstream)
		cancel()

		var ips []string
		if err != nil {
			ips = previousIPs[upstream]
			logger.Warn("Failed to resolve trusted upstream %s, keeping %d previously resolved IPs: %v", upstream, len(ips), err)
		} else {
			for _, addr := range addrs {
				ips = append(ips, addr.IP.String())
			}
		}

		resolved[upstream] = ips
		for _, ip := range ips {
			trusted[ip] = struct{}{}
		}
	}

	p.trustedUpstreamsLock.Lock()
	p.trustedUpstreams = trusted
	p.trustedUpstreamIPs = resolved
	p.trustedUpstreamsLock.Unlock()
}

// hasTrustedUpstreams reports whether any upstream is trusted, so connections
// can skip PROXY protocol parsing entirely when none are configured.
func (p *SNIProxy) hasTrustedUpstreams() bool {
	p.trustedUpstreamsLock.RLock()
	defer p.trustedUpstreamsLock.RUnlock()
	return len(p.trustedUpstreams) > 0
}

func (p *SNIProxy) isTrustedUpstream(host string) bool {
	p.trustedUpstreamsLock.RLock()
	defer p.trustedUpstreamsLock.RUnlock()
	_, ok := p.trustedUpstreams[host]
	return ok
}

// SetInternalRoute makes connections whose SNI is exactly sni go to l
// instead of being routed. Call it before Start, once per name.
func (p *SNIProxy) SetInternalRoute(sni string, l *InternalListener) {
	if p.internalRoutes == nil {
		p.internalRoutes = make(map[string]*InternalListener)
	}
	p.internalRoutes[sni] = l
}

// handOffInternal passes the connection, with its peeked ClientHello, to the
// internal listener and waits until it is closed (or the proxy stops), so the
// connection keeps counting against the connection limits while in use.
func (p *SNIProxy) handOffInternal(l *InternalListener, conn net.Conn, clientReader io.Reader) {
	hc := newHandoffConn(conn, clientReader)
	if !l.deliver(hc) {
		return
	}
	metrics.RecordProxyRouteLookup("internal")
	select {
	case <-hc.done:
	case <-p.ctx.Done():
	}
}

// Start begins listening for connections
func (p *SNIProxy) Start() error {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", p.port))
	if err != nil {
		return fmt.Errorf("failed to listen on port %d: %w", p.port, err)
	}

	p.listener = listener
	logger.Debug("SNI Proxy listening on port %d", p.port)

	// Accept connections in a goroutine
	go p.acceptConnections()

	return nil
}

// Stop gracefully shuts down the proxy
func (p *SNIProxy) Stop() error {
	log.Println("Stopping SNI Proxy...")

	p.cancel()

	if p.listener != nil {
		p.listener.Close()
	}

	// Wait for all goroutines to finish with timeout
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		log.Println("All connections closed gracefully")
	case <-time.After(30 * time.Second):
		log.Println("Timeout waiting for connections to close")
	}

	log.Println("SNI Proxy stopped")
	return nil
}

// acceptConnections handles incoming connections
func (p *SNIProxy) acceptConnections() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.ctx.Done():
				return
			default:
				logger.Debug("Accept error: %v", err)
				continue
			}
		}

		if p.activeConnections.Load() >= maxSNIConnections {
			logger.Debug("Max concurrent SNI connections (%d) reached, rejecting connection from %s", maxSNIConnections, conn.RemoteAddr())
			metrics.RecordSNIConnection("rejected_max_connections")
			conn.Close()
			continue
		}

		remoteHost, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err != nil {
			remoteHost = conn.RemoteAddr().String()
		}

		counterVal, _ := p.perIPConnections.LoadOrStore(remoteHost, new(atomic.Int64))
		perIPCounter := counterVal.(*atomic.Int64)
		if perIPCounter.Load() >= maxSNIConnectionsPerIP {
			logger.Debug("Max concurrent SNI connections per IP (%d) reached for %s, rejecting connection", maxSNIConnectionsPerIP, remoteHost)
			metrics.RecordSNIConnection("rejected_per_ip_limit")
			conn.Close()
			continue
		}
		perIPCounter.Add(1)

		p.activeConnections.Add(1)
		metrics.RecordSNIActiveConnection(1)
		p.wg.Add(1)
		go func() {
			defer func() {
				if perIPCounter.Add(-1) == 0 {
					// Best-effort cleanup: only remove the map entry if it
					// still holds this exact counter (a concurrent new
					// connection from the same IP may have already bumped
					// it back up via LoadOrStore, or replaced it after a
					// prior race). Undercounting in that narrow race window
					// just means one connection isn't rate-limited briefly,
					// never unbounded growth.
					p.perIPConnections.CompareAndDelete(remoteHost, counterVal)
				}
			}()
			p.handleConnection(conn)
		}()
	}
}

// readClientHello reads and parses the TLS ClientHello message
func (p *SNIProxy) readClientHello(reader io.Reader) (*tls.ClientHelloInfo, error) {
	var hello *tls.ClientHelloInfo
	err := tls.Server(readOnlyConn{reader: reader}, &tls.Config{
		GetConfigForClient: func(argHello *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = new(tls.ClientHelloInfo)
			*hello = *argHello
			return nil, nil
		},
	}).Handshake()
	if hello == nil {
		return nil, err
	}
	return hello, nil
}

// peekClientHello reads the ClientHello while preserving the data for forwarding
func (p *SNIProxy) peekClientHello(reader io.Reader) (*tls.ClientHelloInfo, io.Reader, error) {
	peekedBytes := new(bytes.Buffer)
	hello, err := p.readClientHello(io.TeeReader(reader, peekedBytes))
	if err != nil {
		return nil, nil, err
	}
	return hello, io.MultiReader(peekedBytes, reader), nil
}

// extractSNI extracts the SNI hostname from the TLS ClientHello
func (p *SNIProxy) extractSNI(conn net.Conn) (string, io.Reader, error) {
	clientHello, clientReader, err := p.peekClientHello(conn)
	if err != nil {
		return "", nil, fmt.Errorf("failed to peek ClientHello: %w", err)
	}

	if clientHello.ServerName == "" {
		return "", clientReader, fmt.Errorf("no SNI hostname found in ClientHello")
	}

	return clientHello.ServerName, clientReader, nil
}

// handleConnection processes a single client connection
func (p *SNIProxy) handleConnection(clientConn net.Conn) {
	defer p.wg.Done()
	defer clientConn.Close()
	defer func() {
		p.activeConnections.Add(-1)
		metrics.RecordSNIActiveConnection(-1)
	}()

	metrics.RecordSNIConnection("accepted")

	logger.Debug("Accepted connection from %s", clientConn.RemoteAddr())

	// Check for PROXY protocol from trusted upstream
	var proxyInfo *ProxyProtocolInfo
	var actualClientConn net.Conn = clientConn

	if p.hasTrustedUpstreams() {
		var err error
		proxyInfo, actualClientConn, err = p.parseProxyProtocolHeader(clientConn)
		if err != nil {
			metrics.RecordSNIProxyProtocolParseError()
			logger.Debug("Failed to parse PROXY protocol: %v", err)
			return
		}
		if proxyInfo != nil {
			metrics.RecordSNITrustedProxyEvent("proxy_protocol_parsed")
			logger.Debug("Received PROXY protocol from trusted upstream: %s:%d -> %s:%d",
				proxyInfo.SrcIP, proxyInfo.SrcPort, proxyInfo.DestIP, proxyInfo.DestPort)
		} else {
			// No PROXY protocol detected, but connection is from trusted upstream
			// This is fine - treat as regular connection
			logger.Debug("No PROXY protocol detected from trusted upstream, treating as regular connection")
		}
	}

	// Set read timeout for SNI extraction
	if err := actualClientConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		logger.Debug("Failed to set read deadline: %v", err)
		return
	}

	// Extract SNI hostname
	clientHelloStart := time.Now()
	hostname, clientReader, err := p.extractSNI(actualClientConn)
	if err != nil {
		logger.Debug("SNI extraction failed: %v", err)
		return
	}
	metrics.RecordProxyTLSHandshake(time.Since(clientHelloStart).Seconds())

	if hostname == "" {
		log.Println("No SNI hostname found")
		return
	}

	logger.Debug("SNI hostname detected: %s", hostname)

	// Remove read timeout for normal operation
	if err := actualClientConn.SetReadDeadline(time.Time{}); err != nil {
		logger.Debug("Failed to clear read deadline: %v", err)
		return
	}

	if l, ok := p.internalRoutes[hostname]; ok {
		p.handOffInternal(l, actualClientConn, clientReader)
		return
	}

	route, err := p.getRoute(hostname, clientIP(clientConn.RemoteAddr(), proxyInfo))
	if err != nil {
		logger.Debug("Failed to get route for %s: %v", hostname, err)
		return
	}

	if route == nil {
		logger.Debug("No route found for hostname: %s", hostname)
		return
	}

	logger.Debug("Routing %s to %s:%d", hostname, route.TargetHost, route.TargetPort)

	// Connect to target server
	targetConn, err := net.DialTimeout("tcp",
		fmt.Sprintf("%s:%d", route.TargetHost, route.TargetPort),
		10*time.Second)
	if err != nil {
		logger.Debug("Failed to connect to target %s:%d: %v",
			route.TargetHost, route.TargetPort, err)
		return
	}
	defer targetConn.Close()

	logger.Debug("Connected to target: %s:%d", route.TargetHost, route.TargetPort)
	metrics.RecordActiveProxyConnection(1)
	defer metrics.RecordActiveProxyConnection(-1)

	// Send PROXY protocol header if enabled
	if p.proxyProtocol {
		var proxyHeader string
		if proxyInfo != nil {
			// Use original client info from PROXY protocol
			proxyHeader = p.buildProxyProtocolHeaderFromInfo(proxyInfo, targetConn.LocalAddr())
		} else {
			// Use direct client connection info
			proxyHeader = buildProxyProtocolHeader(clientConn.RemoteAddr(), targetConn.LocalAddr())
		}
		logger.Debug("Sending PROXY protocol header: %s", strings.TrimSpace(proxyHeader))

		if _, err := targetConn.Write([]byte(proxyHeader)); err != nil {
			logger.Debug("Failed to send PROXY protocol header: %v", err)
			return
		}
	}

	// Track this tunnel by SNI
	p.activeTunnelsLock.Lock()
	tunnel, ok := p.activeTunnels[hostname]
	if !ok {
		tunnel = &activeTunnel{}
		p.activeTunnels[hostname] = tunnel
	}
	tunnel.conns = append(tunnel.conns, actualClientConn)
	p.activeTunnelsLock.Unlock()

	defer func() {
		// Remove this conn from active tunnels
		p.activeTunnelsLock.Lock()
		if tunnel, ok := p.activeTunnels[hostname]; ok {
			newConns := make([]net.Conn, 0, len(tunnel.conns))
			for _, c := range tunnel.conns {
				if c != actualClientConn {
					newConns = append(newConns, c)
				}
			}
			if len(newConns) == 0 {
				delete(p.activeTunnels, hostname)
			} else {
				tunnel.conns = newConns
			}
		}
		p.activeTunnelsLock.Unlock()
	}()

	// Start bidirectional data transfer
	p.pipe(hostname, actualClientConn, targetConn, clientReader)
}

// clientIP returns the client's IP address without its port, taken from the
// PROXY protocol header when there was one.
func clientIP(remoteAddr net.Addr, proxyInfo *ProxyProtocolInfo) string {
	if proxyInfo != nil {
		return proxyInfo.SrcIP
	}
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		return remoteAddr.String()
	}
	return host
}

// getRoute retrieves routing information for a hostname and the client
// connecting to it
func (p *SNIProxy) getRoute(hostname, clientIP string) (*RouteRecord, error) {
	// Check local overrides first
	if _, isOverride := p.localOverrides[hostname]; isOverride {
		logger.Debug("Local override matched for hostname: %s", hostname)
		metrics.RecordProxyRouteLookup("local_override")
		return &RouteRecord{
			Hostname:   hostname,
			TargetHost: p.localProxyAddr,
			TargetPort: p.localProxyPort,
		}, nil
	}

	// Fast path: check if hostname is in localSNIs
	p.localSNIsLock.RLock()
	_, isLocal := p.localSNIs[hostname]
	p.localSNIsLock.RUnlock()
	if isLocal {
		metrics.RecordProxyRouteLookup("local")
		return &RouteRecord{
			Hostname:   hostname,
			TargetHost: p.localProxyAddr,
			TargetPort: p.localProxyPort,
		}, nil
	}

	// Check cache first
	if cached, found := p.cache.Get(hostname); found {
		if cached == nil {
			metrics.RecordProxyRouteLookup("cached_not_found")
			return nil, nil // Cached negative result
		}
		logger.Debug("Cache hit for hostname: %s", hostname)
		metrics.RecordProxyRouteLookup("cache_hit")
		return p.routeForClient(hostname, clientIP, cached.([]string)), nil
	}

	logger.Debug("Cache miss for hostname: %s, querying API", hostname)
	metrics.RecordProxyRouteLookup("cache_miss")

	// Query API with timeout
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()

	// Construct API URL (without hostname in path)
	apiURL := fmt.Sprintf("%s/gerbil/get-resolved-hostname", p.remoteConfigURL)

	// Create request body with hostname and public key
	requestBody := map[string]string{
		"hostname":  hostname,
		"publicKey": p.publicKey,
	}

	jsonBody, err := json.Marshal(requestBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request body: %w", err)
	}

	// Create HTTP request
	req, err := http.NewRequestWithContext(ctx, "POST", apiURL, bytes.NewBuffer(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	// Make HTTP request
	apiStart := time.Now()
	// Make HTTP request using reusable client
	resp, err := p.httpClient.Do(req)
	if err != nil {
		metrics.RecordSNIRouteAPIRequest("error")
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()
	metrics.RecordSNIRouteAPILatency(time.Since(apiStart).Seconds())

	if resp.StatusCode == http.StatusNotFound {
		metrics.RecordSNIRouteAPIRequest("not_found")
		// Cache negative result for shorter time (1 minute)
		p.cache.Set(hostname, nil, 1*time.Minute)
		return nil, nil
	}

	if resp.StatusCode != http.StatusOK {
		metrics.RecordSNIRouteAPIRequest("error")
		return nil, fmt.Errorf("API returned status %d", resp.StatusCode)
	}
	metrics.RecordSNIRouteAPIRequest("success")

	// Parse response
	var apiResponse RouteAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResponse); err != nil {
		return nil, fmt.Errorf("failed to decode API response: %w", err)
	}

	// Cache the endpoints rather than the selected route: the selection
	// depends on the client, and the cache is shared by all of them.
	p.cache.Set(hostname, apiResponse.Endpoints, cache.DefaultExpiration)
	logger.Debug("Cached endpoints for hostname: %s", hostname)

	return p.routeForClient(hostname, clientIP, apiResponse.Endpoints), nil
}

// routeForClient builds the route a client takes to a hostname served by
// endpoints. No endpoints means the hostname is served by the local node.
func (p *SNIProxy) routeForClient(hostname, clientIP string, endpoints []string) *RouteRecord {
	if len(endpoints) == 0 {
		logger.Debug("No endpoints for hostname: %s, using local node", hostname)
		return &RouteRecord{
			Hostname:   hostname,
			TargetHost: p.localProxyAddr,
			TargetPort: p.localProxyPort,
		}
	}

	// Select endpoint using consistent hashing for stickiness
	selectedEndpoint := p.selectStickyEndpoint(clientIP, endpoints)
	logger.Debug("Selected endpoint %s for hostname %s from client %s", selectedEndpoint, hostname, clientIP)
	return &RouteRecord{
		Hostname:   hostname,
		TargetHost: selectedEndpoint,
		TargetPort: 443, // Default HTTPS port
	}
}

// selectStickyEndpoint selects an endpoint using consistent hashing to ensure
// the same client always routes to the same endpoint for load balancing.
// clientIP must not include the port, which differs for every connection.
func (p *SNIProxy) selectStickyEndpoint(clientIP string, endpoints []string) string {
	if len(endpoints) == 0 {
		return p.localProxyAddr
	}
	if len(endpoints) == 1 {
		return endpoints[0]
	}

	// Use FNV hash for consistent selection based on client IP
	hash := fnv.New32a()
	hash.Write([]byte(clientIP))
	index := hash.Sum32() % uint32(len(endpoints))

	return endpoints[index]
}

// bufferedReader hides any io.WriterTo the wrapped reader implements (e.g.
// io.MultiReader, used by peekClientHello to replay the buffered
// ClientHello ahead of the raw connection). Without this, io.CopyBuffer
// bypasses the caller-supplied buffer entirely and lets WriteTo drive its
// own, uncapped allocations - defeating the point of bufferPool.
type bufferedReader struct {
	io.Reader
}

// bufferedWriter hides any io.ReaderFrom the wrapped writer implements (e.g.
// *net.TCPConn's splice/sendfile fast path). Without this, io.CopyBuffer
// bypasses the caller-supplied buffer here too, so each copy allocates and
// manages its own buffer regardless of what's pooled.
type bufferedWriter struct {
	io.Writer
}

// pipe handles bidirectional data transfer between connections
func (p *SNIProxy) pipe(hostname string, clientConn, targetConn net.Conn, clientReader io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)

	// closeOnce ensures we only close connections once
	var closeOnce sync.Once
	closeConns := func() {
		closeOnce.Do(func() {
			// Close both connections to unblock any pending reads
			clientConn.Close()
			targetConn.Close()
		})
	}

	// Copy data from client to target (using the buffered reader)
	go func() {
		defer wg.Done()
		defer closeConns()

		// Get buffer from pool and return when done
		bufPtr := p.bufferPool.Get().(*[]byte)
		defer func() {
			// Clear buffer before returning to pool to prevent data leakage
			clear(*bufPtr)
			p.bufferPool.Put(bufPtr)
		}()

		bytesCopied, err := io.CopyBuffer(bufferedWriter{targetConn}, bufferedReader{clientReader}, *bufPtr)
		metrics.RecordProxyBytesTransmitted("client_to_target", bytesCopied)
		if err != nil && err != io.EOF {
			logger.Debug("Copy client->target error: %v", err)
		}
	}()

	// Copy data from target to client
	go func() {
		defer wg.Done()
		defer closeConns()

		// Get buffer from pool and return when done
		bufPtr := p.bufferPool.Get().(*[]byte)
		defer func() {
			// Clear buffer before returning to pool to prevent data leakage
			clear(*bufPtr)
			p.bufferPool.Put(bufPtr)
		}()

		bytesCopied, err := io.CopyBuffer(bufferedWriter{clientConn}, bufferedReader{targetConn}, *bufPtr)
		metrics.RecordProxyBytesTransmitted("target_to_client", bytesCopied)
		if err != nil && err != io.EOF {
			logger.Debug("Copy target->client error: %v", err)
		}
	}()

	wg.Wait()
}

// GetCacheStats returns cache statistics
func (p *SNIProxy) GetCacheStats() (int, int) {
	return p.cache.ItemCount(), len(p.cache.Items())
}

// ClearCache clears all cached entries
func (p *SNIProxy) ClearCache() {
	p.cache.Flush()
	log.Println("Cache cleared")
}

// UpdateLocalSNIs updates the local SNIs and invalidates cache for changed domains
func (p *SNIProxy) UpdateLocalSNIs(fullDomains []string) {
	newSNIs := make(map[string]struct{})
	for _, domain := range fullDomains {
		newSNIs[domain] = struct{}{}
		// Invalidate any cached route for this domain
		p.cache.Delete(domain)
	}

	// Update localSNIs
	p.localSNIsLock.Lock()
	removed := make([]string, 0)
	for sni := range p.localSNIs {
		if _, stillLocal := newSNIs[sni]; !stillLocal {
			removed = append(removed, sni)
		}
	}
	p.localSNIs = newSNIs
	p.localSNIsLock.Unlock()

	logger.Debug("Updated local SNIs, added %d, removed %d", len(newSNIs), len(removed))

	// Terminate tunnels for removed SNIs
	if len(removed) > 0 {
		p.activeTunnelsLock.Lock()
		for _, sni := range removed {
			if tunnels, ok := p.activeTunnels[sni]; ok {
				for _, conn := range tunnels.conns {
					conn.Close()
				}
				delete(p.activeTunnels, sni)
				logger.Debug("Closed tunnels for SNI target change: %s", sni)
			}
		}
		p.activeTunnelsLock.Unlock()
	}
}
