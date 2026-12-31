package proxy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// newStickyTestProxy returns a proxy whose route API always answers with
// endpoints, and a counter of the API requests it made.
func newStickyTestProxy(t *testing.T, endpoints []string) (*SNIProxy, *atomic.Int64) {
	t.Helper()

	var requests atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(RouteAPIResponse{Endpoints: endpoints})
	}))
	t.Cleanup(api.Close)

	proxy, err := NewSNIProxy(8443, api.URL, "", "127.0.0.1", 443, nil, false, nil)
	if err != nil {
		t.Fatalf("Failed to create SNI proxy: %v", err)
	}
	t.Cleanup(proxy.cancel)

	return proxy, &requests
}

// TestClientIPIgnoresSourcePort checks that the key used to pick an endpoint
// is the client's address without its port, which differs per connection.
func TestClientIPIgnoresSourcePort(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr net.Addr
		proxyInfo  *ProxyProtocolInfo
		expected   string
	}{
		{
			name:       "direct IPv4",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 51000},
			expected:   "203.0.113.7",
		},
		{
			name:       "direct IPv6",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 51000},
			expected:   "2001:db8::7",
		},
		{
			name:       "PROXY protocol source wins over the upstream's address",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 51000},
			proxyInfo:  &ProxyProtocolInfo{SrcIP: "2001:db8::7", SrcPort: 52000},
			expected:   "2001:db8::7",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clientIP(tt.remoteAddr, tt.proxyInfo); got != tt.expected {
				t.Errorf("Expected %q, got %q", tt.expected, got)
			}
		})
	}
}

// TestGetRouteStickyAcrossCache checks that each client gets its own endpoint
// for a hostname and keeps it, whether the route comes from the API or from
// the cache, and whichever client caused the hostname to be cached.
func TestGetRouteStickyAcrossCache(t *testing.T) {
	const hostname = "app.example.com"
	proxy, requests := newStickyTestProxy(t, []string{"node-a", "node-b", "node-c"})

	// What every client gets when its own request fills the cache.
	const clients = 30
	expected := make(map[string]string, clients)
	used := make(map[string]struct{})
	for i := range clients {
		client := fmt.Sprintf("203.0.113.%d", i+1)
		proxy.cache.Flush()
		route, err := proxy.getRoute(hostname, client)
		if err != nil {
			t.Fatalf("getRoute failed: %v", err)
		}
		expected[client] = route.TargetHost
		used[route.TargetHost] = struct{}{}
	}
	if len(used) < 2 {
		t.Fatalf("Expected clients to be spread over the endpoints, all got %v", used)
	}

	// The same clients must get the same endpoints from one shared cache entry.
	proxy.cache.Flush()
	requests.Store(0)
	for client, want := range expected {
		route, err := proxy.getRoute(hostname, client)
		if err != nil {
			t.Fatalf("getRoute failed: %v", err)
		}
		if route.TargetHost != want {
			t.Errorf("Client %s moved from %s to %s", client, want, route.TargetHost)
		}
		if route.TargetPort != 443 {
			t.Errorf("Expected target port 443, got %d", route.TargetPort)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("Expected 1 API request for all clients, got %d", got)
	}
}

// TestGetRouteNoEndpointsUsesLocalNode checks that an empty endpoint list
// means the local node, also when it is read back from the cache.
func TestGetRouteNoEndpointsUsesLocalNode(t *testing.T) {
	proxy, requests := newStickyTestProxy(t, nil)
	proxy.localProxyPort = 8443

	for _, source := range []string{"API", "cache"} {
		route, err := proxy.getRoute("app.example.com", "203.0.113.7")
		if err != nil {
			t.Fatalf("getRoute from %s failed: %v", source, err)
		}
		if route == nil {
			t.Fatalf("Expected the local node from %s, got no route", source)
		}
		if route.TargetHost != "127.0.0.1" || route.TargetPort != 8443 {
			t.Errorf("Expected 127.0.0.1:8443 from %s, got %s:%d", source, route.TargetHost, route.TargetPort)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("Expected 1 API request, got %d", got)
	}
}
