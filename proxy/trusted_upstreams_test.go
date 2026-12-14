package proxy

import (
	"context"
	"testing"
)

func TestSetTrustedUpstreamsReplacesSet(t *testing.T) {
	p, err := NewSNIProxy(8443, "", "", "127.0.0.1", 443, nil, false, []string{"192.0.2.1", " 2001:db8::0:1 "})
	if err != nil {
		t.Fatalf("NewSNIProxy: %v", err)
	}

	if !p.hasTrustedUpstreams() {
		t.Fatal("expected trusted upstreams after construction")
	}
	if !p.isTrustedUpstream("192.0.2.1") {
		t.Error("192.0.2.1 should be trusted")
	}
	// IPv6 entries are matched in canonical form, which is what
	// net.SplitHostPort yields for a connection's remote address.
	if !p.isTrustedUpstream("2001:db8::1") {
		t.Error("2001:db8::1 should be trusted")
	}

	p.SetTrustedUpstreams(context.Background(), []string{"198.51.100.7"})
	if p.isTrustedUpstream("192.0.2.1") {
		t.Error("192.0.2.1 should no longer be trusted after replacement")
	}
	if !p.isTrustedUpstream("198.51.100.7") {
		t.Error("198.51.100.7 should be trusted after replacement")
	}

	p.SetTrustedUpstreams(context.Background(), nil)
	if p.hasTrustedUpstreams() {
		t.Error("expected no trusted upstreams after clearing")
	}
}

func TestSetTrustedUpstreamsKeepsIPsOnLookupFailure(t *testing.T) {
	p, err := NewSNIProxy(8443, "", "", "127.0.0.1", 443, nil, false, nil)
	if err != nil {
		t.Fatalf("NewSNIProxy: %v", err)
	}

	// Pretend an earlier refresh resolved this name. .invalid never
	// resolves (RFC 6761), so the next lookup fails.
	const name = "gerbil-node.invalid"
	p.trustedUpstreamIPs = map[string][]string{name: {"203.0.113.5"}}

	p.SetTrustedUpstreams(context.Background(), []string{name})
	if !p.isTrustedUpstream("203.0.113.5") {
		t.Error("previously resolved IP should stay trusted when the lookup fails")
	}
	if !p.isTrustedUpstream(name) {
		t.Error("the name itself should stay trusted")
	}

	// Once the name is dropped from the list its old IPs go with it.
	p.SetTrustedUpstreams(context.Background(), []string{"192.0.2.1"})
	if p.isTrustedUpstream("203.0.113.5") {
		t.Error("IP of a removed upstream should no longer be trusted")
	}
}
