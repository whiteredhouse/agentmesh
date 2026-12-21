// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package node

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopedEgressStrictAddressAndSocketChecks(t *testing.T) {
	d := newScopedEgressDialer()
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "100.64.0.1", "fd00::1", "::ffff:127.0.0.1"} {
		if _, err := d.checked(t.Context(), ip, 443); err == nil {
			t.Errorf("strict address policy accepted protected address %s", ip)
		}
	}
	if _, err := d.checked(t.Context(), scopedTestPublicIP.String(), 443); err != nil {
		t.Fatalf("guard refused the fixture's global address: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if c, err := d.dialDirect(ctx, "tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("socket control did not refuse the protected local fixture")
	}
}

func unexpectedScopedDirectDial(context.Context, string, string) (net.Conn, error) {
	return nil, fmt.Errorf("unexpected direct connection")
}

func scopedSendPending(t *testing.T, addr string, s ScopedEgressSession, method string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	auth := base64.StdEncoding.EncodeToString([]byte("sandbox:" + s.Credential))
	target, host, extra := "http://alpha.test/", "alpha.test", ""
	if method == http.MethodConnect {
		target, host = "alpha.test:8443", "alpha.test:8443"
	}
	if method == http.MethodPost {
		extra = "Content-Length: 1000\r\n"
	}
	if _, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n%s\r\n", method, target, host, auth, extra); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestScopedEgressRetriesValidatedAddresses(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(site.Close)
	// The addresses are inert fixture values. Successful dials are redirected
	// to the local test server and never contact the address on the internet.
	first := netip.MustParseAddr("2001:4860:4860::8888")
	attempts := make(chan string, 2)
	p := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		attempts <- address
		if address == net.JoinHostPort(first.String(), "80") {
			return nil, errors.New("fixture address unavailable")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	var lookups atomic.Int32
	p.dialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		lookups.Add(1)
		return []netip.Addr{first, scopedTestPublicIP}, nil
	})
	decisions := make(chan ScopedEgressDecision, 2)
	p.onDecision = func(d ScopedEgressDecision) { decisions <- d }
	s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"alpha.test"}})
	scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", http.StatusOK)
	if lookups.Load() != 1 || len(attempts) != 2 {
		t.Fatalf("lookups=%d attempts=%d, want one lookup and two dials", lookups.Load(), len(attempts))
	}
	if got := <-attempts; got != net.JoinHostPort(first.String(), "80") {
		t.Errorf("first attempt = %q", got)
	}
	want := net.JoinHostPort(scopedTestPublicIP.String(), "80")
	if got := <-attempts; got != want {
		t.Errorf("fallback attempt = %q, want %q", got, want)
	}
	if d := <-decisions; !d.Allowed || d.Address != want {
		t.Errorf("successful decision = %+v, want the actual fallback address", d)
	}
}

func TestScopedEgressReservesDeadlineForAddressFallback(t *testing.T) {
	dialer := newScopedEgressDialer()
	first := netip.MustParseAddr("2001:4860:4860::8888")
	dialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{first, scopedTestPublicIP}, nil
	})
	dialer.dialDirect = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == net.JoinHostPort(first.String(), "80") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		c, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		return c, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	c, address, err := dialer.dial(ctx, "alpha.test", 80, func(c net.Conn) (net.Conn, error) { return c, nil })
	if err != nil {
		t.Fatalf("first address consumed the entire dial deadline: %v", err)
	}
	defer func() { _ = c.Close() }()
	if address != netip.AddrPortFrom(scopedTestPublicIP, 80) {
		t.Errorf("successful address = %s", address)
	}
}
