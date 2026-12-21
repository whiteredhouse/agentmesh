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
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopedEgressRejectsInvalidUpstream(t *testing.T) {
	for _, raw := range []string{"https://proxy.example:3128", "http://", "http://proxy.example/path", "http://proxy.example/?q=1", "socks5://proxy.example:1080"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewScopedEgressProxy(ScopedEgressOptions{Upstream: u}); err == nil {
			t.Errorf("NewScopedEgressProxy accepted upstream %q", raw)
		}
	}
}

func TestScopedEgressStrictAddressAndSocketChecks(t *testing.T) {
	d, err := newScopedEgressDialer(nil)
	if err != nil {
		t.Fatal(err)
	}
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
	dialer, err := newScopedEgressDialer(nil)
	if err != nil {
		t.Fatal(err)
	}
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

func scopedUpstreamListener(t *testing.T) (net.Listener, *url.URL) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, &url.URL{Scheme: "http", Host: ln.Addr().String()}
}

func TestScopedEgressUpstreamCheckedAddress(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			ln, upstream := scopedUpstreamListener(t)
			upstream.User = url.UserPassword("fixture", "local-secret")
			asks := make(chan string, 1)
			done := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					done <- err
					return
				}
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					done <- fmt.Errorf("upstream CONNECT request: %v", err)
					return
				}
				wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture:local-secret"))
				if req.Header.Get("Proxy-Authorization") != wantAuth {
					done <- fmt.Errorf("upstream credential not forwarded")
					return
				}
				asks <- req.Host
				if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
					done <- err
					return
				}
				if method == http.MethodConnect {
					_, err = io.Copy(c, br)
				} else {
					inner, readErr := http.ReadRequest(br)
					if readErr != nil || inner.Host != "alpha.test" || inner.Header.Get("Proxy-Authorization") != "" {
						done <- fmt.Errorf("unexpected forwarded request: %v", readErr)
						return
					}
					_, err = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				}
				done <- err
			}()
			p := scopedGatewayWithUpstream(t, upstream, unexpectedScopedDirectDial)
			s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"alpha.test", "alpha.test:8443"}})
			port := "80"
			if method == http.MethodConnect {
				port = "8443"
				c, br := scopedTunnel(t, addr, s)
				scopedPing(t, c, br)
				_ = c.Close()
			} else {
				scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", http.StatusOK)
			}
			select {
			case got := <-asks:
				if got != net.JoinHostPort(scopedTestPublicIP.String(), port) {
					t.Fatalf("upstream CONNECT target %q was not the checked address", got)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream did not receive a connection")
			}
			p.RevokeSession(s.ID)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream fixture did not finish")
			}
		})
	}
}

func scopedStalledUpstream(t *testing.T) (*url.URL, <-chan struct{}, <-chan struct{}) {
	t.Helper()
	ln, upstream := scopedUpstreamListener(t)
	started, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		close(started)
		_, _ = io.Copy(io.Discard, br)
	}()
	return upstream, started, ended
}

func TestScopedEgressEndsUpstreamHandshake(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		for _, action := range []string{"revoke", "disconnect", "deadline"} {
			t.Run(method+"/"+action, func(t *testing.T) {
				upstream, started, ended := scopedStalledUpstream(t)
				p := scopedGatewayWithUpstream(t, upstream, unexpectedScopedDirectDial)
				policy := ScopedEgressPolicy{AllowHosts: []string{"alpha.test", "alpha.test:8443"}}
				if action == "deadline" {
					policy.Deadline = time.Now().Add(time.Second)
				}
				s, addr := scopedSession(t, p, policy)
				c := scopedSendPending(t, addr, s, method)
				scopedWait(t, started)
				switch action {
				case "revoke":
					p.RevokeSession(s.ID)
					scopedWait(t, s.Done)
				case "disconnect":
					_ = c.Close()
				case "deadline":
					scopedWait(t, s.Done)
				}
				scopedWait(t, ended)
			})
		}
	}
}

func TestScopedEgressUpstreamRetriesReachabilityFailuresOnly(t *testing.T) {
	for _, tc := range []struct {
		status, wantStatus, wantAttempts int
	}{
		{http.StatusBadGateway, http.StatusOK, 2},
		{http.StatusForbidden, http.StatusBadGateway, 1},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			// Inert test addresses, with all upstream traffic over local pipes.
			first := netip.MustParseAddr("2001:4860:4860::8888")
			firstAddr := net.JoinHostPort(first.String(), "80")
			secondAddr := net.JoinHostPort(scopedTestPublicIP.String(), "80")
			attempts := make(chan string, 2)
			p := scopedGatewayWithUpstream(t, &url.URL{Scheme: "http", Host: "fixture.invalid:8080"}, unexpectedScopedDirectDial)
			var lookups atomic.Int32
			p.dialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
				lookups.Add(1)
				return []netip.Addr{first, scopedTestPublicIP}, nil
			})
			p.dialer.dialProxy = func(context.Context, string, string) (net.Conn, error) {
				c, remote := net.Pipe()
				go func() {
					defer func() { _ = remote.Close() }()
					br := bufio.NewReader(remote)
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					attempts <- req.Host
					if req.Host == firstAddr {
						_, _ = fmt.Fprintf(remote, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", tc.status, http.StatusText(tc.status))
						return
					}
					if _, err := io.WriteString(remote, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
						return
					}
					if _, err := http.ReadRequest(br); err == nil {
						_, _ = io.WriteString(remote, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
					}
				}()
				return c, nil
			}
			s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"alpha.test"}})
			scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", tc.wantStatus)
			if lookups.Load() != 1 || len(attempts) != tc.wantAttempts {
				t.Fatalf("lookups=%d attempts=%d; want one lookup and %d attempts", lookups.Load(), len(attempts), tc.wantAttempts)
			}
			if got := <-attempts; got != firstAddr {
				t.Errorf("first CONNECT address = %q, want %q", got, firstAddr)
			}
			if tc.wantAttempts == 2 {
				if got := <-attempts; got != secondAddr {
					t.Errorf("fallback CONNECT address = %q, want %q", got, secondAddr)
				}
			}
		})
	}
}

func TestScopedUpstreamPreservesEarlyTunnelData(t *testing.T) {
	p := scopedGatewayWithUpstream(t, &url.URL{Scheme: "http", Host: "fixture.invalid:8080"}, unexpectedScopedDirectDial)
	fixtureDone := make(chan struct{})
	p.dialer.dialProxy = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, remote := net.Pipe()
		go func() {
			defer close(fixtureDone)
			defer func() { _ = remote.Close() }()
			br := bufio.NewReader(remote)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			// A single local pipe write makes the tunnel greeting available in
			// the same buffered read as the CONNECT response headers.
			if _, err := io.WriteString(remote, "HTTP/1.1 200 OK\r\n\r\nhello\n"); err != nil {
				return
			}
			_, _ = io.Copy(remote, br)
		}()
		return c, nil
	}
	s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"alpha.test:8443"}})
	c, br := scopedTunnel(t, addr, s)
	if greeting, err := br.ReadString('\n'); err != nil || greeting != "hello\n" {
		t.Fatalf("server-first greeting = %q, %v", greeting, err)
	}
	scopedPing(t, c, br)
	p.RevokeSession(s.ID)
	scopedWait(t, fixtureDone)
}
