// Copyright 2026 agentiscale contributors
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

func TestScopedGatewayPreservesAdministratorPorts(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(site.Close)
	for _, tc := range []struct {
		name, method, target, explicit string
	}{
		{"forward", http.MethodGet, "http://alpha.test:443/", "alpha.test:443"},
		{"connect", http.MethodConnect, "alpha.test:80", "alpha.test:80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, explicit := range []bool{false, true} {
				t.Run(fmt.Sprintf("explicit=%t", explicit), func(t *testing.T) {
					var dials atomic.Int32
					rt := prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
						dials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
					})
					allow, status := "alpha.test", http.StatusForbidden
					if explicit {
						allow, status = tc.explicit, http.StatusOK
					}
					rt.nodeConfig.Gateway.EgressProxy.AllowHosts = []string{allow}
					s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
					if tc.method == http.MethodGet {
						prototypeStatus(t, prototypeClient(addr, s.Credential), tc.target, status)
					} else {
						conn, err := net.DialTimeout("tcp", addr, time.Second)
						if err != nil {
							t.Fatal(err)
						}
						defer conn.Close()
						_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
						encoded := base64.StdEncoding.EncodeToString([]byte("run:" + s.Credential))
						req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: tc.target}, Host: tc.target, Header: make(http.Header)}
						req.Header.Set("Proxy-Authorization", "Basic "+encoded)
						if err := req.Write(conn); err != nil {
							t.Fatal(err)
						}
						resp, err := http.ReadResponse(bufio.NewReader(conn), req)
						if err != nil {
							t.Fatal(err)
						}
						if resp.StatusCode != status {
							t.Errorf("CONNECT status = %d, want %d", resp.StatusCode, status)
						}
					}
					if !explicit && dials.Load() != 0 {
						t.Error("administrator ceiling refusal reached the dialer")
					}
				})
			}
		})
	}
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
	rt := prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		attempts <- address
		if address == net.JoinHostPort(first.String(), "80") {
			return nil, errors.New("fixture address unavailable")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	var lookups atomic.Int32
	rt.scopedDialer.resolver = prototypeResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		lookups.Add(1)
		return []netip.Addr{first, prototypeCheckedIP}, nil
	})
	decisions := make(chan ProxyDecision, 2)
	rt.proxyDecisionLog = func(d ProxyDecision) { decisions <- d }
	s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
	prototypeStatus(t, prototypeClient(addr, s.Credential), "http://alpha.test/", http.StatusOK)
	if lookups.Load() != 1 || len(attempts) != 2 {
		t.Fatalf("lookups=%d attempts=%d, want one lookup and two dials", lookups.Load(), len(attempts))
	}
	if got := <-attempts; got != net.JoinHostPort(first.String(), "80") {
		t.Errorf("first attempt = %q", got)
	}
	want := net.JoinHostPort(prototypeCheckedIP.String(), "80")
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
	dialer.resolver = prototypeResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{first, prototypeCheckedIP}, nil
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
	defer c.Close()
	if address != netip.AddrPortFrom(prototypeCheckedIP, 80) {
		t.Errorf("successful address = %s", address)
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
			secondAddr := net.JoinHostPort(prototypeCheckedIP.String(), "80")
			attempts := make(chan string, 2)
			rt := prototypeGatewayWithUpstream(t, &url.URL{Scheme: "http", Host: "fixture.invalid:8080"}, unexpectedPrototypeDirectDial)
			var lookups atomic.Int32
			rt.scopedDialer.resolver = prototypeResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
				lookups.Add(1)
				return []netip.Addr{first, prototypeCheckedIP}, nil
			})
			rt.scopedDialer.dialProxy = func(context.Context, string, string) (net.Conn, error) {
				c, remote := net.Pipe()
				go func() {
					defer remote.Close()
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
			s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
			prototypeStatus(t, prototypeClient(addr, s.Credential), "http://alpha.test/", tc.wantStatus)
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

func TestScopedSessionRejectsPIDBindingDuringRevocation(t *testing.T) {
	rt := prototypeGateway(t, unexpectedPrototypeDirectDial)
	session, err := rt.PrepareProxySession(&api.CreateWrapSessionRequest{EnableProxy: true}, ProxySessionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	const initialPID, attemptedPID = 12345, 12346
	if err := rt.BindWrapSessionPID(session.ID, initialPID); err != nil {
		t.Fatal(err)
	}
	rt.sessMu.RLock()
	scope := rt.sessions[session.ID].proxyScope
	rt.sessMu.RUnlock()
	if !scope.begin() {
		t.Fatal("could not hold the test session open")
	}
	release := sync.OnceFunc(scope.active.Done)
	defer release()
	revoked := make(chan struct{})
	go func() { rt.RevokeWrapSession(session.ID); close(revoked) }()
	// The life context is canceled only after the native revoke has cleaned up
	// PID tracking; the held request prevents it from removing the session.
	prototypeWait(t, scope.life.Done())
	if err := rt.BindWrapSessionPID(session.ID, attemptedPID); err == nil {
		t.Error("PID binding to a draining session succeeded")
	}
	release()
	prototypeWait(t, revoked)
	rt.sessMu.RLock()
	defer rt.sessMu.RUnlock()
	if rt.wrappedPIDs[initialPID] != 0 || rt.wrappedPIDs[attemptedPID] != 0 {
		t.Errorf("stale PID tracking after revocation: %v", rt.wrappedPIDs)
	}
}

func TestScopedGatewayRevokesOnListenerFailure(t *testing.T) {
	rt := prototypeGateway(t, unexpectedPrototypeDirectDial)
	session, err := rt.PrepareProxySession(&api.CreateWrapSessionRequest{EnableProxy: true}, ProxySessionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.BindProxySession(session.ID, ln); err != nil {
		t.Fatal(err)
	}
	// Closing the underlying listener simulates unexpected permanent failure,
	// without asking the session revocation path to do it.
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	prototypeWait(t, session.Done)
	if _, ok := rt.lookupProxyToken(session.Credential); ok {
		t.Error("listener termination left the session credential usable")
	}
}

func TestScopedUpstreamPreservesEarlyTunnelData(t *testing.T) {
	rt := prototypeGatewayWithUpstream(t, &url.URL{Scheme: "http", Host: "fixture.invalid:8080"}, unexpectedPrototypeDirectDial)
	fixtureDone := make(chan struct{})
	rt.scopedDialer.dialProxy = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, remote := net.Pipe()
		go func() {
			defer close(fixtureDone)
			defer remote.Close()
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
	s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test:8443"}})
	c, br := prototypeTunnel(t, addr, s)
	if greeting, err := br.ReadString('\n'); err != nil || greeting != "hello\n" {
		t.Fatalf("server-first greeting = %q, %v", greeting, err)
	}
	prototypePing(t, c, br)
	rt.RevokeWrapSession(s.ID)
	prototypeWait(t, fixtureDone)
}
