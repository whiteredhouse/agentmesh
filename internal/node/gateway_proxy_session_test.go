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
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/google/agentmesh/api"
)

// Only a synthetic address assertion. Every successful test dial is redirected
// to a fixture by scopedGateway; the address is never contacted.
var scopedTestPublicIP = netip.MustParseAddr("93.184.216.34")

type scopedResolverFunc func(context.Context, string) ([]netip.Addr, error)

func (f scopedResolverFunc) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	return f(ctx, host)
}

func scopedGateway(t *testing.T, dial func(context.Context, string, string) (net.Conn, error)) *GatewayRuntime {
	return scopedGatewayWithUpstream(t, nil, dial)
}

func scopedGatewayWithUpstream(t *testing.T, upstream *url.URL, dial func(context.Context, string, string) (net.Conn, error)) *GatewayRuntime {
	t.Helper()
	rt, err := NewGatewayRuntime(t.Context(), GatewayRuntimeOptions{ProxyUpstream: upstream, NodeConfig: &NodeConfigComplete{Gateway: api.GatewayConfig{
		Mode:        "public",
		EgressProxy: api.GatewayEgressProxyConfig{Enabled: true, AllowHosts: []string{"alpha.test", "beta.test", "alpha.test:8443", "beta.test:8443", "metadata.google.internal", "example.com"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })
	// All successful outbound test traffic goes to an in-process fixture.
	rt.scopedDialer.dialDirect = dial
	rt.scopedDialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{scopedTestPublicIP}, nil
	})
	return rt
}

func scopedSession(t *testing.T, rt *GatewayRuntime, policy ProxySessionPolicy) (ProxySession, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	s, err := rt.ServeProxySession(ln, &api.CreateWrapSessionRequest{Client: "test", EnableProxy: true}, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.RevokeWrapSession(s.ID) })
	return s, addr
}

func scopedClient(addr, credential string) *http.Client {
	u := &url.URL{Scheme: "http", Host: addr, User: url.UserPassword("sandbox", credential)}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}, Timeout: 5 * time.Second}
}

func scopedStatus(t *testing.T, c *http.Client, target string, want int) {
	t.Helper()
	resp, err := c.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		t.Fatalf("request to %s got %d, want %d", target, resp.StatusCode, want)
	}
}

func TestProxySessionPolicyAndListener(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	rt := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	allow := []string{"alpha.test"}
	a, addrA := scopedSession(t, rt, ProxySessionPolicy{AllowHosts: allow})
	b, addrB := scopedSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"beta.test"}})
	allow[0] = "beta.test"
	scopedStatus(t, scopedClient(addrA, a.Credential), "http://alpha.test/", 200)
	scopedStatus(t, scopedClient(addrA, a.Credential), "http://beta.test/", 403)
	scopedStatus(t, scopedClient(addrA, b.Credential), "http://beta.test/", 407)
	scopedStatus(t, scopedClient(addrB, b.Credential), "http://beta.test/", 200)
	scopedStatus(t, scopedClient(addrB, ""), "http://beta.test/", 407)
	// The native credential is also restricted to its attached listener.
	r := httptest.NewRequest(http.MethodGet, "http://alpha.test/", nil)
	r.Header.Set("Proxy-Authorization", "Bearer "+a.Credential)
	w := httptest.NewRecorder()
	withGatewayProxy(rt, "", http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != http.StatusProxyAuthRequired {
		t.Fatalf("scoped credential on the shared handler got %d, want 407", w.Code)
	}
	empty, emptyAddr := scopedSession(t, rt, ProxySessionPolicy{})
	// Even if the node allows a host, an empty session policy denies it.
	scopedStatus(t, scopedClient(emptyAddr, empty.Credential), "http://alpha.test/", 403)
}

func scopedTunnel(t *testing.T, addr string, s ProxySession) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte("sandbox:" + s.Credential))
	_, err = fmt.Fprintf(c, "CONNECT alpha.test:8443 HTTP/1.1\r\nHost: alpha.test:8443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response = %v, %v", resp, err)
	}
	return c, br
}

func scopedPing(t *testing.T, c net.Conn, br *bufio.Reader) {
	t.Helper()
	if _, err := io.WriteString(c, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := br.ReadString('\n'); err != nil || got != "ping\n" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func scopedEchoDial(closed chan<- chan struct{}) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		client, remote := net.Pipe()
		done := make(chan struct{})
		closed <- done
		go func() {
			defer close(done)
			defer func() { _ = remote.Close() }()
			_, _ = io.Copy(remote, remote)
		}()
		return client, nil
	}
}

func scopedWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connection or request did not close")
	}
}

func TestProxySessionRevokesOnlyItsTunnels(t *testing.T) {
	closed := make(chan chan struct{}, 2)
	rt := scopedGateway(t, scopedEchoDial(closed))
	sessionsBefore := scopedSessionGauge(t)
	policy := ProxySessionPolicy{AllowHosts: []string{"alpha.test:8443"}}
	a, addrA := scopedSession(t, rt, policy)
	b, addrB := scopedSession(t, rt, policy)
	if got := scopedSessionGauge(t) - sessionsBefore; got != 2 {
		t.Fatalf("agentmesh_gateway_scoped_proxy_sessions grew by %v after two sessions, want 2", got)
	}
	ca, ra := scopedTunnel(t, addrA, a)
	scopedPing(t, ca, ra)
	aClosed := <-closed
	cb, rb := scopedTunnel(t, addrB, b)
	scopedPing(t, cb, rb)
	bClosed := <-closed
	var revokes sync.WaitGroup
	for range 4 {
		revokes.Go(func() { rt.RevokeWrapSession(a.ID) })
	}
	revokes.Wait()
	scopedWait(t, a.Done)
	scopedWait(t, aClosed)
	if _, err := ra.ReadByte(); err == nil {
		t.Fatal("revoked tunnel remained open")
	}
	if c, err := net.DialTimeout("tcp", addrA, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("revoked listener remained open")
	}
	if got := scopedSessionGauge(t) - sessionsBefore; got != 1 {
		t.Fatalf("agentmesh_gateway_scoped_proxy_sessions is %v above its start after one revoke, want 1", got)
	}
	scopedPing(t, cb, rb)
	rt.RevokeWrapSession(b.ID)
	scopedWait(t, bClosed)
	if got := scopedSessionGauge(t) - sessionsBefore; got != 0 {
		t.Fatalf("agentmesh_gateway_scoped_proxy_sessions is %v above its start after both revokes, want 0", got)
	}
}

func scopedSessionGauge(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := scopedProxySessions.Write(&m); err != nil {
		t.Fatalf("read agentmesh_gateway_scoped_proxy_sessions: %v", err)
	}
	return m.GetGauge().GetValue()
}

func TestProxySessionDeadline(t *testing.T) {
	closed := make(chan chan struct{}, 1)
	rt := scopedGateway(t, scopedEchoDial(closed))
	s, addr := scopedSession(t, rt, ProxySessionPolicy{
		AllowHosts: []string{"alpha.test:8443"}, Deadline: time.Now().Add(time.Second),
	})
	c, br := scopedTunnel(t, addr, s)
	scopedPing(t, c, br)
	remoteClosed := <-closed
	scopedWait(t, s.Done)
	scopedWait(t, remoteClosed)
}

func TestProxySessionExpiredAtServe(t *testing.T) {
	rt := scopedGateway(t, func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("unexpected dial")
	})
	s, addr := scopedSession(t, rt, ProxySessionPolicy{Deadline: time.Now().Add(-time.Second)})
	scopedWait(t, s.Done)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("expired session listener remained open")
	}
}

func TestProxySessionRevokesForwardedResponse(t *testing.T) {
	started, ended := make(chan struct{}), make(chan struct{})
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		defer close(ended)
		_, _ = io.WriteString(w, "response")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(site.Close)
	rt := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	s, addr := scopedSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		resp, err := scopedClient(addr, s.Credential).Get("http://alpha.test/")
		if err == nil {
			defer func() { _ = resp.Body.Close() }()
			_, _ = io.Copy(io.Discard, resp.Body)
		}
	}()
	scopedWait(t, started)
	rt.RevokeWrapSession(s.ID)
	scopedWait(t, ended)
	scopedWait(t, clientDone)
}

func TestProxySessionEndsForwardDial(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoke=%t", revoke), func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			rt := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
				close(started)
				<-ctx.Done()
				close(ended)
				return nil, ctx.Err()
			})
			s, addr := scopedSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://alpha.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				resp, err := scopedClient(addr, s.Credential).Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			scopedWait(t, started)
			if revoke {
				rt.RevokeWrapSession(s.ID)
				select {
				case <-ended:
				default:
					t.Fatal("revocation returned with a pending dial")
				}
			} else {
				cancel()
			}
			scopedWait(t, ended)
			scopedWait(t, finished)
		})
	}
}

func TestScopedEgressAddressPolicyAndAudit(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	dialed := make(chan string, 8)
	rt := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed <- address
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	decisions := make(chan ProxyDecision, 8)
	rt.proxyDecisionLog = func(d ProxyDecision) { decisions <- d }
	allowedBefore := counterValue(t, scopedProxyDecisionsTotal.WithLabelValues("allow", "allowed"))
	refusedBefore := counterValue(t, scopedProxyDecisionsTotal.WithLabelValues("deny", "dial_refused"))
	metadataBefore := counterValue(t, scopedProxyDecisionsTotal.WithLabelValues("deny", "cloud_metadata_denied"))
	var mu sync.Mutex
	lookups := map[string]int{}
	rt.scopedDialer.resolver = scopedResolverFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		lookups[host]++
		if host == "alpha.test" && lookups[host] == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), scopedTestPublicIP}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	})
	s, addr := scopedSession(t, rt, ProxySessionPolicy{
		Owner: "owner-A", Labels: map[string]string{"workload": "w-A"},
		AllowHosts: []string{"alpha.test", "beta.test", "metadata.google.internal"},
	})
	c := scopedClient(addr, s.Credential)
	scopedStatus(t, c, "http://alpha.test/", http.StatusOK)
	if got := <-dialed; got != net.JoinHostPort(scopedTestPublicIP.String(), "80") {
		t.Fatalf("dialled %q, want checked address", got)
	}
	allowed := <-decisions
	if allowed.Status != http.StatusOK || allowed.ResponseStatus != http.StatusOK {
		t.Fatalf("allowed decision statuses = %d/%d, want 200/200", allowed.Status, allowed.ResponseStatus)
	}
	if !allowed.Allowed || allowed.Owner != "owner-A" || allowed.Labels["workload"] != "w-A" || allowed.SessionID != s.ID || allowed.Method != http.MethodGet || allowed.Destination != "alpha.test:80" || allowed.Address != net.JoinHostPort(scopedTestPublicIP.String(), "80") {
		t.Fatalf("allowed decision lacks attribution: %+v", allowed)
	}
	scopedStatus(t, c, "http://beta.test/", http.StatusBadGateway)
	if denied := <-decisions; denied.Allowed || denied.Reason != "dial_refused" || denied.Address != "" {
		t.Fatalf("address refusal was not audited: %+v", denied)
	}
	scopedStatus(t, c, "http://metadata.google.internal/", http.StatusForbidden)
	if denied := <-decisions; denied.Allowed || denied.Reason != "cloud_metadata_denied" {
		t.Fatalf("metadata refusal was not audited: %+v", denied)
	}
	scopedStatus(t, c, "http://alpha.test/", http.StatusBadGateway)
	<-decisions
	mu.Lock()
	defer mu.Unlock()
	if lookups["alpha.test"] != 2 || lookups["beta.test"] != 1 || lookups["metadata.google.internal"] != 0 {
		t.Fatalf("unexpected lookup counts: %v", lookups)
	}
	for _, c := range []struct {
		outcome, reason string
		before, want    float64
	}{
		{"allow", "allowed", allowedBefore, 1},
		{"deny", "dial_refused", refusedBefore, 2},
		{"deny", "cloud_metadata_denied", metadataBefore, 1},
	} {
		if got := counterValue(t, scopedProxyDecisionsTotal.WithLabelValues(c.outcome, c.reason)) - c.before; got != c.want {
			t.Errorf("agentmesh_gateway_scoped_proxy_decisions_total{outcome=%q,reason=%q} grew by %v, want %v", c.outcome, c.reason, got, c.want)
		}
	}
	select {
	case address := <-dialed:
		t.Fatalf("unexpected additional dial to %q", address)
	default:
	}
}

func TestScopedEgressAllowlistPorts(t *testing.T) {
	var allow []egressAllowHost
	for _, entry := range []string{"alpha.test", "*.beta.test", "other.test:8443"} {
		a, err := parseEgressAllowHost(entry)
		if err != nil {
			t.Fatalf("parseEgressAllowHost(%q): %v", entry, err)
		}
		allow = append(allow, a)
	}
	scope := &proxySessionScope{allow: allow}
	for _, test := range []struct {
		host string
		port int
		want bool
	}{
		{"alpha.test", 80, true}, {"alpha.test", 443, true}, {"alpha.test", 8443, false},
		{"sub.beta.test", 443, true}, {"beta.test", 443, false},
		{"other.test", 8443, true}, {"other.test", 443, false},
	} {
		if scope.allows(test.host, test.port) != test.want {
			t.Errorf("allowlist decision for %s:%d was incorrect", test.host, test.port)
		}
	}
}

func TestScopedEgressTLSRemainsEndToEnd(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	rt := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	s, addr := scopedSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"example.com"}})
	tr := site.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr, User: url.UserPassword("sandbox", s.Credential)})
	defer tr.CloseIdleConnections()
	scopedStatus(t, &http.Client{Transport: tr, Timeout: 3 * time.Second}, "https://example.com/", http.StatusOK)
}

func TestScopedEgressRevokeEndsLookup(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			rt := scopedGateway(t, unexpectedScopedDirectDial)
			rt.scopedDialer.resolver = scopedResolverFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
				close(started)
				<-ctx.Done()
				close(ended)
				return nil, ctx.Err()
			})
			s, addr := scopedSession(t, rt, ProxySessionPolicy{Owner: "owner-lookup", AllowHosts: []string{"alpha.test", "alpha.test:8443"}})
			scopedSendPending(t, addr, s, method)
			scopedWait(t, started)
			rt.RevokeProxySessions("owner-lookup")
			select {
			case <-ended:
			default:
				t.Fatal("revocation returned with DNS lookup pending")
			}
			scopedWait(t, s.Done)
		})
	}
}

// The load fixture speaks HTTP on port 80 and echoes a raw tunnel on 8443.
// Both stay connected until the session closes them.
func serveScopedLoad(c net.Conn, br *bufio.Reader, port string, done chan struct{}) {
	defer close(done)
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if port == "8443" {
		_, _ = io.Copy(c, br)
		return
	}
	if _, err := http.ReadRequest(br); err != nil {
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nstreaming\n"); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, br)
}

func TestScopedEgressRevokeUnderLoad(t *testing.T) {
	for _, upstreamEnabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("upstream=%t", upstreamEnabled), func(t *testing.T) {
			closed := make(chan chan struct{}, 16)
			var rt *GatewayRuntime
			if upstreamEnabled {
				ln, upstream := scopedUpstreamListener(t)
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						go func() {
							br := bufio.NewReader(c)
							req, err := http.ReadRequest(br)
							if err != nil {
								_ = c.Close()
								return
							}
							_, port, err := net.SplitHostPort(req.Host)
							if err != nil {
								_ = c.Close()
								return
							}
							done := make(chan struct{})
							closed <- done
							if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
								_ = c.Close()
								close(done)
								return
							}
							serveScopedLoad(c, br, port, done)
						}()
					}
				}()
				rt = scopedGatewayWithUpstream(t, upstream, unexpectedScopedDirectDial)
			} else {
				rt = scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
					_, port, err := net.SplitHostPort(address)
					if err != nil {
						return nil, err
					}
					c, remote := net.Pipe()
					done := make(chan struct{})
					closed <- done
					go serveScopedLoad(remote, bufio.NewReader(remote), port, done)
					return c, nil
				})
			}
			policy := ProxySessionPolicy{Owner: "owner-A", AllowHosts: []string{"alpha.test", "alpha.test:8443"}}
			a, addrA := scopedSession(t, rt, policy)
			a2, addrA2 := scopedSession(t, rt, policy)
			policy.Owner = "owner-B"
			b, addrB := scopedSession(t, rt, policy)
			var aClosed []chan struct{}
			var readers []*bufio.Reader
			var bodies []io.ReadCloser
			for i := range 6 {
				s, addr := a, addrA
				if i%2 == 0 {
					s, addr = a2, addrA2
				}
				c, br := scopedTunnel(t, addr, s)
				scopedPing(t, c, br)
				readers = append(readers, br)
				aClosed = append(aClosed, <-closed)
				resp, err := scopedClient(addr, s.Credential).Get("http://alpha.test/")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(resp.Body, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				bodies = append(bodies, resp.Body)
				aClosed = append(aClosed, <-closed)
			}
			bc, br := scopedTunnel(t, addrB, b)
			scopedPing(t, bc, br)
			bClosed := <-closed
			var revokes sync.WaitGroup
			for range 4 {
				revokes.Go(func() {
					rt.RevokeProxySessions("owner-A")
					select {
					case <-a.Done:
					default:
						t.Error("revocation returned before owner A's first session closed")
					}
					select {
					case <-a2.Done:
					default:
						t.Error("revocation returned before owner A's second session closed")
					}
				})
			}
			revokes.Wait()
			for _, done := range aClosed {
				scopedWait(t, done)
			}
			for _, reader := range readers {
				if _, err := reader.ReadByte(); err == nil {
					t.Error("revoked tunnel remained open")
				}
			}
			for _, body := range bodies {
				_, _ = io.ReadAll(body)
				_ = body.Close()
			}
			scopedPing(t, bc, br)
			rt.RevokeProxySessions("owner-B")
			scopedWait(t, bClosed)
		})
	}
}

func TestScopedEgressDeadlineRevokeRace(t *testing.T) {
	rt := scopedGateway(t, unexpectedScopedDirectDial)
	for i := range 30 {
		s, addr := scopedSession(t, rt, ProxySessionPolicy{Deadline: time.Now().Add(time.Duration(i%3-1) * time.Microsecond)})
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() { rt.RevokeWrapSession(s.ID) })
		}
		wg.Wait()
		scopedWait(t, s.Done)
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			t.Fatal("deadline and concurrent revoke left a listener open")
		}
	}
}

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
					rt := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
						dials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
					})
					allow, status := "alpha.test", http.StatusForbidden
					if explicit {
						allow, status = tc.explicit, http.StatusOK
					}
					rt.nodeConfig.Gateway.EgressProxy.AllowHosts = []string{allow}
					s, addr := scopedSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
					if tc.method == http.MethodGet {
						scopedStatus(t, scopedClient(addr, s.Credential), tc.target, status)
					} else {
						conn, err := net.DialTimeout("tcp", addr, time.Second)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = conn.Close() }()
						_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
						encoded := base64.StdEncoding.EncodeToString([]byte("sandbox:" + s.Credential))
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

func TestScopedSessionRejectsPIDBindingDuringRevocation(t *testing.T) {
	rt := scopedGateway(t, unexpectedScopedDirectDial)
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
	scopedWait(t, scope.life.Done())
	if err := rt.BindWrapSessionPID(session.ID, attemptedPID); err == nil {
		t.Error("PID binding to a draining session succeeded")
	}
	release()
	scopedWait(t, revoked)
	rt.sessMu.RLock()
	defer rt.sessMu.RUnlock()
	if rt.wrappedPIDs[initialPID] != 0 || rt.wrappedPIDs[attemptedPID] != 0 {
		t.Errorf("stale PID tracking after revocation: %v", rt.wrappedPIDs)
	}
}

func TestScopedGatewayRevokesOnListenerFailure(t *testing.T) {
	rt := scopedGateway(t, unexpectedScopedDirectDial)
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
	scopedWait(t, session.Done)
	if _, ok := rt.lookupProxyToken(session.Credential); ok {
		t.Error("listener termination left the session credential usable")
	}
}

func TestProxySessionRejectsMalformedAllowHosts(t *testing.T) {
	rt := scopedGateway(t, unexpectedScopedDirectDial)
	for _, entry := range []string{"", "bad host", "alpha.test:0", "alpha.test:http", "*.", "a.*.test", "http://alpha.test"} {
		_, err := rt.PrepareProxySession(&api.CreateWrapSessionRequest{EnableProxy: true}, ProxySessionPolicy{AllowHosts: []string{"alpha.test", entry}})
		if err == nil || !strings.Contains(err.Error(), "allow_hosts[1]") {
			t.Errorf("PrepareProxySession accepted allow_hosts entry %q (err %v), want an error naming allow_hosts[1]", entry, err)
		}
	}
	rt.sessMu.RLock()
	n := len(rt.sessions)
	rt.sessMu.RUnlock()
	if n != 0 {
		t.Fatalf("refused preparations left %d wrap sessions, want 0", n)
	}
}

// A TLS ClientHello whose SNI is not the CONNECT host is refused after the
// client was told "200 Connection Established": the decision is a 403, and
// the response the client saw is reported separately as 200.
func TestScopedEgressSNIRefusalReportsResponseStatus(t *testing.T) {
	rt := scopedGateway(t, unexpectedScopedDirectDial)
	rt.scopedDialer.dialDirect = func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		go func() { _, _ = io.Copy(io.Discard, server) }()
		return client, nil
	}
	decisions := make(chan ProxyDecision, 4)
	rt.proxyDecisionLog = func(d ProxyDecision) { decisions <- d }
	s, addr := scopedSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"example.com"}})
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte("sandbox:" + s.Credential))
	if _, err := fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response = %v, %v; want 200", resp, err)
	}
	// The handshake fails when the proxy closes the tunnel.
	_ = tls.Client(c, &tls.Config{ServerName: "other.example"}).Handshake()
	d := <-decisions
	if d.Allowed || d.Reason != "sni_mismatch" || d.Status != http.StatusForbidden || d.ResponseStatus != http.StatusOK {
		t.Fatalf("decision = %+v, want sni_mismatch with Status 403 and ResponseStatus 200", d)
	}
}

// A decision reports the status line that was written to the client: 0 when
// the request ended before any was, the refusal once it was written, and 200
// for a tunnel refused after "200 Connection Established".
func TestScopedProxyDecisionResponseStatus(t *testing.T) {
	rt := scopedGateway(t, unexpectedScopedDirectDial)
	decisions := make(chan ProxyDecision, 1)
	rt.proxyDecisionLog = func(d ProxyDecision) { decisions <- d }
	scope := &proxySessionScope{sessionID: "ws_test", owner: "o"}
	for _, tc := range []struct {
		name                     string
		run                      func(ctx context.Context, w http.ResponseWriter)
		wantStatus, wantResponse int
		wantReason               string
	}{
		{name: "ended before any status", run: func(context.Context, http.ResponseWriter) {},
			wantStatus: http.StatusBadGateway, wantResponse: 0, wantReason: "request_ended"},
		{name: "refusal written", run: func(ctx context.Context, w http.ResponseWriter) {
			rt.recordScopedProxyDecision(ctx, "alpha.test:443", http.StatusForbidden, false, "session_host_not_allowed")
			refuse(w, http.StatusForbidden, "denied", proxyStatusDenied)
		}, wantStatus: http.StatusForbidden, wantResponse: http.StatusForbidden, wantReason: "session_host_not_allowed"},
		{name: "refusal never written", run: func(ctx context.Context, w http.ResponseWriter) {
			rt.recordScopedProxyDecision(ctx, "alpha.test:443", http.StatusBadGateway, false, "dial_refused")
		}, wantStatus: http.StatusBadGateway, wantResponse: 0, wantReason: "dial_refused"},
		{name: "refused after the tunnel was established", run: func(ctx context.Context, w http.ResponseWriter) {
			markProxyTunnelEstablished(ctx)
			rt.recordScopedProxyDecision(ctx, "alpha.test:443", http.StatusForbidden, false, "sni_mismatch")
		}, wantStatus: http.StatusForbidden, wantResponse: http.StatusOK, wantReason: "sni_mismatch"},
		{name: "allowed after the status was written", run: func(ctx context.Context, w http.ResponseWriter) {
			w.WriteHeader(http.StatusTeapot)
			rt.recordScopedProxyDecision(ctx, "alpha.test:80", http.StatusTeapot, true, "")
		}, wantStatus: http.StatusTeapot, wantResponse: http.StatusTeapot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &proxyRequestAudit{scope: scope, method: http.MethodGet}
			ctx := context.WithValue(t.Context(), proxySessionContextKey{}, audit)
			tc.run(ctx, &proxyStatusWriter{ResponseWriter: httptest.NewRecorder(), audit: audit})
			rt.finishScopedProxyRequest(audit, "alpha.test:443")
			d := <-decisions
			if d.Status != tc.wantStatus || d.ResponseStatus != tc.wantResponse || d.Reason != tc.wantReason {
				t.Fatalf("decision status %d, response %d, reason %q; want %d, %d, %q", d.Status, d.ResponseStatus, d.Reason, tc.wantStatus, tc.wantResponse, tc.wantReason)
			}
			select {
			case extra := <-decisions:
				t.Fatalf("a second decision was reported: %+v", extra)
			default:
			}
		})
	}
}

// A session whose handler does not end on revocation (here, a lookup that
// ignores cancellation) must not hold up the revocation of other sessions
// when the runtime closes or an owner is revoked.
func TestScopedEgressStalledSessionDoesNotDelayOthers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke func(rt *GatewayRuntime)
	}{
		{"Close", func(rt *GatewayRuntime) { _ = rt.Close(context.Background()) }},
		{"RevokeProxySessions", func(rt *GatewayRuntime) { rt.RevokeProxySessions("owner") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := scopedGateway(t, unexpectedScopedDirectDial)
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			// A deferred release runs before the cleanups that revoke the
			// sessions, also when the test fails, so none of them waits on
			// the stalled handler.
			defer once.Do(func() { close(release) })
			rt.scopedDialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
				close(started)
				<-release
				return nil, errors.New("released")
			})
			policy := ProxySessionPolicy{Owner: "owner", AllowHosts: []string{"alpha.test"}}
			stalled, addr := scopedSession(t, rt, policy)
			scopedSendPending(t, addr, stalled, http.MethodGet)
			scopedWait(t, started)
			// Map order decides which session a sequential loop revokes
			// first, so enough others make waiting on the stalled one
			// before them all but certain.
			var others []ProxySession
			for range 8 {
				s, _ := scopedSession(t, rt, policy)
				others = append(others, s)
			}
			returned := make(chan struct{})
			go func() {
				tc.revoke(rt)
				close(returned)
			}()
			for i, s := range others {
				select {
				case <-s.Done:
				case <-time.After(5 * time.Second):
					t.Fatalf("session %d did not drain while another session's handler was stalled", i)
				}
			}
			select {
			case <-stalled.Done:
				t.Fatal("the stalled session drained before its handler ended")
			case <-returned:
				t.Fatal("revocation returned before the stalled session drained")
			default:
			}
			once.Do(func() { close(release) })
			scopedWait(t, stalled.Done)
			scopedWait(t, returned)
		})
	}
}
