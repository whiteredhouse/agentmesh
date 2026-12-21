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
	"crypto/sha256"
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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// Only a synthetic address assertion. Every successful test dial is redirected
// to a fixture by scopedGateway; the address is never contacted.
var scopedTestPublicIP = netip.MustParseAddr("93.184.216.34")

type scopedResolverFunc func(context.Context, string) ([]netip.Addr, error)

func (f scopedResolverFunc) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	return f(ctx, host)
}

// scopedTestCeiling is the proxy-wide AllowHosts most tests run under.
var scopedTestCeiling = []string{"alpha.test", "beta.test", "alpha.test:8443", "beta.test:8443", "metadata.google.internal", "example.com"}

func scopedGateway(t *testing.T, dial func(context.Context, string, string) (net.Conn, error)) *ScopedEgressProxy {
	return scopedGatewayWithCeiling(t, scopedTestCeiling, dial)
}

func scopedGatewayWithCeiling(t *testing.T, ceiling []string, dial func(context.Context, string, string) (net.Conn, error)) *ScopedEgressProxy {
	return scopedTestProxy(t, ScopedEgressOptions{AllowHosts: ceiling}, dial)
}

func scopedGatewayWithUpstream(t *testing.T, upstream *url.URL, dial func(context.Context, string, string) (net.Conn, error)) *ScopedEgressProxy {
	return scopedTestProxy(t, ScopedEgressOptions{AllowHosts: scopedTestCeiling, Upstream: upstream}, dial)
}

// scopedGatewayReporting is scopedGateway with OnDecision sending every
// decision to the returned channel.
func scopedGatewayReporting(t *testing.T, queue int, dial func(context.Context, string, string) (net.Conn, error)) (*ScopedEgressProxy, <-chan ScopedEgressDecision) {
	t.Helper()
	decisions := make(chan ScopedEgressDecision, queue)
	p := scopedTestProxy(t, ScopedEgressOptions{AllowHosts: scopedTestCeiling,
		OnDecision: func(d ScopedEgressDecision) { decisions <- d }}, dial)
	return p, decisions
}

func scopedTestProxy(t *testing.T, opts ScopedEgressOptions, dial func(context.Context, string, string) (net.Conn, error)) *ScopedEgressProxy {
	t.Helper()
	p, err := NewScopedEgressProxy(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	// All successful outbound test traffic goes to an in-process fixture.
	p.dialer.dialDirect = dial
	p.dialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{scopedTestPublicIP}, nil
	})
	return p
}

func scopedSession(t *testing.T, p *ScopedEgressProxy, policy ScopedEgressPolicy) (ScopedEgressSession, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	s, err := p.ServeSession(ln, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.RevokeSession(s.ID) })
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

func TestScopedEgressPolicyAndListener(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	p := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	allow := []string{"alpha.test"}
	a, addrA := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: allow})
	b, addrB := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"beta.test"}})
	allow[0] = "beta.test"
	scopedStatus(t, scopedClient(addrA, a.Credential), "http://alpha.test/", 200)
	scopedStatus(t, scopedClient(addrA, a.Credential), "http://beta.test/", 403)
	scopedStatus(t, scopedClient(addrA, b.Credential), "http://beta.test/", 407)
	scopedStatus(t, scopedClient(addrB, b.Credential), "http://beta.test/", 200)
	scopedStatus(t, scopedClient(addrB, ""), "http://beta.test/", 407)
	// Only Basic with a non-empty password carries the credential.
	for _, header := range []string{"Bearer " + a.Credential, "Basic " + base64.StdEncoding.EncodeToString([]byte(a.Credential))} {
		r := httptest.NewRequest(http.MethodGet, "http://alpha.test/", nil)
		r.Header.Set("Proxy-Authorization", header)
		w := httptest.NewRecorder()
		p.mu.Lock()
		session := p.sessions[a.ID]
		p.mu.Unlock()
		session.ServeHTTP(w, r)
		if w.Code != http.StatusProxyAuthRequired {
			t.Errorf("Proxy-Authorization %q got %d, want 407", strings.Fields(header)[0], w.Code)
		}
	}
	empty, emptyAddr := scopedSession(t, p, ScopedEgressPolicy{})
	// Even if the node allows a host, an empty session policy denies it.
	scopedStatus(t, scopedClient(emptyAddr, empty.Credential), "http://alpha.test/", 403)
}

func scopedTunnel(t *testing.T, addr string, s ScopedEgressSession) (net.Conn, *bufio.Reader) {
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

func TestScopedEgressSessionRevokesOnlyItsTunnels(t *testing.T) {
	closed := make(chan chan struct{}, 2)
	p := scopedGateway(t, scopedEchoDial(closed))
	sessionsBefore := scopedSessionGauge(t)
	policy := ScopedEgressPolicy{AllowHosts: []string{"alpha.test:8443"}}
	a, addrA := scopedSession(t, p, policy)
	b, addrB := scopedSession(t, p, policy)
	if got := scopedSessionGauge(t) - sessionsBefore; got != 2 {
		t.Fatalf("agentmesh_scoped_egress_sessions grew by %v after two sessions, want 2", got)
	}
	ca, ra := scopedTunnel(t, addrA, a)
	scopedPing(t, ca, ra)
	aClosed := <-closed
	cb, rb := scopedTunnel(t, addrB, b)
	scopedPing(t, cb, rb)
	bClosed := <-closed
	var revokes sync.WaitGroup
	for range 4 {
		revokes.Go(func() { p.RevokeSession(a.ID) })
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
		t.Fatalf("agentmesh_scoped_egress_sessions is %v above its start after one revoke, want 1", got)
	}
	scopedPing(t, cb, rb)
	p.RevokeSession(b.ID)
	scopedWait(t, bClosed)
	if got := scopedSessionGauge(t) - sessionsBefore; got != 0 {
		t.Fatalf("agentmesh_scoped_egress_sessions is %v above its start after both revokes, want 0", got)
	}
}

func scopedSessionGauge(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := scopedEgressSessions.Write(&m); err != nil {
		t.Fatalf("read agentmesh_scoped_egress_sessions: %v", err)
	}
	return m.GetGauge().GetValue()
}

func TestScopedEgressSessionDeadline(t *testing.T) {
	closed := make(chan chan struct{}, 1)
	p := scopedGateway(t, scopedEchoDial(closed))
	s, addr := scopedSession(t, p, ScopedEgressPolicy{
		AllowHosts: []string{"alpha.test:8443"}, Deadline: time.Now().Add(time.Second),
	})
	c, br := scopedTunnel(t, addr, s)
	scopedPing(t, c, br)
	remoteClosed := <-closed
	scopedWait(t, s.Done)
	scopedWait(t, remoteClosed)
}

func TestScopedEgressSessionExpiredAtServe(t *testing.T) {
	p := scopedGateway(t, func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("unexpected dial")
	})
	s, addr := scopedSession(t, p, ScopedEgressPolicy{Deadline: time.Now().Add(-time.Second)})
	scopedWait(t, s.Done)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("expired session listener remained open")
	}
}

func TestScopedEgressSessionRevokesForwardedResponse(t *testing.T) {
	started, ended := make(chan struct{}), make(chan struct{})
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		defer close(ended)
		_, _ = io.WriteString(w, "response")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(site.Close)
	p := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"alpha.test"}})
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
	p.RevokeSession(s.ID)
	scopedWait(t, ended)
	scopedWait(t, clientDone)
}

func TestScopedEgressSessionEndsForwardDial(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoke=%t", revoke), func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			p := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
				close(started)
				<-ctx.Done()
				close(ended)
				return nil, ctx.Err()
			})
			s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"alpha.test"}})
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
				p.RevokeSession(s.ID)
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
	p, decisions := scopedGatewayReporting(t, 8, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed <- address
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	allowedBefore := counterValue(t, scopedEgressDecisionsTotal.WithLabelValues("allow", "allowed"))
	refusedBefore := counterValue(t, scopedEgressDecisionsTotal.WithLabelValues("deny", "dial_refused"))
	metadataBefore := counterValue(t, scopedEgressDecisionsTotal.WithLabelValues("deny", "cloud_metadata_denied"))
	var mu sync.Mutex
	lookups := map[string]int{}
	p.dialer.resolver = scopedResolverFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		lookups[host]++
		if host == "alpha.test" && lookups[host] == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), scopedTestPublicIP}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	})
	s, addr := scopedSession(t, p, ScopedEgressPolicy{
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
		if got := counterValue(t, scopedEgressDecisionsTotal.WithLabelValues(c.outcome, c.reason)) - c.before; got != c.want {
			t.Errorf("agentmesh_scoped_egress_decisions_total{outcome=%q,reason=%q} grew by %v, want %v", c.outcome, c.reason, got, c.want)
		}
	}
	select {
	case address := <-dialed:
		t.Fatalf("unexpected additional dial to %q", address)
	default:
	}
}

// Sessions read an entry without a port the way the gateway does: 443 for
// CONNECT and 80 for a plain HTTP request.
func TestScopedEgressAllowlistPorts(t *testing.T) {
	p := scopedGatewayWithCeiling(t, []string{"alpha.test:80", "alpha.test:443", "alpha.test:8443", "*.beta.test", "other.test:8443"}, unexpectedScopedDirectDial)
	allow, err := parseScopedEgressAllowHosts([]string{"alpha.test", "*.beta.test", "other.test:8443"})
	if err != nil {
		t.Fatal(err)
	}
	session := &scopedEgressSession{proxy: p, allow: allow}
	for _, test := range []struct {
		host              string
		port, defaultPort int
		want              bool
	}{
		{"alpha.test", 443, 443, true}, {"alpha.test", 80, 80, true},
		{"alpha.test", 80, 443, false}, {"alpha.test", 443, 80, false}, {"alpha.test", 8443, 443, false},
		{"sub.beta.test", 443, 443, true}, {"beta.test", 443, 443, false},
		{"other.test", 8443, 443, true}, {"other.test", 8443, 80, true}, {"other.test", 443, 443, false},
	} {
		req := &scopedEgressRequest{session: session}
		if session.permits(req, test.host, test.port, test.defaultPort) != test.want {
			t.Errorf("allowlist decision for %s:%d (default port %d) was incorrect", test.host, test.port, test.defaultPort)
		}
		if !test.want && (req.refusal == nil || req.refusal.Reason != "session_host_not_allowed") {
			t.Errorf("refusal of %s:%d = %+v, want session_host_not_allowed", test.host, test.port, req.refusal)
		}
	}
}

func TestScopedEgressTLSRemainsEndToEnd(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	p := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"example.com"}})
	tr := site.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr, User: url.UserPassword("sandbox", s.Credential)})
	defer tr.CloseIdleConnections()
	scopedStatus(t, &http.Client{Transport: tr, Timeout: 3 * time.Second}, "https://example.com/", http.StatusOK)
}

func TestScopedEgressRevokeEndsLookup(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			p := scopedGateway(t, unexpectedScopedDirectDial)
			p.dialer.resolver = scopedResolverFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
				close(started)
				<-ctx.Done()
				close(ended)
				return nil, ctx.Err()
			})
			s, addr := scopedSession(t, p, ScopedEgressPolicy{Owner: "owner-lookup", AllowHosts: []string{"alpha.test", "alpha.test:8443"}})
			scopedSendPending(t, addr, s, method)
			scopedWait(t, started)
			p.RevokeOwner("owner-lookup")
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
	closed := make(chan chan struct{}, 16)
	p := scopedGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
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
	scopedRevokeUnderLoad(t, p, closed)
}

func TestScopedEgressUpstreamRevokeUnderLoad(t *testing.T) {
	closed := make(chan chan struct{}, 16)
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
	scopedRevokeUnderLoad(t, scopedGatewayWithUpstream(t, upstream, unexpectedScopedDirectDial), closed)
}

// scopedRevokeUnderLoad holds tunnels and streamed responses open on three
// sessions of two owners, revokes one owner concurrently, and checks that
// exactly that owner's connections close. closed receives a channel for each
// upstream connection, closed when that connection ends.
func scopedRevokeUnderLoad(t *testing.T, p *ScopedEgressProxy, closed <-chan chan struct{}) {
	t.Helper()
	policy := ScopedEgressPolicy{Owner: "owner-A", AllowHosts: []string{"alpha.test", "alpha.test:8443"}}
	a, addrA := scopedSession(t, p, policy)
	a2, addrA2 := scopedSession(t, p, policy)
	policy.Owner = "owner-B"
	b, addrB := scopedSession(t, p, policy)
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
			p.RevokeOwner("owner-A")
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
	p.RevokeOwner("owner-B")
	scopedWait(t, bClosed)
}

func TestScopedEgressDeadlineRevokeRace(t *testing.T) {
	p := scopedGateway(t, unexpectedScopedDirectDial)
	for i := range 30 {
		s, addr := scopedSession(t, p, ScopedEgressPolicy{Deadline: time.Now().Add(time.Duration(i%3-1) * time.Microsecond)})
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() { p.RevokeSession(s.ID) })
		}
		wg.Wait()
		scopedWait(t, s.Done)
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			t.Fatal("deadline and concurrent revoke left a listener open")
		}
	}
}

// An entry without a port does not reach a plain HTTP request to 443 or a
// CONNECT to 80, in the session or in the ceiling; naming the port does.
func TestScopedEgressPortlessEntriesUseGatewayPorts(t *testing.T) {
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
					allow, status := "alpha.test", http.StatusForbidden
					if explicit {
						allow, status = tc.explicit, http.StatusOK
					}
					p := scopedGatewayWithCeiling(t, []string{allow}, func(ctx context.Context, network, address string) (net.Conn, error) {
						dials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
					})
					s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{allow}})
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
						t.Error("a port refusal reached the dialer")
					}
				})
			}
		})
	}
}

func TestScopedEgressRevokesOnListenerFailure(t *testing.T) {
	p := scopedGateway(t, unexpectedScopedDirectDial)
	session, err := p.PrepareSession(ScopedEgressPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.BindSession(session.ID, ln); err != nil {
		t.Fatal(err)
	}
	// Closing the underlying listener simulates unexpected permanent failure,
	// without asking the session revocation path to do it.
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	scopedWait(t, session.Done)
	p.mu.Lock()
	_, kept := p.sessions[session.ID]
	p.mu.Unlock()
	if kept {
		t.Error("listener termination left the session registered")
	}
	replacement, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.BindSession(session.ID, replacement); err == nil {
		t.Error("a revoked session was bound to a new listener")
	}
}

func TestScopedEgressKeepsOnlyCredentialHash(t *testing.T) {
	p := scopedGateway(t, unexpectedScopedDirectDial)
	session, err := p.PrepareSession(ScopedEgressPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	s := p.sessions[session.ID]
	p.mu.Unlock()
	if s.credentialHash != sha256.Sum256([]byte(session.Credential)) {
		t.Fatal("session does not hold the SHA-256 of its credential")
	}
	if dump := fmt.Sprintf("%+v", s); strings.Contains(dump, session.Credential) {
		t.Fatal("session holds its credential in plaintext")
	}
}

// scopedBlockedCallback is an OnDecision that records reasons and blocks on
// its first decision until release is closed.
type scopedBlockedCallback struct {
	started, release chan struct{}
	mu               sync.Mutex
	got              []string
	// first runs, if set, on the first decision once release is closed.
	first func()
}

func newScopedBlockedCallback() *scopedBlockedCallback {
	return &scopedBlockedCallback{started: make(chan struct{}), release: make(chan struct{})}
}

func (c *scopedBlockedCallback) onDecision(d ScopedEgressDecision) {
	c.mu.Lock()
	first := len(c.got) == 0
	c.got = append(c.got, d.Reason)
	c.mu.Unlock()
	if first {
		close(c.started)
		<-c.release
		if c.first != nil {
			c.first()
		}
	}
}

func (c *scopedBlockedCallback) reasons() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.got)
}

// waitCounter waits until counter has grown by want since before.
func waitCounter(t *testing.T, counter prometheus.Counter, before, want float64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for counterValue(t, counter)-before < want {
		if time.Now().After(deadline) {
			t.Fatalf("counter grew by %v, want %v", counterValue(t, counter)-before, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// A slow OnDecision runs on its own goroutine. While its queue is full an
// allowed request does not wait for it and its decision skips it, counted;
// a refused request waits for room, so OnDecision gets every refusal.
func TestScopedEgressSlowDecisionCallback(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	cb := newScopedBlockedCallback()
	var once sync.Once
	release := func() { once.Do(func() { close(cb.release) }) }
	defer release()
	p, err := newScopedEgressProxy(ScopedEgressOptions{AllowHosts: scopedTestCeiling, OnDecision: cb.onDecision}, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	p.dialer.dialDirect = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	}
	p.dialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{scopedTestPublicIP}, nil
	})
	droppedBefore := counterValue(t, scopedEgressDecisionsDropped)
	waitedBefore := counterValue(t, scopedEgressRefusalsWaited)
	s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"alpha.test"}})
	// The first refusal blocks the callback and the first allowed request
	// fills the queue. The next allowed request finds it full: it does not
	// wait, and its decision skips the callback.
	scopedStatus(t, scopedClient(addr, s.Credential), "http://beta.test/", http.StatusForbidden)
	scopedWait(t, cb.started)
	scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", http.StatusOK)
	scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", http.StatusOK)
	if dropped := counterValue(t, scopedEgressDecisionsDropped) - droppedBefore; dropped != 1 {
		t.Fatalf("agentmesh_scoped_egress_decisions_dropped_total grew by %v, want 1", dropped)
	}
	// A refusal waits for room instead.
	refused := make(chan int, 1)
	go func() {
		resp, err := scopedClient(addr, s.Credential).Get("http://metadata.google.internal/")
		if err != nil {
			refused <- 0
			return
		}
		_ = resp.Body.Close()
		refused <- resp.StatusCode
	}()
	waitCounter(t, scopedEgressRefusalsWaited, waitedBefore, 1)
	release()
	if code := <-refused; code != http.StatusForbidden {
		t.Fatalf("waiting refusal got %d, want 403", code)
	}
	p.Close()
	scopedWait(t, p.Delivered())
	if want := []string{"session_host_not_allowed", "", "cloud_metadata_denied"}; !slices.Equal(cb.reasons(), want) {
		t.Fatalf("OnDecision received %q, want %q", cb.reasons(), want)
	}
	if dropped := counterValue(t, scopedEgressDecisionsDropped) - droppedBefore; dropped != 1 {
		t.Fatalf("agentmesh_scoped_egress_decisions_dropped_total grew by %v, want 1", dropped)
	}
}

// OnDecision may revoke the session whose refusal is waiting for room in its
// queue: the revocation ends without deadlock, and the refusal is still
// delivered.
func TestScopedEgressRefusalWaitingDuringRevoke(t *testing.T) {
	cb := newScopedBlockedCallback()
	var once sync.Once
	release := func() { once.Do(func() { close(cb.release) }) }
	defer release()
	p, err := newScopedEgressProxy(ScopedEgressOptions{AllowHosts: scopedTestCeiling, OnDecision: cb.onDecision}, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	waitedBefore := counterValue(t, scopedEgressRefusalsWaited)
	s, addr := scopedSession(t, p, ScopedEgressPolicy{})
	revoked := make(chan struct{})
	cb.first = func() {
		p.RevokeSession(s.ID)
		close(revoked)
	}
	// The first refusal blocks the callback, the second fills the queue,
	// and the third waits for room.
	scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", http.StatusForbidden)
	scopedWait(t, cb.started)
	go func() { _, _ = scopedClient(addr, s.Credential).Get("http://beta.test/") }()
	go func() { _, _ = scopedClient(addr, s.Credential).Get("http://metadata.google.internal/") }()
	waitCounter(t, scopedEgressRefusalsWaited, waitedBefore, 1)
	release()
	scopedWait(t, revoked)
	scopedWait(t, s.Done)
	p.Close()
	scopedWait(t, p.Delivered())
	got := cb.reasons()
	slices.Sort(got)
	if want := []string{"cloud_metadata_denied", "session_host_not_allowed", "session_host_not_allowed"}; !slices.Equal(got, want) {
		t.Fatalf("OnDecision received %q, want %q", got, want)
	}
}

// A panic in OnDecision is recovered and counted, and later decisions are
// still delivered.
func TestScopedEgressDecisionCallbackPanic(t *testing.T) {
	var mu sync.Mutex
	var got []string
	p, err := NewScopedEgressProxy(ScopedEgressOptions{AllowHosts: scopedTestCeiling, OnDecision: func(d ScopedEgressDecision) {
		mu.Lock()
		got = append(got, d.Reason)
		n := len(got)
		mu.Unlock()
		if n == 1 {
			panic("callback failure")
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	panicsBefore := counterValue(t, scopedEgressCallbackPanics)
	s, addr := scopedSession(t, p, ScopedEgressPolicy{})
	c := scopedClient(addr, s.Credential)
	scopedStatus(t, c, "http://alpha.test/", http.StatusForbidden)
	scopedStatus(t, c, "http://metadata.google.internal/", http.StatusForbidden)
	p.Close()
	scopedWait(t, p.Delivered())
	if panics := counterValue(t, scopedEgressCallbackPanics) - panicsBefore; panics != 1 {
		t.Errorf("agentmesh_scoped_egress_decision_callback_panics_total grew by %v, want 1", panics)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"session_host_not_allowed", "cloud_metadata_denied"}; !slices.Equal(got, want) {
		t.Fatalf("OnDecision received %q, want %q", got, want)
	}
}

// A session accepts a bounded number of workload connections. One more is
// told 503 and counted, and closing one frees its slot.
func TestScopedEgressConnectionLimit(t *testing.T) {
	p := scopedGateway(t, unexpectedScopedDirectDial)
	p.maxClientConns = 2
	refusedBefore := counterValue(t, scopedEgressConnsRefused)
	s, addr := scopedSession(t, p, ScopedEgressPolicy{})
	p.mu.Lock()
	session := p.sessions[s.ID]
	p.mu.Unlock()
	clients := func() int {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.clients
	}
	waitClients := func(want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for clients() != want {
			if time.Now().After(deadline) {
				t.Fatalf("session has %d open workload connections, want %d", clients(), want)
			}
			runtime.Gosched()
		}
	}
	var held []net.Conn
	for range 2 {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		held = append(held, c)
	}
	waitClients(2)
	extra, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extra.Close() }()
	_ = extra.SetDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(extra), nil)
	if err != nil {
		t.Fatalf("connection over the limit: %v, want a 503 response", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("connection over the limit got %d, want 503", resp.StatusCode)
	}
	if refused := counterValue(t, scopedEgressConnsRefused) - refusedBefore; refused != 1 {
		t.Fatalf("agentmesh_scoped_egress_connections_refused_total grew by %v, want 1", refused)
	}
	_ = held[0].Close()
	waitClients(1)
	scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", http.StatusForbidden)
}

// Without OnDecision there is no decision queue or delivery goroutine, and
// decisions are still counted.
func TestScopedEgressNoCallbackNoQueue(t *testing.T) {
	p := scopedGateway(t, unexpectedScopedDirectDial)
	if p.decisions != nil {
		t.Fatal("a proxy without OnDecision has a decision queue")
	}
	select {
	case <-p.Delivered():
	default:
		t.Fatal("Delivered is open on a proxy without OnDecision")
	}
	before := counterValue(t, scopedEgressDecisionsTotal.WithLabelValues("deny", "session_host_not_allowed"))
	s, addr := scopedSession(t, p, ScopedEgressPolicy{})
	scopedStatus(t, scopedClient(addr, s.Credential), "http://alpha.test/", http.StatusForbidden)
	p.Close()
	if got := counterValue(t, scopedEgressDecisionsTotal.WithLabelValues("deny", "session_host_not_allowed")) - before; got != 1 {
		t.Fatalf("session_host_not_allowed decisions grew by %v, want 1", got)
	}
}

// pipeListener accepts in-memory connections, whose writes block until the
// other end reads.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

// dial returns the workload's end of a new connection.
func (l *pipeListener) dial(t *testing.T) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	select {
	case l.conns <- server:
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not accept")
	}
	return client
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "unix"} }

// Refusing connections over the limit is bounded and owned by the session: a
// workload that never reads its 503 holds at most maxRefusals of them, the
// rest are closed at once, and revoking the session ends every refusal
// before Done.
func TestScopedEgressRefusalsAreBoundedAndRevoked(t *testing.T) {
	p := scopedGateway(t, unexpectedScopedDirectDial)
	p.maxClientConns = 1
	p.maxRefusals = 2
	ln := newPipeListener()
	s, err := p.ServeSession(ln, ScopedEgressPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	session := p.sessions[s.ID]
	p.mu.Unlock()
	counts := func() (clients, refusals, conns int) {
		session.mu.Lock()
		defer session.mu.Unlock()
		return session.clients, session.refusals, len(session.conns)
	}
	ln.dial(t)
	// None of these is read, so the first two refusals stay blocked
	// writing their 503 and the rest find no refusal slot.
	var unread []net.Conn
	for range 6 {
		unread = append(unread, ln.dial(t))
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		clients, refusals, conns := counts()
		if clients == 1 && refusals == 2 && conns == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("clients=%d refusals=%d conns=%d, want 1, 2 and 3", clients, refusals, conns)
		}
		runtime.Gosched()
	}
	// Past the bound a connection is closed without an answer.
	_ = unread[5].SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := unread[5].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("connection past the refusal bound: read %v, want EOF", err)
	}

	start := time.Now()
	p.RevokeSession(s.ID)
	select {
	case <-s.Done:
	default:
		t.Fatal("Done is open after RevokeSession returned")
	}
	// Revocation closed the blocked refusals; it did not wait out their
	// one-second write deadline.
	if waited := time.Since(start); waited >= time.Second {
		t.Fatalf("RevokeSession took %v, want the refusals closed at once", waited)
	}
	if clients, refusals, conns := counts(); clients != 0 || refusals != 0 || conns != 0 {
		t.Fatalf("after Done: clients=%d refusals=%d conns=%d, want none", clients, refusals, conns)
	}
	for i, c := range unread[:2] {
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("refused connection %d after revoke: read %v, want EOF", i, err)
		}
	}
}

func TestScopedEgressSessionRejectsMalformedAllowHosts(t *testing.T) {
	if _, err := NewScopedEgressProxy(ScopedEgressOptions{AllowHosts: []string{"alpha.test", "bad host"}}); err == nil || !strings.Contains(err.Error(), "allow_hosts[1]") {
		t.Errorf("NewScopedEgressProxy accepted a malformed ceiling (err %v), want an error naming allow_hosts[1]", err)
	}
	p := scopedGateway(t, unexpectedScopedDirectDial)
	for _, entry := range []string{"", "bad host", "alpha.test:0", "alpha.test:http", "*.", "a.*.test", "http://alpha.test"} {
		_, err := p.PrepareSession(ScopedEgressPolicy{AllowHosts: []string{"alpha.test", entry}})
		if err == nil || !strings.Contains(err.Error(), "allow_hosts[1]") {
			t.Errorf("PrepareSession accepted allow_hosts entry %q (err %v), want an error naming allow_hosts[1]", entry, err)
		}
	}
	p.mu.Lock()
	n := len(p.sessions)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("refused preparations left %d sessions, want 0", n)
	}
}

// A TLS ClientHello whose SNI is not the CONNECT host is refused after the
// client was told "200 Connection Established": the decision is a 403, and
// the response the client saw is reported separately as 200.
func TestScopedEgressSNIRefusalReportsResponseStatus(t *testing.T) {
	p, decisions := scopedGatewayReporting(t, 4, unexpectedScopedDirectDial)
	p.dialer.dialDirect = func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		go func() { _, _ = io.Copy(io.Discard, server) }()
		return client, nil
	}
	s, addr := scopedSession(t, p, ScopedEgressPolicy{AllowHosts: []string{"example.com"}})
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
func TestScopedEgressDecisionResponseStatus(t *testing.T) {
	p, decisions := scopedGatewayReporting(t, 1, unexpectedScopedDirectDial)
	session := &scopedEgressSession{proxy: p, id: "es_test", owner: "o", life: context.Background()}
	for _, tc := range []struct {
		name                     string
		run                      func(req *scopedEgressRequest, w http.ResponseWriter)
		wantStatus, wantResponse int
		wantReason               string
	}{
		{name: "ended before any status", run: func(*scopedEgressRequest, http.ResponseWriter) {},
			wantStatus: http.StatusBadGateway, wantResponse: 0, wantReason: "request_ended"},
		{name: "refusal written", run: func(req *scopedEgressRequest, w http.ResponseWriter) {
			req.deny(http.StatusForbidden, "session_host_not_allowed")
			refuse(w, http.StatusForbidden, "denied", proxyStatusDenied)
		}, wantStatus: http.StatusForbidden, wantResponse: http.StatusForbidden, wantReason: "session_host_not_allowed"},
		{name: "refusal never written", run: func(req *scopedEgressRequest, w http.ResponseWriter) {
			req.deny(http.StatusBadGateway, "dial_refused")
		}, wantStatus: http.StatusBadGateway, wantResponse: 0, wantReason: "dial_refused"},
		{name: "refused after the tunnel was established", run: func(req *scopedEgressRequest, w http.ResponseWriter) {
			req.sent = http.StatusOK
			req.deny(http.StatusForbidden, "sni_mismatch")
		}, wantStatus: http.StatusForbidden, wantResponse: http.StatusOK, wantReason: "sni_mismatch"},
		{name: "allowed after the status was written", run: func(req *scopedEgressRequest, w http.ResponseWriter) {
			w.WriteHeader(http.StatusTeapot)
			req.allow(http.StatusTeapot)
		}, wantStatus: http.StatusTeapot, wantResponse: http.StatusTeapot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &scopedEgressRequest{session: session, method: http.MethodGet, destination: "alpha.test:443"}
			tc.run(req, &scopedStatusWriter{ResponseWriter: httptest.NewRecorder(), req: req})
			req.finish()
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
// when the proxy closes or an owner is revoked.
func TestScopedEgressStalledSessionDoesNotDelayOthers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke func(p *ScopedEgressProxy)
	}{
		{"Close", (*ScopedEgressProxy).Close},
		{"RevokeOwner", func(p *ScopedEgressProxy) { p.RevokeOwner("owner") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := scopedGateway(t, unexpectedScopedDirectDial)
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			// A deferred release runs before the cleanups that revoke the
			// sessions, also when the test fails, so none of them waits on
			// the stalled handler.
			defer once.Do(func() { close(release) })
			p.dialer.resolver = scopedResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
				close(started)
				<-release
				return nil, errors.New("released")
			})
			policy := ScopedEgressPolicy{Owner: "owner", AllowHosts: []string{"alpha.test"}}
			stalled, addr := scopedSession(t, p, policy)
			scopedSendPending(t, addr, stalled, http.MethodGet)
			scopedWait(t, started)
			// Map order decides which session a sequential loop revokes
			// first, so enough others make waiting on the stalled one
			// before them all but certain.
			var others []ScopedEgressSession
			for range 8 {
				s, _ := scopedSession(t, p, policy)
				others = append(others, s)
			}
			returned := make(chan struct{})
			go func() {
				tc.revoke(p)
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
