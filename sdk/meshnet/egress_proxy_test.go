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

package meshnet

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func startEgressProxy(t *testing.T, p *EgressProxy) *EgressProxy {
	t.Helper()
	if err := p.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// egressProxyGet sends one plain-HTTP request through the proxy at dial with
// credential as the Basic password, and returns the proxy's status. The
// destination is never contacted: every request in these tests is refused by
// policy before a dial.
func egressProxyGet(t *testing.T, dial func(context.Context) (net.Conn, error), credential, target string) int {
	t.Helper()
	tr := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy.invalid", User: url.UserPassword("sandbox", credential)}),
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		DisableKeepAlives: true,
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(target)
	if err != nil {
		t.Fatalf("GET %s through proxy: %v", target, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func tcpDialer(addr string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
}

func waitClosed(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not close", what)
	}
}

func TestEgressProxySessionIsBoundToItsListener(t *testing.T) {
	decisions := make(chan EgressDecision, 8)
	p := startEgressProxy(t, &EgressProxy{
		AllowHosts: []string{"allowed.example"},
		OnDecision: func(d EgressDecision) { decisions <- d },
	})
	a, err := p.PrepareSession(EgressSessionPolicy{Owner: "sandbox-a", Labels: map[string]string{"team": "x"}, AllowHosts: []string{"allowed.example"}})
	if err != nil {
		t.Fatalf("PrepareSession(a): %v", err)
	}
	if a.ID == "" || a.Credential == "" || a.ExpireTime.IsZero() {
		t.Fatalf("PrepareSession(a) = %+v, want an id, a credential and an expiry", a)
	}
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addrA := lnA.Addr().String()
	if err := p.BindSession(a.ID, lnA); err != nil {
		t.Fatalf("BindSession(a): %v", err)
	}
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addrB := lnB.Addr().String()
	b, err := p.ServeSession(lnB, EgressSessionPolicy{Owner: "sandbox-b"})
	if err != nil {
		t.Fatalf("ServeSession(b): %v", err)
	}

	// Session a's credential on its own listener reaches policy, which refuses
	// a host outside the session's list.
	if got := egressProxyGet(t, tcpDialer(addrA), a.Credential, "http://other.example/"); got != http.StatusForbidden {
		t.Fatalf("a's credential on a's listener for a host outside its policy: status %d, want %d", got, http.StatusForbidden)
	}
	d := <-decisions
	if d.Allowed || d.Owner != "sandbox-a" || d.Labels["team"] != "x" || d.SessionID != a.ID || d.Method != http.MethodGet || d.Reason != "session_host_not_allowed" || d.Status != http.StatusForbidden {
		t.Fatalf("decision = %+v, want a session_host_not_allowed denial attributed to sandbox-a", d)
	}
	// Neither a missing credential nor another session's credential is
	// accepted on a listener.
	for _, tc := range []struct {
		name, addr, credential string
	}{
		{"no credential on a", addrA, ""},
		{"b's credential on a", addrA, b.Credential},
		{"a's credential on b", addrB, a.Credential},
	} {
		if got := egressProxyGet(t, tcpDialer(tc.addr), tc.credential, "http://allowed.example/"); got != http.StatusProxyAuthRequired {
			t.Errorf("%s: status %d, want %d", tc.name, got, http.StatusProxyAuthRequired)
		}
		if d := <-decisions; d.Allowed || d.Reason != "proxy_credential_mismatch" {
			t.Errorf("%s: decision %+v, want proxy_credential_mismatch", tc.name, d)
		}
	}

	p.RevokeOwner("sandbox-a")
	waitClosed(t, a.Done, "session a")
	if c, err := net.DialTimeout("tcp", addrA, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("a's listener accepted a connection after RevokeOwner")
	}
	select {
	case <-b.Done:
		t.Fatal("RevokeOwner(sandbox-a) revoked sandbox-b's session")
	default:
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	waitClosed(t, b.Done, "session b after Close")
}

func TestEgressProxyRevokedBeforeBind(t *testing.T) {
	p := startEgressProxy(t, &EgressProxy{})
	s, err := p.PrepareSession(EgressSessionPolicy{})
	if err != nil {
		t.Fatalf("PrepareSession: %v", err)
	}
	p.RevokeSession(s.ID)
	waitClosed(t, s.Done, "revoked prepared session")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := p.BindSession(s.ID, ln); err == nil {
		t.Fatal("BindSession accepted a revoked session")
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("a failed BindSession left its listener open")
	}
}

func TestEgressProxyUnixListener(t *testing.T) {
	p := startEgressProxy(t, &EgressProxy{})
	// Unix socket paths are short on macOS, so avoid t.TempDir's long path.
	dir, err := os.MkdirTemp("", "am-egress-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "egress.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.ServeSession(ln, EgressSessionPolicy{Deadline: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatalf("ServeSession: %v", err)
	}
	dial := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", path) }
	if got := egressProxyGet(t, dial, s.Credential, "http://example.invalid/"); got != http.StatusForbidden {
		t.Fatalf("session credential on its Unix listener: status %d, want %d", got, http.StatusForbidden)
	}
	if got := egressProxyGet(t, dial, "", "http://example.invalid/"); got != http.StatusProxyAuthRequired {
		t.Fatalf("no credential on the Unix listener: status %d, want %d", got, http.StatusProxyAuthRequired)
	}
	if time.Until(s.ExpireTime) > time.Minute {
		t.Fatalf("ExpireTime %v is later than the policy deadline", s.ExpireTime)
	}
}

func TestEgressProxyLifecycleErrors(t *testing.T) {
	var p EgressProxy
	if _, err := p.PrepareSession(EgressSessionPolicy{}); !errors.Is(err, ErrEgressProxyNotStarted) {
		t.Fatalf("PrepareSession before Start: %v, want ErrEgressProxyNotStarted", err)
	}
	bad := &EgressProxy{AllowHosts: []string{"bad host"}}
	if err := bad.Start(t.Context()); err == nil {
		_ = bad.Close()
		t.Fatal("Start accepted an invalid AllowHosts entry")
	}
	upstream := &EgressProxy{UpstreamProxy: &url.URL{Scheme: "https", Host: "proxy.example:3128"}}
	if err := upstream.Start(t.Context()); err == nil {
		_ = upstream.Close()
		t.Fatal("Start accepted a non-http upstream proxy")
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := (&EgressProxy{}).Start(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start with an ended context: %v, want context.Canceled", err)
	}
	startEgressProxy(t, &p)
	if err := p.Start(t.Context()); err == nil {
		t.Fatal("a second Start succeeded")
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := p.PrepareSession(EgressSessionPolicy{}); !errors.Is(err, ErrEgressProxyClosed) {
		t.Fatalf("PrepareSession after Close: %v, want ErrEgressProxyClosed", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if _, err := p.ServeSession(ln, EgressSessionPolicy{}); !errors.Is(err, ErrEgressProxyClosed) {
		t.Fatalf("ServeSession after Close: %v, want ErrEgressProxyClosed", err)
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("ServeSession after Close left its listener open")
	}
}

// Every Close, RevokeSession and RevokeOwner that returns while another
// goroutine is closing the proxy must find the session already drained.
func TestEgressProxyConcurrentShutdownWaitsForDrain(t *testing.T) {
	for i := range 200 {
		p := &EgressProxy{}
		if err := p.Start(t.Context()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s, err := p.ServeSession(ln, EgressSessionPolicy{Owner: "o"})
		if err != nil {
			t.Fatalf("ServeSession: %v", err)
		}
		// An open client connection the session owns and must close.
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		calls := []func(){
			func() { _ = p.Close() },
			func() { _ = p.Close() },
			func() { p.RevokeSession(s.ID) },
			func() { p.RevokeOwner("o") },
		}
		start := make(chan struct{})
		undrained := make(chan int, len(calls))
		done := make(chan struct{}, len(calls))
		for n, call := range calls {
			go func() {
				<-start
				call()
				select {
				case <-s.Done:
				default:
					undrained <- n
				}
				done <- struct{}{}
			}()
		}
		close(start)
		for range calls {
			<-done
		}
		_ = c.Close()
		select {
		case n := <-undrained:
			t.Fatalf("iteration %d: call %d returned before the session drained", i, n)
		default:
		}
	}
}

func TestEgressProxyRefusesMalformedSessionAllowHosts(t *testing.T) {
	p := startEgressProxy(t, &EgressProxy{AllowHosts: []string{"allowed.example"}})
	if _, err := p.PrepareSession(EgressSessionPolicy{AllowHosts: []string{"bad host"}}); err == nil {
		t.Fatal("PrepareSession accepted a malformed AllowHosts entry")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if _, err := p.ServeSession(ln, EgressSessionPolicy{AllowHosts: []string{"allowed.example:99999"}}); err == nil {
		t.Fatal("ServeSession accepted a malformed AllowHosts entry")
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("a refused ServeSession left its listener open")
	}
}

func TestEgressProxyShutdownDeadline(t *testing.T) {
	p := &EgressProxy{}
	if err := p.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.ServeSession(ln, EgressSessionPolicy{})
	if err != nil {
		t.Fatalf("ServeSession: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// An ended context returns at once, whether or not draining finished.
	if err := p.Shutdown(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Shutdown(cancelled) = %v, want nil or context.Canceled", err)
	}
	// A later Close waits for the drain that Shutdown started.
	if err := p.Close(); err != nil {
		t.Fatalf("Close after Shutdown: %v", err)
	}
	waitClosed(t, s.Done, "session after Close")
	if err := p.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown after Close: %v", err)
	}
	if _, err := p.PrepareSession(EgressSessionPolicy{}); !errors.Is(err, ErrEgressProxyClosed) {
		t.Fatalf("PrepareSession after Shutdown: %v, want ErrEgressProxyClosed", err)
	}
}

// OnDecision may revoke sessions, also while Close is running: the revoke
// waits for sessions to drain, not for the callback to return.
func TestEgressProxyCallbackRevokesDuringShutdown(t *testing.T) {
	var p *EgressProxy
	inCallback, closing := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p = &EgressProxy{AllowHosts: []string{"allowed.example"}, OnDecision: func(d EgressDecision) {
		once.Do(func() {
			close(inCallback)
			<-closing
			p.RevokeSession(d.SessionID)
			p.RevokeOwner(d.Owner)
		})
	}}
	startEgressProxy(t, p)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.ServeSession(ln, EgressSessionPolicy{Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if got := egressProxyGet(t, tcpDialer(ln.Addr().String()), s.Credential, "http://denied.example/"); got != http.StatusForbidden {
		t.Fatalf("request got %d, want 403", got)
	}
	waitClosed(t, inCallback, "the callback's first decision")
	closed := make(chan struct{})
	go func() {
		_ = p.Close()
		close(closed)
	}()
	// Close has begun once the proxy refuses new sessions.
	for {
		if _, err := p.PrepareSession(EgressSessionPolicy{}); errors.Is(err, ErrEgressProxyClosed) {
			break
		}
		runtime.Gosched()
	}
	close(closing)
	waitClosed(t, closed, "Close with a callback that revokes")
}
