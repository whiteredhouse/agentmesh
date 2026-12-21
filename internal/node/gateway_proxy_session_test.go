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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
)

// Only a synthetic address assertion. Every successful test dial is redirected
// to a fixture by prototypeGateway; the address is never contacted.
var prototypeCheckedIP = netip.MustParseAddr("93.184.216.34")

type prototypeResolverFunc func(context.Context, string) ([]netip.Addr, error)

func (f prototypeResolverFunc) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	return f(ctx, host)
}

func prototypeGateway(t *testing.T, dial func(context.Context, string, string) (net.Conn, error)) *GatewayRuntime {
	return prototypeGatewayWithUpstream(t, nil, dial)
}

func prototypeGatewayWithUpstream(t *testing.T, upstream *url.URL, dial func(context.Context, string, string) (net.Conn, error)) *GatewayRuntime {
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
	rt.scopedDialer.resolver = prototypeResolverFunc(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{prototypeCheckedIP}, nil
	})
	return rt
}

func prototypeSession(t *testing.T, rt *GatewayRuntime, policy ProxySessionPolicy) (ProxySession, string) {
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

func prototypeClient(addr, credential string) *http.Client {
	u := &url.URL{Scheme: "http", Host: addr, User: url.UserPassword("run", credential)}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}, Timeout: 5 * time.Second}
}

func prototypeStatus(t *testing.T, c *http.Client, target string, want int) {
	t.Helper()
	resp, err := c.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("request to %s got %d, want %d", target, resp.StatusCode, want)
	}
}

func TestPrototypeProxySessionPolicyAndListener(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	rt := prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	allow := []string{"alpha.test"}
	a, addrA := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: allow})
	b, addrB := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"beta.test"}})
	allow[0] = "beta.test"
	prototypeStatus(t, prototypeClient(addrA, a.Credential), "http://alpha.test/", 200)
	prototypeStatus(t, prototypeClient(addrA, a.Credential), "http://beta.test/", 403)
	prototypeStatus(t, prototypeClient(addrA, b.Credential), "http://beta.test/", 407)
	prototypeStatus(t, prototypeClient(addrB, b.Credential), "http://beta.test/", 200)
	prototypeStatus(t, prototypeClient(addrB, ""), "http://beta.test/", 407)
	// The native credential is also restricted to its attached listener.
	r := httptest.NewRequest(http.MethodGet, "http://alpha.test/", nil)
	r.Header.Set("Proxy-Authorization", "Bearer "+a.Credential)
	w := httptest.NewRecorder()
	withGatewayProxy(rt, "", http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != http.StatusProxyAuthRequired {
		t.Fatalf("scoped credential on the shared handler got %d, want 407", w.Code)
	}
	empty, emptyAddr := prototypeSession(t, rt, ProxySessionPolicy{})
	// Even if the node allows a host, an empty session policy denies it.
	prototypeStatus(t, prototypeClient(emptyAddr, empty.Credential), "http://alpha.test/", 403)
}

func prototypeTunnel(t *testing.T, addr string, s ProxySession) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte("run:" + s.Credential))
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

func prototypePing(t *testing.T, c net.Conn, br *bufio.Reader) {
	t.Helper()
	if _, err := io.WriteString(c, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := br.ReadString('\n'); err != nil || got != "ping\n" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func prototypeEchoDial(closed chan<- chan struct{}) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		client, remote := net.Pipe()
		done := make(chan struct{})
		closed <- done
		go func() {
			defer close(done)
			defer remote.Close()
			_, _ = io.Copy(remote, remote)
		}()
		return client, nil
	}
}

func prototypeWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connection or request did not close")
	}
}

func TestPrototypeProxySessionRevokesOnlyItsTunnels(t *testing.T) {
	closed := make(chan chan struct{}, 2)
	rt := prototypeGateway(t, prototypeEchoDial(closed))
	policy := ProxySessionPolicy{AllowHosts: []string{"alpha.test:8443"}}
	a, addrA := prototypeSession(t, rt, policy)
	b, addrB := prototypeSession(t, rt, policy)
	ca, ra := prototypeTunnel(t, addrA, a)
	prototypePing(t, ca, ra)
	aClosed := <-closed
	cb, rb := prototypeTunnel(t, addrB, b)
	prototypePing(t, cb, rb)
	bClosed := <-closed
	var revokes sync.WaitGroup
	for range 4 {
		revokes.Go(func() { rt.RevokeWrapSession(a.ID) })
	}
	revokes.Wait()
	prototypeWait(t, a.Done)
	prototypeWait(t, aClosed)
	if _, err := ra.ReadByte(); err == nil {
		t.Fatal("revoked tunnel remained open")
	}
	if c, err := net.DialTimeout("tcp", addrA, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("revoked listener remained open")
	}
	prototypePing(t, cb, rb)
	rt.RevokeWrapSession(b.ID)
	prototypeWait(t, bClosed)
}

func TestPrototypeProxySessionDeadline(t *testing.T) {
	closed := make(chan chan struct{}, 1)
	rt := prototypeGateway(t, prototypeEchoDial(closed))
	s, addr := prototypeSession(t, rt, ProxySessionPolicy{
		AllowHosts: []string{"alpha.test:8443"}, Deadline: time.Now().Add(time.Second),
	})
	c, br := prototypeTunnel(t, addr, s)
	prototypePing(t, c, br)
	remoteClosed := <-closed
	prototypeWait(t, s.Done)
	prototypeWait(t, remoteClosed)
}

func TestPrototypeProxySessionExpiredAtServe(t *testing.T) {
	rt := prototypeGateway(t, func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("unexpected dial")
	})
	s, addr := prototypeSession(t, rt, ProxySessionPolicy{Deadline: time.Now().Add(-time.Second)})
	prototypeWait(t, s.Done)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("expired session listener remained open")
	}
}

func TestPrototypeProxySessionRevokesForwardedResponse(t *testing.T) {
	started, ended := make(chan struct{}), make(chan struct{})
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		defer close(ended)
		_, _ = io.WriteString(w, "response")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(site.Close)
	rt := prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		resp, err := prototypeClient(addr, s.Credential).Get("http://alpha.test/")
		if err == nil {
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
		}
	}()
	prototypeWait(t, started)
	rt.RevokeWrapSession(s.ID)
	prototypeWait(t, ended)
	prototypeWait(t, clientDone)
}

func TestPrototypeProxySessionEndsForwardDial(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoke=%t", revoke), func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			rt := prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
				close(started)
				<-ctx.Done()
				close(ended)
				return nil, ctx.Err()
			})
			s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test"}})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://alpha.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				resp, err := prototypeClient(addr, s.Credential).Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			prototypeWait(t, started)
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
			prototypeWait(t, ended)
			prototypeWait(t, finished)
		})
	}
}
