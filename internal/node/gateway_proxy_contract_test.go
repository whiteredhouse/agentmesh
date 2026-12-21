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
)

func TestPrototypeScopedEgressAddressPolicyAndAudit(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	dialed := make(chan string, 8)
	rt := prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed <- address
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	decisions := make(chan ProxyDecision, 8)
	rt.proxyDecisionLog = func(d ProxyDecision) { decisions <- d }
	var mu sync.Mutex
	lookups := map[string]int{}
	rt.scopedDialer.resolver = prototypeResolverFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		lookups[host]++
		if host == "alpha.test" && lookups[host] == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), prototypeCheckedIP}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	})
	s, addr := prototypeSession(t, rt, ProxySessionPolicy{
		Run: "run-A", Agent: "agent-A", Task: "task-A",
		AllowHosts: []string{"alpha.test", "beta.test", "metadata.google.internal"},
	})
	c := prototypeClient(addr, s.Credential)
	prototypeStatus(t, c, "http://alpha.test/", http.StatusOK)
	if got := <-dialed; got != net.JoinHostPort(prototypeCheckedIP.String(), "80") {
		t.Fatalf("dialled %q, want checked address", got)
	}
	allowed := <-decisions
	if !allowed.Allowed || allowed.Run != "run-A" || allowed.Agent != "agent-A" || allowed.Task != "task-A" || allowed.SessionID != s.ID || allowed.Method != http.MethodGet || allowed.Destination != "alpha.test:80" || allowed.Address != net.JoinHostPort(prototypeCheckedIP.String(), "80") {
		t.Fatalf("allowed decision lacks attribution: %+v", allowed)
	}
	prototypeStatus(t, c, "http://beta.test/", http.StatusBadGateway)
	if denied := <-decisions; denied.Allowed || denied.Reason != "dial_refused" || denied.Address != "" {
		t.Fatalf("address refusal was not audited: %+v", denied)
	}
	prototypeStatus(t, c, "http://metadata.google.internal/", http.StatusForbidden)
	if denied := <-decisions; denied.Allowed || denied.Reason != "cloud_metadata_denied" {
		t.Fatalf("metadata refusal was not audited: %+v", denied)
	}
	prototypeStatus(t, c, "http://alpha.test/", http.StatusBadGateway)
	<-decisions
	mu.Lock()
	defer mu.Unlock()
	if lookups["alpha.test"] != 2 || lookups["beta.test"] != 1 || lookups["metadata.google.internal"] != 0 {
		t.Fatalf("unexpected lookup counts: %v", lookups)
	}
	select {
	case address := <-dialed:
		t.Fatalf("unexpected additional dial to %q", address)
	default:
	}
}

func TestPrototypeScopedEgressStrictAddressAndSocketChecks(t *testing.T) {
	d, err := newScopedEgressDialer(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "100.64.0.1", "fd00::1", "::ffff:127.0.0.1"} {
		if _, err := d.checked(t.Context(), ip, 443); err == nil {
			t.Errorf("strict address policy accepted protected address %s", ip)
		}
	}
	if _, err := d.checked(t.Context(), prototypeCheckedIP.String(), 443); err != nil {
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

func TestPrototypeScopedEgressAllowlistPorts(t *testing.T) {
	scope := &proxySessionScope{allow: []string{"alpha.test", "*.beta.test", "other.test:8443"}}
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

func TestPrototypeScopedEgressTLSRemainsEndToEnd(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(site.Close)
	rt := prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
	})
	s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"example.com"}})
	tr := site.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr, User: url.UserPassword("run", s.Credential)})
	defer tr.CloseIdleConnections()
	prototypeStatus(t, &http.Client{Transport: tr, Timeout: 3 * time.Second}, "https://example.com/", http.StatusOK)
}

func prototypeUpstreamListener(t *testing.T) (net.Listener, *url.URL) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, &url.URL{Scheme: "http", Host: ln.Addr().String()}
}

func unexpectedPrototypeDirectDial(context.Context, string, string) (net.Conn, error) {
	return nil, fmt.Errorf("unexpected direct connection")
}

func TestPrototypeScopedEgressUpstreamCheckedAddress(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			ln, upstream := prototypeUpstreamListener(t)
			upstream.User = url.UserPassword("fixture", "local-secret")
			asks := make(chan string, 1)
			done := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					done <- err
					return
				}
				defer c.Close()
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
			rt := prototypeGatewayWithUpstream(t, upstream, unexpectedPrototypeDirectDial)
			s, addr := prototypeSession(t, rt, ProxySessionPolicy{AllowHosts: []string{"alpha.test", "alpha.test:8443"}})
			port := "80"
			if method == http.MethodConnect {
				port = "8443"
				c, br := prototypeTunnel(t, addr, s)
				prototypePing(t, c, br)
				_ = c.Close()
			} else {
				prototypeStatus(t, prototypeClient(addr, s.Credential), "http://alpha.test/", http.StatusOK)
			}
			select {
			case got := <-asks:
				if got != net.JoinHostPort(prototypeCheckedIP.String(), port) {
					t.Fatalf("upstream CONNECT target %q was not the checked address", got)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream did not receive a connection")
			}
			rt.RevokeWrapSession(s.ID)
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

func prototypeStalledUpstream(t *testing.T) (*url.URL, <-chan struct{}, <-chan struct{}) {
	t.Helper()
	ln, upstream := prototypeUpstreamListener(t)
	started, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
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

func prototypeSendPending(t *testing.T, addr string, s ProxySession, method string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	auth := base64.StdEncoding.EncodeToString([]byte("run:" + s.Credential))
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

func TestPrototypeScopedEgressEndsUpstreamHandshake(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		for _, action := range []string{"revoke", "disconnect", "deadline"} {
			t.Run(method+"/"+action, func(t *testing.T) {
				upstream, started, ended := prototypeStalledUpstream(t)
				rt := prototypeGatewayWithUpstream(t, upstream, unexpectedPrototypeDirectDial)
				policy := ProxySessionPolicy{AllowHosts: []string{"alpha.test", "alpha.test:8443"}}
				if action == "deadline" {
					policy.Deadline = time.Now().Add(time.Second)
				}
				s, addr := prototypeSession(t, rt, policy)
				c := prototypeSendPending(t, addr, s, method)
				prototypeWait(t, started)
				switch action {
				case "revoke":
					rt.RevokeWrapSession(s.ID)
					prototypeWait(t, s.Done)
				case "disconnect":
					_ = c.Close()
				case "deadline":
					prototypeWait(t, s.Done)
				}
				prototypeWait(t, ended)
			})
		}
	}
}

func TestPrototypeScopedEgressRevokeEndsLookup(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			started, ended := make(chan struct{}), make(chan struct{})
			rt := prototypeGateway(t, unexpectedPrototypeDirectDial)
			rt.scopedDialer.resolver = prototypeResolverFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
				close(started)
				<-ctx.Done()
				close(ended)
				return nil, ctx.Err()
			})
			s, addr := prototypeSession(t, rt, ProxySessionPolicy{Run: "run-lookup", AllowHosts: []string{"alpha.test", "alpha.test:8443"}})
			prototypeSendPending(t, addr, s, method)
			prototypeWait(t, started)
			rt.RevokeProxyRun("run-lookup")
			select {
			case <-ended:
			default:
				t.Fatal("revocation returned with DNS lookup pending")
			}
			prototypeWait(t, s.Done)
		})
	}
}

// The load fixture speaks HTTP on port 80 and echoes a raw tunnel on 8443.
// Both stay connected until the session closes them.
func servePrototypeLoad(c net.Conn, br *bufio.Reader, port string, done chan struct{}) {
	defer close(done)
	defer c.Close()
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

func TestPrototypeScopedEgressRevokeUnderLoad(t *testing.T) {
	for _, upstreamEnabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("upstream=%t", upstreamEnabled), func(t *testing.T) {
			closed := make(chan chan struct{}, 16)
			var rt *GatewayRuntime
			if upstreamEnabled {
				ln, upstream := prototypeUpstreamListener(t)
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
							servePrototypeLoad(c, br, port, done)
						}()
					}
				}()
				rt = prototypeGatewayWithUpstream(t, upstream, unexpectedPrototypeDirectDial)
			} else {
				rt = prototypeGateway(t, func(ctx context.Context, network, address string) (net.Conn, error) {
					_, port, err := net.SplitHostPort(address)
					if err != nil {
						return nil, err
					}
					c, remote := net.Pipe()
					done := make(chan struct{})
					closed <- done
					go servePrototypeLoad(remote, bufio.NewReader(remote), port, done)
					return c, nil
				})
			}
			policy := ProxySessionPolicy{Run: "run-A", AllowHosts: []string{"alpha.test", "alpha.test:8443"}}
			a, addrA := prototypeSession(t, rt, policy)
			a2, addrA2 := prototypeSession(t, rt, policy)
			policy.Run = "run-B"
			b, addrB := prototypeSession(t, rt, policy)
			var aClosed []chan struct{}
			var readers []*bufio.Reader
			var bodies []io.ReadCloser
			for i := range 6 {
				s, addr := a, addrA
				if i%2 == 0 {
					s, addr = a2, addrA2
				}
				c, br := prototypeTunnel(t, addr, s)
				prototypePing(t, c, br)
				readers = append(readers, br)
				aClosed = append(aClosed, <-closed)
				resp, err := prototypeClient(addr, s.Credential).Get("http://alpha.test/")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(resp.Body, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				bodies = append(bodies, resp.Body)
				aClosed = append(aClosed, <-closed)
			}
			bc, br := prototypeTunnel(t, addrB, b)
			prototypePing(t, bc, br)
			bClosed := <-closed
			var revokes sync.WaitGroup
			for range 4 {
				revokes.Go(func() {
					rt.RevokeProxyRun("run-A")
					select {
					case <-a.Done:
					default:
						t.Error("revocation returned before run A closed")
					}
					select {
					case <-a2.Done:
					default:
						t.Error("revocation returned before run A's second session closed")
					}
				})
			}
			revokes.Wait()
			for _, done := range aClosed {
				prototypeWait(t, done)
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
			prototypePing(t, bc, br)
			rt.RevokeProxyRun("run-B")
			prototypeWait(t, bClosed)
		})
	}
}

func TestPrototypeScopedEgressDeadlineRevokeRace(t *testing.T) {
	rt := prototypeGateway(t, unexpectedPrototypeDirectDial)
	for i := range 30 {
		s, addr := prototypeSession(t, rt, ProxySessionPolicy{Deadline: time.Now().Add(time.Duration(i%3-1) * time.Microsecond)})
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() { rt.RevokeWrapSession(s.ID) })
		}
		wg.Wait()
		prototypeWait(t, s.Done)
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			t.Fatal("deadline and concurrent revoke left a listener open")
		}
	}
}
