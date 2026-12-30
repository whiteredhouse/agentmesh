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
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/peer"
)

// TestConstantTimeEqual is a correctness check, not a timing one: a timing
// assertion in a unit test is flaky enough to be worse than nothing. What it
// pins is that swapping the comparison for a constant-time one did not change
// the answer for any of the shapes the plain == used to handle, in particular
// that a prefix of the token is still not the token.
func TestConstantTimeEqual(t *testing.T) {
	const token = "s3cret-sidecar-token"

	tests := []struct {
		name string
		got  string
		want bool
	}{
		{name: "identical", got: token, want: true},
		{name: "empty against a secret", got: ""},
		{name: "prefix", got: token[:len(token)-1]},
		{name: "longer", got: token + "x"},
		{name: "same length, one byte off", got: "s3cret-sidecar-tokeN"},
		{name: "different case", got: "S3CRET-SIDECAR-TOKEN"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := constantTimeEqual(tt.got, token); got != tt.want {
				t.Errorf("constantTimeEqual(%q, %q) = %v, want %v", tt.got, token, got, tt.want)
			}
		})
	}

	// Two empty strings hash alike, so this holds; withAuth never reaches here
	// with an empty configured token, but the function should not pretend.
	if !constantTimeEqual("", "") {
		t.Error("constantTimeEqual(\"\", \"\") = false, want true")
	}
}

// TestSidecarReadyzFollowsTheMeshConnection pins that the sidecar's /readyz
// says what the metrics listener's does: 503 until the node holds an
// authenticated, connected router, then 200, on the socket and on TCP. A
// harness that reads readiness over the socket, as agentmesh-bench does so
// that a member binds no loopback port, learns the same thing a kubelet
// probing the metrics port would.
func TestSidecarReadyzFollowsTheMeshConnection(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	host, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Close() }()
	node := &AgentMeshNode{
		Host:           host,
		Store:          store,
		BiscuitTimeout: 500 * time.Millisecond,
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	node.Directory = &routerDirectory{host: host, routers: node.attachedRouters, addrs: host.Addrs}
	socketPath := shortSocketPath(t, "agentmesh.sock")
	srv, err := StartSidecarServer(node, "127.0.0.1:0", socketPath, "test-token", "", "", "")
	if err != nil {
		t.Fatalf("failed to start sidecar server: %v", err)
	}
	defer func() { _ = srv.Close() }()
	socket := waitForSocket(t, socketPath)
	tcp := &http.Client{Timeout: 2 * time.Second}

	readyz := func(t *testing.T, client *http.Client, url string) int {
		t.Helper()
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}
	for name, url := range map[string]string{"socket": "http://localhost/readyz", "tcp": "http://" + node.BoundHTTPAddr + "/readyz"} {
		client := socket
		if name == "tcp" {
			client = tcp
		}
		if code := readyz(t, client, url); code != http.StatusServiceUnavailable {
			t.Errorf("%s /readyz = %d with no authenticated router, want 503", name, code)
		}
	}

	routerHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = routerHost.Close() }()
	if err := host.Connect(t.Context(), peer.AddrInfo{ID: routerHost.ID(), Addrs: routerHost.Addrs()}); err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	node.authenticatedRouters = map[peer.ID]bool{routerHost.ID(): true}
	node.mu.Unlock()
	for name, url := range map[string]string{"socket": "http://localhost/readyz", "tcp": "http://" + node.BoundHTTPAddr + "/readyz"} {
		client := socket
		if name == "tcp" {
			client = tcp
		}
		if code := readyz(t, client, url); code != http.StatusOK {
			t.Errorf("%s /readyz = %d once a router is authenticated and connected, want 200", name, code)
		}
	}
}

// TestMetricsGatedOnTCPButNotOnTheSocket pins where the metrics endpoint sits in
// the sidecar's trust model. Its labels carry peer IDs and per-peer request
// counts, and the TCP listener is reachable by any local process, so it is
// gated there. Reaching the socket already proves the caller owns it, which is
// the same bar as reading the token file, and every scrape in this repo goes
// that way.
func TestMetricsGatedOnTCPButNotOnTheSocket(t *testing.T) {
	node := &AgentMeshNode{
		BiscuitTimeout: 500 * time.Millisecond,
		services:       NewServiceRegistry(&fakeDHT{}, 0),
	}
	socketPath := shortSocketPath(t, "agentmesh.sock")

	srv, err := StartSidecarServer(node, "127.0.0.1:0", socketPath, "test-token", "", "", "")
	if err != nil {
		t.Fatalf("failed to start sidecar server: %v", err)
	}
	defer func() { _ = srv.Close() }()

	client := waitForSocket(t, socketPath)

	resp, err := client.Get("http://localhost/metrics")
	if err != nil {
		t.Fatalf("socket metrics request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("untokened socket scrape: got status %d, want %d", resp.StatusCode, http.StatusOK)
	}

	tcpClient := &http.Client{Timeout: 2 * time.Second}
	tcpResp, err := tcpClient.Get("http://" + node.BoundHTTPAddr + "/metrics")
	if err != nil {
		t.Fatalf("tcp metrics request failed: %v", err)
	}
	defer func() { _ = tcpResp.Body.Close() }()
	if tcpResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("untokened TCP scrape: got status %d, want %d", tcpResp.StatusCode, http.StatusUnauthorized)
	}
}

// TestLocalSocketGuard pins that a connection the guard refuses reaches no
// handler, not even a public one, whatever the HTTP version, that one it
// passes is the owner's as without a guard, and that it is not asked about
// TCP connections.
func TestLocalSocketGuard(t *testing.T) {
	var refuse atomic.Bool
	var asked atomic.Int32
	node := &AgentMeshNode{
		BiscuitTimeout: 500 * time.Millisecond,
		services:       NewServiceRegistry(&fakeDHT{}, 0),
		config: Options{LocalSocketGuard: func(c net.Conn) error {
			asked.Add(1)
			if _, ok := c.(*net.UnixConn); !ok {
				t.Errorf("the guard got a %T, want a *net.UnixConn", c)
			}
			if refuse.Load() {
				return errors.New("not for you")
			}
			return nil
		}},
	}
	socketPath := shortSocketPath(t, "agentmesh.sock")
	srv, err := StartSidecarServer(node, "127.0.0.1:0", socketPath, "test-token", "", "", "")
	if err != nil {
		t.Fatalf("failed to start sidecar server: %v", err)
	}
	defer func() { _ = srv.Close() }()
	waitForSocket(t, socketPath)

	// Each request is on a connection of its own, which the guard is asked
	// about.
	get := func(t *testing.T, h2c bool, path string) (int, string) {
		t.Helper()
		var protocols http.Protocols
		protocols.SetHTTP1(!h2c)
		protocols.SetUnencryptedHTTP2(h2c)
		transport := &http.Transport{Protocols: &protocols, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		resp, err := client.Get("http://localhost" + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		return resp.StatusCode, string(body)
	}
	for _, h2c := range []bool{false, true} {
		for _, path := range []string{"/metrics", "/healthz"} {
			refuse.Store(false)
			if code, body := get(t, h2c, path); code != http.StatusOK {
				t.Errorf("passed, h2c %v: GET %s = %d %q, want 200", h2c, path, code, body)
			}
			refuse.Store(true)
			if code, body := get(t, h2c, path); code != http.StatusForbidden || strings.TrimSpace(body) != "not for you" {
				t.Errorf("refused, h2c %v: GET %s = %d %q, want 403 with the guard's reason", h2c, path, code, body)
			}
		}
	}

	before := asked.Load()
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + node.BoundHTTPAddr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || asked.Load() != before {
		t.Errorf("TCP /healthz = %d with the guard asked %d more times, want 200 and none", resp.StatusCode, asked.Load()-before)
	}
}
