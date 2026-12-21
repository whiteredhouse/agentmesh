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

package node_test

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/export/node"
)

func TestEmbeddedProxySessionLifecycle(t *testing.T) {
	runtime, err := node.NewGatewayRuntime(t.Context(), node.GatewayRuntimeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	session, err := runtime.PrepareProxySession(&api.CreateWrapSessionRequest{EnableProxy: true}, node.ProxySessionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if session.ID == "" || session.Credential == "" {
		t.Fatal("embedded proxy session omitted its identity")
	}
	// The sandbox's environment can use the credential before it creates its listener.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.BindProxySession(session.ID, listener); err != nil {
		t.Fatal(err)
	}
	u := &url.URL{Scheme: "http", Host: listener.Addr().String(), User: url.UserPassword("run", session.Credential)}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}, Timeout: 2 * time.Second}
	resp, err := client.Get("http://example.invalid/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bound native credential response = %d, want 403", resp.StatusCode)
	}
	runtime.RevokeWrapSession(session.ID)
	select {
	case <-session.Done:
	case <-time.After(2 * time.Second):
		t.Fatal("embedded proxy session did not revoke")
	}
}

func TestEmbeddedProxySessionRevokedBeforeBinding(t *testing.T) {
	runtime, err := node.NewGatewayRuntime(t.Context(), node.GatewayRuntimeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	session, err := runtime.PrepareProxySession(&api.CreateWrapSessionRequest{EnableProxy: true}, node.ProxySessionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	runtime.RevokeWrapSession(session.ID)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := runtime.BindProxySession(session.ID, listener); err == nil {
		t.Fatal("revoked session accepted a listener")
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("failed bind left a listener open")
	}
}

func TestEmbeddedProxySessionUnixListener(t *testing.T) {
	runtime, err := node.NewGatewayRuntime(t.Context(), node.GatewayRuntimeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	dir, err := os.MkdirTemp("", "am-proxy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "egress.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	session, err := runtime.ServeProxySession(listener, &api.CreateWrapSessionRequest{EnableProxy: true}, node.ProxySessionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		credential string
		status     int
	}{
		{session.Credential, http.StatusForbidden},
		{"", http.StatusProxyAuthRequired},
	} {
		proxyURL := &url.URL{Scheme: "http", Host: "proxy.invalid", User: url.UserPassword("run", test.credential)}
		tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}, DisableKeepAlives: true}
		c := &http.Client{Transport: tr, Timeout: 2 * time.Second}
		resp, err := c.Get("http://example.invalid/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != test.status {
			t.Fatalf("Unix proxy response = %d, want %d", resp.StatusCode, test.status)
		}
	}
	runtime.RevokeWrapSession(session.ID)
}
