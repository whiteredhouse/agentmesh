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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"code.dny.dev/ssrf"
)

type egressResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

// resolveEgressAddrs resolves once and returns only the checked addresses. Both
// the named Mesh egress dialer and the sandbox gateway use this routine.
func resolveEgressAddrs(ctx context.Context, resolver egressResolver, host string, safe func(netip.Addr) error) ([]netip.Addr, error) {
	var ips []netip.Addr
	if parsed, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{parsed}
	} else {
		var err error
		ips, err = resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", host)
	}
	var allowed []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if safe(ip) == nil {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("egress dial to %s refused: resolved IP is in a forbidden range", host)
	}
	return allowed, nil
}

// scopedEgressDialer is shared by the gateway's scoped sessions. Its settings
// belong to the trusted embedding program; agents cannot change them.
type scopedEgressDialer struct {
	resolver   egressResolver
	guard      *ssrf.Guardian
	upstream   *url.URL
	dialDirect func(context.Context, string, string) (net.Conn, error)
	dialProxy  func(context.Context, string, string) (net.Conn, error)
}

func newScopedEgressDialer(upstream *url.URL) (*scopedEgressDialer, error) {
	if upstream != nil {
		if upstream.Scheme != "http" || upstream.Hostname() == "" || (upstream.Path != "" && upstream.Path != "/") || upstream.RawQuery != "" || upstream.Fragment != "" {
			return nil, errors.New("egress upstream must be an HTTP proxy URL")
		}
		copy := *upstream
		upstream = &copy
	}
	guard := ssrf.New(ssrf.WithAnyPort())
	direct := &net.Dialer{Control: guard.Safe}
	proxy := &net.Dialer{}
	return &scopedEgressDialer{
		resolver: net.DefaultResolver, guard: guard, upstream: upstream,
		dialDirect: direct.DialContext, dialProxy: proxy.DialContext,
	}, nil
}

func isCloudMetadataName(host string) bool {
	switch strings.TrimSuffix(strings.ToLower(host), ".") {
	case "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
		return true
	}
	return false
}

func (d *scopedEgressDialer) checked(ctx context.Context, host string, port int) (string, error) {
	if isCloudMetadataName(host) {
		return "", errors.New("cloud metadata service refused")
	}
	if port < 1 || port > 65535 {
		return "", errors.New("invalid egress port")
	}
	allowed, err := resolveEgressAddrs(ctx, d.resolver, host, d.guard.SafeAddr)
	if err != nil {
		return "", err
	}
	return netip.AddrPortFrom(allowed[0], uint16(port)).String(), nil
}

// open connects to a checked address. The session takes ownership before any
// upstream handshake begins, so either cancellation or revocation can close it.
func (d *scopedEgressDialer) open(ctx context.Context, checked string, own func(net.Conn) (net.Conn, error)) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.upstream == nil {
		c, err := d.dialDirect(ctx, "tcp", checked)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			_ = c.Close()
			return nil, err
		}
		return own(c)
	}
	addr := d.upstream.Host
	if d.upstream.Port() == "" {
		addr = net.JoinHostPort(d.upstream.Hostname(), "80")
	}
	conn, err := d.dialProxy(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c, err := own(conn)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	err = d.connectUpstream(c, checked)
	if !stop() {
		_ = c.Close()
		return nil, context.Cause(ctx)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (d *scopedEgressDialer) connectUpstream(c net.Conn, checked string) error {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: checked}, Host: checked, Header: make(http.Header)}
	if user := d.upstream.User; user != nil {
		password, _ := user.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+password)))
	}
	if err := req.Write(c); err != nil {
		return err
	}
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream proxy refused CONNECT: %s", resp.Status)
	}
	if reader.Buffered() != 0 {
		return errors.New("upstream proxy sent premature tunnel data")
	}
	return nil
}
