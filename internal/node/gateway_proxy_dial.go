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
	"time"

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

func (d *scopedEgressDialer) checked(ctx context.Context, host string, port int) ([]netip.AddrPort, error) {
	if isCloudMetadataName(host) {
		return nil, errors.New("cloud metadata service refused")
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("invalid egress port")
	}
	allowed, err := resolveEgressAddrs(ctx, d.resolver, host, d.guard.SafeAddr)
	if err != nil {
		return nil, err
	}
	checked := make([]netip.AddrPort, 0, len(allowed))
	for _, ip := range allowed {
		checked = append(checked, netip.AddrPortFrom(ip, uint16(port)))
	}
	return checked, nil
}

// dial tries only addresses from one validated DNS answer, within the caller's
// existing dial deadline. A definitive upstream rejection ends the attempt.
func (d *scopedEgressDialer) dial(ctx context.Context, host string, port int, own func(net.Conn) (net.Conn, error)) (net.Conn, netip.AddrPort, error) {
	checked, err := d.checked(ctx, host, port)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	var attempted netip.AddrPort
	var lastErr error
	for i, address := range checked {
		if err := ctx.Err(); err != nil {
			return nil, attempted, err
		}
		attempted = address
		attemptCtx := ctx
		var cancel context.CancelFunc
		if deadline, ok := ctx.Deadline(); ok && len(checked)-i > 1 {
			// Reserve time for the remaining addresses if an earlier one
			// is unreachable. The original deadline remains the hard limit.
			attemptCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(checked)-i))
		}
		c, err := d.open(attemptCtx, address, own)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return c, address, nil
		}
		lastErr = err
		var refusal *upstreamConnectError
		if errors.As(err, &refusal) && !refusal.retryable() {
			break
		}
	}
	return nil, attempted, lastErr
}

// open connects to a checked address. The session takes ownership before any
// upstream handshake begins, so either cancellation or revocation can close it.
func (d *scopedEgressDialer) open(ctx context.Context, checked netip.AddrPort, own func(net.Conn) (net.Conn, error)) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.upstream == nil {
		c, err := d.dialDirect(ctx, "tcp", checked.String())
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
	reader, err := d.connectUpstream(c, checked.String())
	if !stop() {
		_ = c.Close()
		return nil, context.Cause(ctx)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &bufferedProxyConn{Conn: c, reader: reader}, nil
}

// An explicit upstream rejection (for example an authentication or policy
// denial) is final. Only gateway reachability failures allow another checked IP.
type upstreamConnectError struct {
	code   int
	status string
}

func (e *upstreamConnectError) Error() string {
	return fmt.Sprintf("upstream proxy refused CONNECT: %s", e.status)
}

func (e *upstreamConnectError) retryable() bool {
	return e.code == http.StatusBadGateway || e.code == http.StatusServiceUnavailable || e.code == http.StatusGatewayTimeout
}

func (d *scopedEgressDialer) connectUpstream(c net.Conn, checked string) (*bufio.Reader, error) {
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: checked}, Host: checked, Header: make(http.Header)}
	if user := d.upstream.User; user != nil {
		password, _ := user.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+password)))
	}
	if err := req.Write(c); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &upstreamConnectError{code: resp.StatusCode, status: resp.Status}
	}
	// Bytes read past the response headers already belong to the tunnel.
	return reader, nil
}

type bufferedProxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedProxyConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *bufferedProxyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
