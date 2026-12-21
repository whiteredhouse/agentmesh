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
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// scopedEgressDialer is shared by a ScopedEgressProxy's sessions. Its
// settings belong to the trusted embedding program; sessions cannot change
// them.
type scopedEgressDialer struct {
	resolver   egressResolver
	dialDirect func(context.Context, string, string) (net.Conn, error)
}

func newScopedEgressDialer() *scopedEgressDialer {
	direct := &net.Dialer{Control: refuseForbiddenEgressDial}
	return &scopedEgressDialer{resolver: net.DefaultResolver, dialDirect: direct.DialContext}
}

// refuseForbiddenEgressDial checks the address the socket is about to connect
// to, after any resolution, so a direct dial never reaches an address that
// isForbiddenEgressAddr refuses even if the caller passed one in.
func refuseForbiddenEgressDial(_, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("egress dial to %q refused: %w", address, err)
	}
	if isForbiddenEgressAddr(addrPort.Addr(), false) {
		return fmt.Errorf("egress dial to %s refused: address is in a forbidden range", addrPort.Addr())
	}
	return nil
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
	allowed, err := resolveEgressAddrs(ctx, d.resolver, host, false)
	if err != nil {
		return nil, err
	}
	checked := make([]netip.AddrPort, 0, len(allowed))
	for _, ip := range allowed {
		checked = append(checked, netip.AddrPortFrom(ip, uint16(port)))
	}
	return checked, nil
}

// dial tries only addresses from one validated DNS answer, within the
// caller's dial deadline. It returns the last address it tried.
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
	}
	return nil, attempted, lastErr
}

// open connects to a checked address and hands the connection to the
// session, so that cancellation or revocation can close it.
func (d *scopedEgressDialer) open(ctx context.Context, checked netip.AddrPort, own func(net.Conn) (net.Conn, error)) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
