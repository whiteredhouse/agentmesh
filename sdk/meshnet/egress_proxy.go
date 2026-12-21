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
	"maps"
	"net"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/google/agentmesh/internal/node"
)

// ErrEgressProxyClosed is returned by EgressProxy methods after Close.
var ErrEgressProxyClosed = errors.New("meshnet: egress proxy is closed")

// ErrEgressProxyNotStarted is returned by EgressProxy session methods before Start.
var ErrEgressProxyNotStarted = errors.New("meshnet: egress proxy is not started")

// EgressProxy serves an HTTP and CONNECT forward proxy to sandboxed
// workloads, one listener-bound session per workload. A session's
// credential is accepted only on the listener the session was bound to, its
// destinations are a fixed subset of AllowHosts, every destination address
// is resolved once and checked before it is dialled, and revoking the session
// closes its listener and every connection it owns before returning. A
// session keeps at most 256 workload connections open and closes one after 90
// seconds idle between requests. A connection over the limit gets 503, or is
// closed unanswered while 16 refusals are already being written, and is
// counted in agentmesh_scoped_egress_connections_refused_total.
//
// EgressProxy needs no mesh membership and starts no gateway: it is only
// this proxy. Configure the fields before Start and do not change them after.
type EgressProxy struct {
	// AllowHosts is the ceiling for every session, in
	// gateway.egress_proxy.allow_hosts syntax and with its port reading: an
	// entry without a port allows 443 to CONNECT and 80 to a plain HTTP
	// request. A session reaches a destination only when both this list and
	// the session's own AllowHosts match it. Empty refuses every destination.
	AllowHosts []string

	// UpstreamProxy, when set, is a trusted http:// proxy that every checked
	// connection goes through, with CONNECT to the checked address and port.
	// Userinfo in the URL is sent as Proxy-Authorization. Sessions cannot
	// change it.
	UpstreamProxy *url.URL

	// OnDecision, when non-nil, receives allow and deny decisions in order
	// on one goroutine of its own, behind a queue of 1024. It receives every
	// refusal: while the queue is full, a refused request waits for room
	// (counted in agentmesh_scoped_egress_refusals_waited_total), and one
	// whose session is revoked meanwhile is delivered after the queue.
	// Allowed decisions are best effort: while the queue is full they skip
	// OnDecision and are counted in
	// agentmesh_scoped_egress_decisions_dropped_total. Every decision is
	// logged and counted whether or not it reaches OnDecision. A panic in
	// OnDecision is recovered, logged and counted in
	// agentmesh_scoped_egress_decision_callback_panics_total. OnDecision may
	// revoke sessions, also during Close, but must not call Close or
	// Shutdown, which wait for queued decisions to be delivered.
	OnDecision func(EgressDecision)

	mu      sync.Mutex
	proxy   *node.ScopedEgressProxy
	started bool
	// drained and closed are non-nil once Close or Shutdown has begun.
	// drained is closed when every session has drained, and closed when
	// queued decisions have also been passed to OnDecision.
	drained, closed chan struct{}
}

// EgressSessionPolicy is copied when a session is prepared and never changes.
type EgressSessionPolicy struct {
	// Owner is an opaque identifier chosen by the caller, such as a sandbox
	// or workload id. It is reported with every decision, and RevokeOwner
	// revokes every session that carries it.
	Owner string

	// Labels are reported with every decision. They do not affect policy.
	Labels map[string]string

	// AllowHosts lists the destinations this session may reach, in
	// gateway.egress_proxy.allow_hosts syntax and port reading, like
	// EgressProxy.AllowHosts: an entry without a port allows 443 to CONNECT
	// and 80 to a plain HTTP request. Empty refuses every destination.
	// PrepareSession and ServeSession refuse a malformed entry.
	AllowHosts []string

	// Deadline revokes the session at that time. Zero means eight hours
	// after the session is prepared.
	Deadline time.Time
}

// EgressSession is one prepared listener-bound session.
type EgressSession struct {
	// ID names the session for BindSession and RevokeSession.
	ID string

	// Credential is the proxy password the workload sends in
	// Proxy-Authorization Basic (any user name), for example
	// HTTPS_PROXY=http://sandbox:<Credential>@<listener address>. It is
	// accepted only on the listener given to BindSession.
	Credential string

	// ExpireTime is when the session is revoked if nothing revokes it sooner.
	ExpireTime time.Time

	// Done is closed once the session has been revoked and every listener,
	// connection and request it owned has ended.
	Done <-chan struct{}
}

// EgressDecision records one request on a session. Owner, Labels and
// SessionID come from the session that owns the listener, never from the
// request.
type EgressDecision struct {
	Owner     string
	Labels    map[string]string
	SessionID string
	Method    string
	// Destination is the requested host and port.
	Destination string
	// Address is the checked IP address and port that was dialled, empty
	// when no dial was attempted.
	Address string
	Allowed bool
	// Status is the decision as an HTTP status: 200 for an allowed tunnel,
	// the upstream status for an allowed forwarded request, and the refusal
	// status otherwise.
	Status int
	// ResponseStatus is the status line actually sent to the workload, or 0
	// when the request ended before one was sent (for example when the
	// workload went away first). It differs from Status when a CONNECT tunnel
	// was refused after "200 Connection Established", as the TLS ClientHello
	// check on port 443 is: the workload saw 200 and then a closed
	// connection.
	ResponseStatus int
	// Reason is empty for an allowed request and names the refusal otherwise,
	// for example session_host_not_allowed, dial_refused or
	// cloud_metadata_denied.
	Reason string
}

// Start validates the configuration and starts the proxy. It refuses a ctx
// that has already ended; cancelling ctx later does not stop the proxy: call
// Close.
func (p *EgressProxy) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed != nil {
		return ErrEgressProxyClosed
	}
	if p.started {
		return errors.New("meshnet: egress proxy already started")
	}
	var onDecision func(node.ScopedEgressDecision)
	if p.OnDecision != nil {
		report := p.OnDecision
		onDecision = func(d node.ScopedEgressDecision) {
			report(EgressDecision{
				Owner: d.Owner, Labels: d.Labels, SessionID: d.SessionID, Method: d.Method,
				Destination: d.Destination, Address: d.Address, Allowed: d.Allowed, Status: d.Status,
				ResponseStatus: d.ResponseStatus, Reason: d.Reason,
			})
		}
	}
	proxy, err := node.NewScopedEgressProxy(node.ScopedEgressOptions{
		AllowHosts: slices.Clone(p.AllowHosts),
		Upstream:   p.UpstreamProxy,
		OnDecision: onDecision,
	})
	if err != nil {
		return err
	}
	p.proxy = proxy
	p.started = true
	return nil
}

func (p *EgressProxy) sessions() (*node.ScopedEgressProxy, error) {
	proxy, _, err := p.state()
	return proxy, err
}

// state returns the node proxy of a started EgressProxy, or, once Close has
// begun, the channel closed when every session has drained.
func (p *EgressProxy) state() (*node.ScopedEgressProxy, <-chan struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed != nil:
		return nil, p.drained, ErrEgressProxyClosed
	case !p.started:
		return nil, nil, ErrEgressProxyNotStarted
	}
	return p.proxy, nil, nil
}

// PrepareSession creates a session before its listener exists, so the
// credential can be placed in the workload's configuration first. The
// credential is accepted nowhere until BindSession. Revocation or the
// deadline can end a prepared session that was never bound.
func (p *EgressProxy) PrepareSession(policy EgressSessionPolicy) (*EgressSession, error) {
	proxy, err := p.sessions()
	if err != nil {
		return nil, err
	}
	s, err := proxy.PrepareSession(nodeSessionPolicy(policy))
	if err != nil {
		return nil, err
	}
	return &EgressSession{ID: s.ID, Credential: s.Credential, ExpireTime: s.Deadline, Done: s.Done}, nil
}

// BindSession serves a prepared session on ln, which should be reachable only
// from that session's workload, such as a Unix socket or a port mapped into
// one sandbox. The session owns ln from then on, and closes it even when
// BindSession fails. If ln stops accepting, the session is revoked.
func (p *EgressProxy) BindSession(id string, ln net.Listener) error {
	proxy, err := p.sessions()
	if err != nil {
		_ = ln.Close()
		return err
	}
	return proxy.BindSession(id, ln)
}

// ServeSession prepares a session and binds it to ln in one step, for callers
// that already have the listener.
func (p *EgressProxy) ServeSession(ln net.Listener, policy EgressSessionPolicy) (*EgressSession, error) {
	proxy, err := p.sessions()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	s, err := proxy.ServeSession(ln, nodeSessionPolicy(policy))
	if err != nil {
		return nil, err
	}
	return &EgressSession{ID: s.ID, Credential: s.Credential, ExpireTime: s.Deadline, Done: s.Done}, nil
}

// RevokeSession revokes one session and returns once everything it owned has
// ended. Revoking an unknown or already revoked session does nothing. While
// Close or Shutdown is running, it returns once every session has drained.
func (p *EgressProxy) RevokeSession(id string) {
	proxy, closing, _ := p.state()
	switch {
	case closing != nil:
		<-closing
	case proxy != nil:
		proxy.RevokeSession(id)
	}
}

// RevokeOwner revokes every session whose policy named owner, and returns
// once each has drained. An empty owner revokes nothing. While Close or
// Shutdown is running, it returns once every session has drained.
func (p *EgressProxy) RevokeOwner(owner string) {
	proxy, closing, _ := p.state()
	switch {
	case closing != nil:
		<-closing
	case proxy != nil:
		proxy.RevokeOwner(owner)
	}
}

// Close revokes every session and stops the proxy. It returns nil once every
// session has drained and queued decisions have been passed to OnDecision,
// also when another Close or Shutdown is already running. OnDecision must
// not call Close or Shutdown, which wait for it; it may revoke sessions.
func (p *EgressProxy) Close() error {
	return p.Shutdown(context.Background())
}

// Shutdown is Close with a deadline: it revokes every session and stops the
// proxy, and returns ctx.Err() if ctx ends before every session has drained
// and queued decisions have been delivered.
// Draining then continues in the background, and a later Close or Shutdown
// waits for it. Revoking a session closes its listener and connections, so
// draining normally ends at once; the deadline bounds a handler that does
// not.
func (p *EgressProxy) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	if p.closed == nil {
		drained, closed := make(chan struct{}), make(chan struct{})
		p.drained, p.closed = drained, closed
		proxy := p.proxy
		p.proxy = nil
		go func() {
			if proxy != nil {
				proxy.Close()
			}
			close(drained)
			if proxy != nil {
				<-proxy.Delivered()
			}
			close(closed)
		}()
	}
	closed := p.closed
	p.mu.Unlock()
	select {
	case <-closed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func nodeSessionPolicy(policy EgressSessionPolicy) node.ScopedEgressPolicy {
	return node.ScopedEgressPolicy{
		Owner:      policy.Owner,
		Labels:     maps.Clone(policy.Labels),
		AllowHosts: slices.Clone(policy.AllowHosts),
		Deadline:   policy.Deadline,
	}
}
