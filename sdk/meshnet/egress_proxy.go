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

	"github.com/google/agentmesh/api"
	"github.com/google/agentmesh/internal/node"
)

// ErrEgressProxyClosed is returned by EgressProxy methods after Close.
var ErrEgressProxyClosed = errors.New("meshnet: egress proxy is closed")

// ErrEgressProxyNotStarted is returned by EgressProxy session methods before Start.
var ErrEgressProxyNotStarted = errors.New("meshnet: egress proxy is not started")

// EgressProxy serves the node's native HTTP and CONNECT forward proxy to
// sandboxed workloads, one listener-bound session per workload. A session's
// credential is accepted only on the listener the session was bound to, its
// destinations are a fixed subset of AllowHosts, every destination address
// is resolved once and checked before it is dialled, and revoking the session
// closes its listener and every connection it owns before returning.
//
// EgressProxy needs no mesh membership: sessions use the gateway's public
// egress. Configure the fields before Start and do not change them after.
type EgressProxy struct {
	// AllowHosts is the ceiling for every session, in
	// gateway.egress_proxy.allow_hosts syntax: a session reaches a destination
	// only when both this list and the session's own AllowHosts match it.
	// Empty refuses every destination.
	AllowHosts []string

	// UpstreamProxy, when set, is a trusted http:// proxy that every checked
	// connection goes through, with CONNECT to the checked address and port.
	// Userinfo in the URL is sent as Proxy-Authorization. Sessions cannot
	// change it.
	UpstreamProxy *url.URL

	// OnDecision, when non-nil, receives every allow and deny on every session.
	// It is called concurrently from request handlers and must return promptly
	// without calling back into the EgressProxy. Decisions are also logged and
	// counted by the node whether or not OnDecision is set.
	OnDecision func(EgressDecision)

	mu      sync.Mutex
	rt      *node.GatewayRuntime
	started bool
	// closed is non-nil once Close or Shutdown has begun, and is closed when
	// every session has drained; closeErr is set before that.
	closed   chan struct{}
	closeErr error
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
	// gateway.egress_proxy.allow_hosts syntax. An entry without a port allows
	// ports 80 and 443. Empty refuses every destination. PrepareSession and
	// ServeSession refuse a malformed entry.
	AllowHosts []string

	// Deadline, when set, revokes the session at that time. Sessions never
	// outlive the gateway's maximum wrap session lifetime.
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

// Start validates the configuration and starts the proxy. Cancelling ctx
// does not stop it: call Close.
func (p *EgressProxy) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed != nil {
		return ErrEgressProxyClosed
	}
	if p.started {
		return errors.New("meshnet: egress proxy already started")
	}
	cfg, err := node.CompleteNodeConfig(api.NodeConfig{Gateway: api.GatewayConfig{
		Mode:        "public",
		Usage:       api.GatewayUsageConfig{Disabled: true},
		EgressProxy: api.GatewayEgressProxyConfig{Enabled: true, AllowHosts: slices.Clone(p.AllowHosts)},
	}})
	if err != nil {
		return err
	}
	var onDecision func(node.ProxyDecision)
	if p.OnDecision != nil {
		report := p.OnDecision
		onDecision = func(d node.ProxyDecision) {
			report(EgressDecision{
				Owner: d.Owner, Labels: d.Labels, SessionID: d.SessionID, Method: d.Method,
				Destination: d.Destination, Address: d.Address, Allowed: d.Allowed, Status: d.Status,
				ResponseStatus: d.ResponseStatus, Reason: d.Reason,
			})
		}
	}
	var upstream *url.URL
	if p.UpstreamProxy != nil {
		u := *p.UpstreamProxy
		upstream = &u
	}
	rt, err := node.NewGatewayRuntime(context.WithoutCancel(ctx), node.GatewayRuntimeOptions{
		NodeConfig:       cfg,
		ProxyUpstream:    upstream,
		ProxyDecisionLog: onDecision,
	})
	if err != nil {
		return err
	}
	p.rt = rt
	p.started = true
	return nil
}

func (p *EgressProxy) runtime() (*node.GatewayRuntime, error) {
	rt, _, err := p.state()
	return rt, err
}

// state returns the runtime of a started proxy, or the channel that Close
// closes once every session has drained when Close has begun.
func (p *EgressProxy) state() (*node.GatewayRuntime, <-chan struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed != nil:
		return nil, p.closed, ErrEgressProxyClosed
	case !p.started:
		return nil, nil, ErrEgressProxyNotStarted
	}
	return p.rt, nil, nil
}

// PrepareSession creates a session before its listener exists, so the
// credential can be placed in the workload's configuration first. The
// credential is accepted nowhere until BindSession. Revocation or the
// deadline can end a prepared session that was never bound.
func (p *EgressProxy) PrepareSession(policy EgressSessionPolicy) (*EgressSession, error) {
	rt, err := p.runtime()
	if err != nil {
		return nil, err
	}
	s, err := rt.PrepareProxySession(egressWrapRequest(), nodeProxyPolicy(policy))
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
	rt, err := p.runtime()
	if err != nil {
		_ = ln.Close()
		return err
	}
	return rt.BindProxySession(id, ln)
}

// ServeSession prepares a session and binds it to ln in one step, for callers
// that already have the listener.
func (p *EgressProxy) ServeSession(ln net.Listener, policy EgressSessionPolicy) (*EgressSession, error) {
	rt, err := p.runtime()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	s, err := rt.ServeProxySession(ln, egressWrapRequest(), nodeProxyPolicy(policy))
	if err != nil {
		return nil, err
	}
	return &EgressSession{ID: s.ID, Credential: s.Credential, ExpireTime: s.Deadline, Done: s.Done}, nil
}

// RevokeSession revokes one session and returns once everything it owned has
// ended. Revoking an unknown or already revoked session does nothing. While
// Close or Shutdown is running, it returns once every session has drained.
func (p *EgressProxy) RevokeSession(id string) {
	rt, closing, _ := p.state()
	switch {
	case closing != nil:
		<-closing
	case rt != nil:
		rt.RevokeWrapSession(id)
	}
}

// RevokeOwner revokes every session whose policy named owner, and returns
// once each has drained. An empty owner revokes nothing. While Close or
// Shutdown is running, it returns once every session has drained.
func (p *EgressProxy) RevokeOwner(owner string) {
	rt, closing, _ := p.state()
	switch {
	case closing != nil:
		<-closing
	case rt != nil:
		rt.RevokeProxySessions(owner)
	}
}

// Close revokes every session and stops the proxy. It returns once every
// session has drained, also when another Close or Shutdown is already
// running, and every call returns the result of stopping the proxy.
func (p *EgressProxy) Close() error {
	return p.Shutdown(context.Background())
}

// Shutdown is Close with a deadline: it revokes every session and stops the
// proxy, and returns ctx.Err() if ctx ends before every session has drained.
// Draining then continues in the background, and a later Close or Shutdown
// waits for it. Revoking a session closes its listener and connections, so
// draining normally ends at once; the deadline bounds a handler that does
// not.
func (p *EgressProxy) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	if p.closed == nil {
		closed := make(chan struct{})
		p.closed = closed
		rt := p.rt
		p.rt = nil
		go func() {
			if rt != nil {
				p.closeErr = rt.Close(context.Background())
			}
			close(closed)
		}()
	}
	closed := p.closed
	p.mu.Unlock()
	select {
	case <-closed:
		return p.closeErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func egressWrapRequest() *api.CreateWrapSessionRequest {
	return &api.CreateWrapSessionRequest{Client: "meshnet-egress", EnableProxy: true}
}

func nodeProxyPolicy(policy EgressSessionPolicy) node.ProxySessionPolicy {
	return node.ProxySessionPolicy{
		Owner:      policy.Owner,
		Labels:     maps.Clone(policy.Labels),
		AllowHosts: slices.Clone(policy.AllowHosts),
		Deadline:   policy.Deadline,
	}
}
