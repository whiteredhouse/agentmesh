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
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/google/agentmesh/api"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	scopedProxyDecisionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "agentmesh_gateway_scoped_proxy_decisions_total",
		Help: "Requests on listener-bound gateway proxy sessions, by outcome (allow, deny) and reason.",
	}, []string{"outcome", "reason"})
	scopedProxySessions = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "agentmesh_gateway_scoped_proxy_sessions",
		Help: "Listener-bound gateway proxy sessions prepared and not yet revoked.",
	})
)

// ProxySessionPolicy narrows the gateway forward proxy for one listener-bound
// wrap session. It is copied when the session is prepared and never changes.
type ProxySessionPolicy struct {
	// Owner is an opaque identifier chosen by the embedding program, such as
	// a sandbox or workload id. It is logged with every decision, and
	// RevokeProxySessions revokes every session that carries it.
	Owner string
	// Labels are logged with every decision. They do not affect policy.
	Labels map[string]string
	// AllowHosts lists the destinations this session may reach, in
	// gateway.egress_proxy.allow_hosts syntax. An entry without a port allows
	// ports 80 and 443. The gateway's own allowlist still applies, so a
	// destination must match both. Empty refuses every destination, and
	// PrepareProxySession refuses a malformed entry.
	AllowHosts []string
	// Deadline, when set and earlier than the wrap session's expiry, ends the
	// session early.
	Deadline time.Time
}

// ProxyDecision records one request on a listener-bound session. Owner,
// Labels and SessionID come from the listener's session, never from request
// headers.
type ProxyDecision struct {
	Owner                        string
	Labels                       map[string]string
	SessionID                    string
	Method, Destination, Address string
	Allowed                      bool
	// Status is the decision as an HTTP status: 200 for an allowed tunnel,
	// the upstream status for an allowed forwarded request, and the refusal
	// status otherwise.
	Status int
	// ResponseStatus is the status line the client received. It differs from
	// Status when a CONNECT tunnel was refused after "200 Connection
	// Established" was sent, as the TLS ClientHello check on port 443 is.
	ResponseStatus int
	Reason         string
}

// ProxySession identifies the native wrap session attached to a private listener.
type ProxySession struct {
	ID         string
	Credential string
	Deadline   time.Time
	Done       <-chan struct{}
}

type proxySessionScope struct {
	life      context.Context
	cancel    context.CancelFunc
	listener  net.Listener
	server    *http.Server
	sessionID string
	owner     string
	labels    map[string]string
	allow     []string
	transport *http.Transport
	dialer    *scopedEgressDialer
	done      chan struct{}
	mu        sync.Mutex
	closed    bool
	conns     map[net.Conn]struct{}
	active    sync.WaitGroup
}

type proxySessionContextKey struct{}

type proxyRequestAudit struct {
	scope       *proxySessionScope
	method      string
	address     string
	established bool
	recorded    bool
}

// markProxyTunnelEstablished records that the client has been sent
// "200 Connection Established", so a later refusal reports the response the
// client actually saw.
func markProxyTunnelEstablished(ctx context.Context) {
	if audit, ok := ctx.Value(proxySessionContextKey{}).(*proxyRequestAudit); ok {
		audit.established = true
	}
}

func sessionProxyScope(ctx context.Context) *proxySessionScope {
	if audit, ok := ctx.Value(proxySessionContextKey{}).(*proxyRequestAudit); ok {
		return audit.scope
	}
	return nil
}

func (rt *GatewayRuntime) recordScopedProxyDecision(ctx context.Context, dest string, status int, allowed bool, reason string) {
	audit, ok := ctx.Value(proxySessionContextKey{}).(*proxyRequestAudit)
	if !ok || audit.recorded {
		return
	}
	audit.recorded = true
	scope := audit.scope
	responseStatus := status
	if audit.established {
		responseStatus = http.StatusOK
	}
	d := ProxyDecision{Owner: scope.owner, Labels: maps.Clone(scope.labels), SessionID: scope.sessionID,
		Method: audit.method, Destination: dest, Address: audit.address, Allowed: allowed,
		Status: status, ResponseStatus: responseStatus, Reason: reason}
	outcome := "deny"
	if allowed {
		outcome = "allow"
	}
	metricReason := reason
	if metricReason == "" {
		metricReason = "allowed"
	}
	scopedProxyDecisionsTotal.WithLabelValues(outcome, metricReason).Inc()
	logger.Infow("Scoped Egress Decision", "owner", d.Owner, "labels", d.Labels,
		"session_id", d.SessionID, "method", d.Method, "destination", d.Destination, "address", d.Address,
		"allowed", d.Allowed, "status", d.Status, "response_status", d.ResponseStatus, "reason", d.Reason)
	if rt.proxyDecisionLog != nil {
		rt.proxyDecisionLog(d)
	}
}

// PrepareProxySession creates one native wrap session before the sandbox starts.
// Its credential is usable only after BindProxySession supplies its private
// listener. Cancellation or the deadline may revoke a prepared session as well.
func (rt *GatewayRuntime) PrepareProxySession(req *api.CreateWrapSessionRequest, policy ProxySessionPolicy) (ProxySession, error) {
	rt.attachMu.Lock()
	defer rt.attachMu.Unlock()
	if rt.closed {
		return ProxySession{}, ErrGatewayClosed
	}
	if !req.GetEnableProxy() {
		return ProxySession{}, errors.New("proxy session requires a proxy credential")
	}
	for i, entry := range policy.AllowHosts {
		if err := validateEgressAllowHostEntry(entry); err != nil {
			return ProxySession{}, fmt.Errorf("invalid proxy session allow_hosts[%d] (%q): %w", i, entry, err)
		}
	}
	wrap, err := rt.CreateWrapSession(req)
	if err != nil {
		return ProxySession{}, err
	}
	if wrap.GetEffectiveMode() != api.GatewayMode_GATEWAY_MODE_PUBLIC {
		rt.RevokeWrapSession(wrap.GetSessionId())
		return ProxySession{}, errors.New("scoped sandbox egress requires public gateway mode")
	}
	deadline := wrap.GetExpireTime().AsTime()
	if !policy.Deadline.IsZero() && policy.Deadline.Before(deadline) {
		deadline = policy.Deadline
	}
	life, cancel := context.WithDeadline(rt.baseCtx, deadline)
	scope := &proxySessionScope{
		life: life, cancel: cancel, allow: slices.Clone(policy.AllowHosts),
		sessionID: wrap.GetSessionId(), owner: policy.Owner, labels: maps.Clone(policy.Labels),
		done: make(chan struct{}), conns: make(map[net.Conn]struct{}),
		transport: rt.forwardTransport.Clone(),
		dialer:    rt.scopedDialer,
	}
	scopedProxySessions.Inc()
	rt.sessMu.Lock()
	ws := rt.sessions[wrap.GetSessionId()]
	if ws == nil {
		rt.sessMu.Unlock()
		scope.close()
		return ProxySession{}, errors.New("proxy session closed during initialization")
	}
	ws.proxyScope = scope
	ws.expiresAt = deadline
	rt.sessMu.Unlock()
	context.AfterFunc(life, func() { rt.RevokeWrapSession(wrap.GetSessionId()) })
	logger.Infow("Scoped Egress Session Prepared", "session_id", wrap.GetSessionId(), "owner", policy.Owner,
		"allow_hosts", len(scope.allow), "expire_time", deadline)
	return ProxySession{ID: wrap.GetSessionId(), Credential: wrap.GetProxyToken(), Deadline: deadline, Done: scope.done}, nil
}

// BindProxySession serves the native gateway proxy on a prepared session's
// listener. It takes ownership of the listener, even when binding fails.
func (rt *GatewayRuntime) BindProxySession(id string, ln net.Listener) error {
	rt.sessMu.RLock()
	ws := rt.sessions[id]
	var scope *proxySessionScope
	if ws != nil && !ws.proxyRevoking {
		scope = ws.proxyScope
	}
	rt.sessMu.RUnlock()
	if scope == nil {
		_ = ln.Close()
		return errors.New("proxy session is unavailable")
	}
	proxy := withGatewayProxy(rt, "", http.NotFoundHandler())
	server := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return scope.life },
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !scope.begin() {
				http.Error(w, "proxy session closed", http.StatusServiceUnavailable)
				return
			}
			defer scope.active.Done()
			audit := &proxyRequestAudit{scope: scope, method: r.Method}
			ctx := context.WithValue(r.Context(), proxySessionContextKey{}, audit)
			defer rt.recordScopedProxyDecision(ctx, r.Host, http.StatusBadGateway, false, "request_ended")
			proxy.ServeHTTP(w, r.WithContext(ctx))
		}),
	}
	scope.mu.Lock()
	if scope.closed || scope.life.Err() != nil || scope.listener != nil {
		scope.mu.Unlock()
		_ = ln.Close()
		return errors.New("proxy session is closed or already bound")
	}
	scope.listener = ln
	scope.server = server
	scope.mu.Unlock()
	logger.Infow("Scoped Egress Session Bound", "session_id", id, "owner", scope.owner, "listener", ln.Addr().String())
	go func() {
		err := server.Serve(&proxySessionListener{Listener: ln, scope: scope})
		scope.mu.Lock()
		closing := scope.closed || scope.life.Err() != nil
		scope.mu.Unlock()
		if err != nil && !closing && !errors.Is(err, http.ErrServerClosed) {
			logger.Warnw("Scoped Egress Listener Failed", "session_id", id, "error", err)
		}
		// A session owns its listener for its entire lifetime. If serving
		// ends independently, it must lose its credentials and connections.
		rt.RevokeWrapSession(id)
	}()
	return nil
}

// ServeProxySession combines preparation and binding when the caller already
// has the listener. An expired policy returns a session already closed.
func (rt *GatewayRuntime) ServeProxySession(ln net.Listener, req *api.CreateWrapSessionRequest, policy ProxySessionPolicy) (ProxySession, error) {
	session, err := rt.PrepareProxySession(req, policy)
	if err != nil {
		_ = ln.Close()
		return ProxySession{}, err
	}
	if err := rt.BindProxySession(session.ID, ln); err != nil {
		rt.RevokeWrapSession(session.ID)
		if !time.Now().Before(session.Deadline) {
			return session, nil
		}
		return ProxySession{}, err
	}
	return session, nil
}

// RevokeProxySessions revokes every listener-bound session whose policy named
// owner, and returns once each has drained. An empty owner revokes nothing.
func (rt *GatewayRuntime) RevokeProxySessions(owner string) {
	if owner == "" {
		return
	}
	rt.sessMu.RLock()
	var ids []string
	for id, ws := range rt.sessions {
		if ws.proxyScope != nil && ws.proxyScope.owner == owner {
			ids = append(ids, id)
		}
	}
	rt.sessMu.RUnlock()
	for _, id := range ids {
		rt.RevokeWrapSession(id)
	}
}

func (s *proxySessionScope) allows(host string, port int) bool {
	// A session entry without a port allows both standard web ports.
	defaultPort := 443
	if port == 80 {
		defaultPort = 80
	}
	return isLocalHostAllowed(host, port, defaultPort, s.allow)
}

func (s *proxySessionScope) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.life.Err() != nil {
		return false
	}
	s.active.Add(1)
	return true
}

func (s *proxySessionScope) own(c net.Conn) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.life.Err() != nil {
		_ = c.Close()
		return nil, errors.New("proxy session closed")
	}
	s.conns[c] = struct{}{}
	return &proxySessionConn{Conn: c, scope: s}, nil
}

func (s *proxySessionScope) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	// Native gateway handlers call this synchronously before handing the
	// checked connection to the CONNECT or HTTP forwarding implementation.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, address, err := s.dialer.dial(ctx, host, port, s.own)
	if audit, ok := ctx.Value(proxySessionContextKey{}).(*proxyRequestAudit); ok && address.IsValid() {
		audit.address = address.String()
	}
	return conn, err
}

func (s *proxySessionScope) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.done
		return
	}
	s.closed = true
	scopedProxySessions.Dec()
	listener, server := s.listener, s.server
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	s.cancel()
	if listener != nil {
		_ = listener.Close()
	}
	if server != nil {
		_ = server.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.transport.CloseIdleConnections()
	s.active.Wait()
	close(s.done)
}

type proxySessionListener struct {
	net.Listener
	scope *proxySessionScope
}

func (l *proxySessionListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.scope.own(c)
}

type proxySessionConn struct {
	net.Conn
	scope *proxySessionScope
	once  sync.Once
}

func (c *proxySessionConn) Close() error {
	c.once.Do(func() {
		_ = c.Conn.Close()
		c.scope.mu.Lock()
		delete(c.scope.conns, c.Conn)
		c.scope.mu.Unlock()
	})
	return nil
}

func (c *proxySessionConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Conn.Close()
}
