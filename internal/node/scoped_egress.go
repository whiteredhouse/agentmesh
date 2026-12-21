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
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/agentmesh/internal/tlsinspect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	scopedEgressDecisionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "agentmesh_scoped_egress_decisions_total",
		Help: "Requests on listener-bound scoped egress sessions, by outcome (allow, deny) and reason.",
	}, []string{"outcome", "reason"})
	scopedEgressSessions = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "agentmesh_scoped_egress_sessions",
		Help: "Listener-bound scoped egress sessions prepared and not yet revoked.",
	})
	scopedEgressCallbackPanics = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agentmesh_scoped_egress_decision_callback_panics_total",
		Help: "Panics recovered from the scoped egress OnDecision callback.",
	})
	scopedEgressConnsRefused = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agentmesh_scoped_egress_connections_refused_total",
		Help: "Workload connections refused because their session already had the maximum number open.",
	})
	scopedEgressDecisionsDropped = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agentmesh_scoped_egress_decisions_dropped_total",
		Help: "Allowed scoped egress decisions not passed to OnDecision because its queue was full. They are still logged and counted. Refusals are never skipped.",
	})
	scopedEgressRefusalsWaited = promauto.NewCounter(prometheus.CounterOpts{
		Name: "agentmesh_scoped_egress_refusals_waited_total",
		Help: "Scoped egress refusals whose request waited for room in the OnDecision queue.",
	})
)

// ErrScopedEgressClosed is returned by a ScopedEgressProxy after Close.
var ErrScopedEgressClosed = errors.New("scoped egress proxy is closed")

const (
	// defaultScopedEgressLifetime ends a session whose policy sets no deadline.
	defaultScopedEgressLifetime = 8 * time.Hour
	scopedEgressDialTimeout     = 30 * time.Second
	scopedEgressCredentialBytes = 32
	// scopedEgressDecisionQueue is how far OnDecision may fall behind.
	scopedEgressDecisionQueue = 1024
	// scopedEgressMaxClientConns bounds the workload's open connections to
	// one session's listener. Each carries at most one upstream connection.
	scopedEgressMaxClientConns = 256
	// scopedEgressMaxRefusals bounds the 503 answers one session writes at
	// once to connections over that limit. Past it, such a connection is
	// closed without an answer.
	scopedEgressMaxRefusals = 16
	// scopedEgressIdleTimeout closes a keep-alive connection that has no
	// request in flight. A CONNECT tunnel is not idle while it is open.
	scopedEgressIdleTimeout = 90 * time.Second
)

var errScopedEgressBusy = errors.New("scoped egress session has too many open connections")

// ScopedEgressOptions configures a ScopedEgressProxy. They belong to the
// trusted embedding program; sessions cannot change them.
type ScopedEgressOptions struct {
	// AllowHosts is the ceiling for every session, in
	// gateway.egress_proxy.allow_hosts syntax and with its port reading: an
	// entry without a port allows 443 to CONNECT and 80 to a plain HTTP
	// request. A destination must match both this list and the session's.
	AllowHosts []string
	// Upstream, when set, is a trusted http:// proxy that every checked
	// connection goes through, with CONNECT to the checked address and port.
	// Userinfo in the URL is sent as Proxy-Authorization.
	Upstream *url.URL
	// OnDecision, when non-nil, receives decisions in order on one
	// goroutine of its own, behind a queue of 1024. It receives every
	// refusal: while the queue is full, a refused request waits for room
	// (counted in agentmesh_scoped_egress_refusals_waited_total), and one
	// whose session is revoked meanwhile is delivered after the queue.
	// Allowed decisions are best effort: while the queue is full they skip
	// OnDecision and are counted in
	// agentmesh_scoped_egress_decisions_dropped_total. Every decision is
	// logged and counted whether or not it reaches OnDecision. A panic in
	// OnDecision is recovered, logged and counted in
	// agentmesh_scoped_egress_decision_callback_panics_total. OnDecision may
	// revoke sessions, also while Close runs.
	OnDecision func(ScopedEgressDecision)
}

// ScopedEgressPolicy narrows the proxy for one session. It is copied when
// the session is prepared and never changes.
type ScopedEgressPolicy struct {
	// Owner is an opaque identifier chosen by the embedding program, such as
	// a sandbox or workload id. It is reported with every decision, and
	// RevokeOwner revokes every session that carries it.
	Owner string
	// Labels are reported with every decision. They do not affect policy.
	Labels map[string]string
	// AllowHosts lists the destinations this session may reach, in
	// gateway.egress_proxy.allow_hosts syntax and port reading, like the
	// proxy's ceiling. Empty refuses every destination, and PrepareSession
	// refuses a malformed entry.
	AllowHosts []string
	// Deadline revokes the session at that time. Zero means eight hours
	// after the session is prepared.
	Deadline time.Time
}

// ScopedEgressSession identifies one prepared session.
type ScopedEgressSession struct {
	ID string
	// Credential is the password the workload sends in Proxy-Authorization
	// Basic, with any user name. Only the session's own listener accepts it.
	Credential string
	Deadline   time.Time
	// Done is closed once the session is revoked and every listener,
	// connection and request it owned has ended.
	Done <-chan struct{}
}

// ScopedEgressDecision records one request on a session. Owner, Labels and
// SessionID come from the session that owns the listener, never from the
// request.
type ScopedEgressDecision struct {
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
	// ResponseStatus is the status line actually sent to the client, or 0
	// when the request ended before one was sent (for example when the
	// client went away first). It differs from Status when a CONNECT tunnel
	// was refused after "200 Connection Established", as the TLS ClientHello
	// check on port 443 is.
	ResponseStatus int
	// Reason is empty for an allowed request and names the refusal otherwise.
	Reason string
}

// ScopedEgressProxy serves HTTP and CONNECT forward proxy sessions to
// sandboxed workloads, one private listener per session. It is independent
// of the gateway runtime: it holds no wrap sessions, gateway mode or mesh
// state, and its credentials are accepted only on their own listener. Every
// destination is resolved once and only addresses that pass the forbidden
// range check are dialled. Revoking a session closes its listener and every
// connection it owns before returning.
type ScopedEgressProxy struct {
	ceiling    []egressAllowHost
	dialer     *scopedEgressDialer
	onDecision func(ScopedEgressDecision)
	// decisions feeds onDecision from deliverDecisions, and is nil when
	// there is no onDecision. delivered is closed once it has drained after
	// Close, or at once when there is no onDecision.
	decisions chan ScopedEgressDecision
	delivered chan struct{}
	endQueue  sync.Once
	behind    atomic.Bool
	// late holds refusals whose session ended while they waited for room
	// in decisions, and lateReady wakes deliverDecisions for them. It holds
	// at most one refusal per request that was waiting.
	lateMu    sync.Mutex
	late      []ScopedEgressDecision
	lateReady chan struct{}

	// maxClientConns is scopedEgressMaxClientConns and maxRefusals is
	// scopedEgressMaxRefusals; tests lower them.
	maxClientConns int
	maxRefusals    int

	mu       sync.Mutex
	closed   bool
	sessions map[string]*scopedEgressSession
}

// NewScopedEgressProxy validates opts and returns a proxy with no sessions.
func NewScopedEgressProxy(opts ScopedEgressOptions) (*ScopedEgressProxy, error) {
	return newScopedEgressProxy(opts, scopedEgressDecisionQueue)
}

func newScopedEgressProxy(opts ScopedEgressOptions, queue int) (*ScopedEgressProxy, error) {
	ceiling, err := parseScopedEgressAllowHosts(opts.AllowHosts)
	if err != nil {
		return nil, err
	}
	dialer, err := newScopedEgressDialer(opts.Upstream)
	if err != nil {
		return nil, err
	}
	p := &ScopedEgressProxy{
		ceiling:    ceiling,
		dialer:     dialer,
		onDecision: opts.OnDecision,
		delivered:  make(chan struct{}),
		sessions:   map[string]*scopedEgressSession{},

		maxClientConns: scopedEgressMaxClientConns,
		maxRefusals:    scopedEgressMaxRefusals,
	}
	if p.onDecision == nil {
		close(p.delivered)
		return p, nil
	}
	p.decisions = make(chan ScopedEgressDecision, queue)
	p.lateReady = make(chan struct{}, 1)
	go p.deliverDecisions()
	return p, nil
}

func (p *ScopedEgressProxy) deliverDecisions() {
	defer close(p.delivered)
	for {
		select {
		case d, ok := <-p.decisions:
			if !ok {
				// Every handler has returned, so late is final.
				p.deliverLate()
				return
			}
			p.deliver(d)
		case <-p.lateReady:
			p.deliverLate()
		}
	}
}

func (p *ScopedEgressProxy) deliverLate() {
	p.lateMu.Lock()
	late := p.late
	p.late = nil
	p.lateMu.Unlock()
	for _, d := range late {
		p.deliver(d)
	}
}

// deliver passes one decision to OnDecision. A panic in the callback is
// logged and counted, and delivery goes on with the next decision.
func (p *ScopedEgressProxy) deliver(d ScopedEgressDecision) {
	defer func() {
		if r := recover(); r != nil {
			scopedEgressCallbackPanics.Inc()
			logger.Errorw("Scoped Egress OnDecision Panicked", "session_id", d.SessionID, "panic", r, "stack", string(debug.Stack()))
		}
	}()
	p.onDecision(d)
}

func parseScopedEgressAllowHosts(entries []string) ([]egressAllowHost, error) {
	allow := make([]egressAllowHost, 0, len(entries))
	for i, entry := range entries {
		a, err := parseEgressAllowHost(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid allow_hosts[%d] (%q): %w", i, entry, err)
		}
		allow = append(allow, a)
	}
	return allow, nil
}

// PrepareSession creates a session before its listener exists, so the
// credential can be placed in the workload's configuration first. No
// listener accepts the credential until BindSession. Revocation or the
// deadline can end a prepared session that was never bound.
func (p *ScopedEgressProxy) PrepareSession(policy ScopedEgressPolicy) (ScopedEgressSession, error) {
	allow, err := parseScopedEgressAllowHosts(policy.AllowHosts)
	if err != nil {
		return ScopedEgressSession{}, fmt.Errorf("session policy: %w", err)
	}
	deadline := policy.Deadline
	if deadline.IsZero() {
		deadline = time.Now().Add(defaultScopedEgressLifetime)
	}
	life, cancel := context.WithDeadline(context.Background(), deadline)
	credential := randomHex(scopedEgressCredentialBytes)
	s := &scopedEgressSession{
		proxy: p, id: "es_" + randomHex(8), credentialHash: sha256.Sum256([]byte(credential)),
		owner: policy.Owner, labels: maps.Clone(policy.Labels), allow: allow,
		life: life, cancel: cancel, done: make(chan struct{}), conns: map[net.Conn]struct{}{},
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		cancel()
		return ScopedEgressSession{}, ErrScopedEgressClosed
	}
	p.sessions[s.id] = s
	scopedEgressSessions.Inc()
	p.mu.Unlock()
	context.AfterFunc(life, func() { p.RevokeSession(s.id) })
	logger.Infow("Scoped Egress Session Prepared", "session_id", s.id, "owner", s.owner,
		"allow_hosts", len(allow), "expire_time", deadline)
	return ScopedEgressSession{ID: s.id, Credential: credential, Deadline: deadline, Done: s.done}, nil
}

// BindSession serves a prepared session on ln, which should be reachable only
// from that session's workload. The session owns ln from then on, and closes
// it even when binding fails. If ln stops accepting, the session is revoked.
func (p *ScopedEgressProxy) BindSession(id string, ln net.Listener) error {
	p.mu.Lock()
	s := p.sessions[id]
	p.mu.Unlock()
	if s == nil {
		_ = ln.Close()
		return errors.New("scoped egress session is unavailable")
	}
	server := &http.Server{
		Handler:           s,
		BaseContext:       func(net.Listener) context.Context { return s.life },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       scopedEgressIdleTimeout,
	}
	s.mu.Lock()
	if s.closed || s.life.Err() != nil || s.listener != nil {
		s.mu.Unlock()
		_ = ln.Close()
		return errors.New("scoped egress session is closed or already bound")
	}
	s.listener, s.server = ln, server
	s.mu.Unlock()
	logger.Infow("Scoped Egress Session Bound", "session_id", id, "owner", s.owner, "listener", ln.Addr().String())
	go func() {
		err := server.Serve(&scopedEgressListener{Listener: ln, session: s})
		if err != nil && !s.closing() && !errors.Is(err, http.ErrServerClosed) {
			logger.Warnw("Scoped Egress Listener Failed", "session_id", id, "error", err)
		}
		// A session owns its listener for its entire lifetime. If serving
		// ends on its own, the session ends with it.
		p.RevokeSession(id)
	}()
	return nil
}

// ServeSession prepares a session and binds it to ln, for callers that
// already have the listener. A policy whose deadline has passed returns a
// session that is already closed.
func (p *ScopedEgressProxy) ServeSession(ln net.Listener, policy ScopedEgressPolicy) (ScopedEgressSession, error) {
	session, err := p.PrepareSession(policy)
	if err != nil {
		_ = ln.Close()
		return ScopedEgressSession{}, err
	}
	if err := p.BindSession(session.ID, ln); err != nil {
		p.RevokeSession(session.ID)
		if !time.Now().Before(session.Deadline) {
			return session, nil
		}
		return ScopedEgressSession{}, err
	}
	return session, nil
}

// RevokeSession revokes one session and returns once everything it owned
// has ended, also when another revocation of it is already running.
// Revoking an unknown or already revoked session does nothing.
func (p *ScopedEgressProxy) RevokeSession(id string) {
	p.mu.Lock()
	s := p.sessions[id]
	p.mu.Unlock()
	if s == nil {
		return
	}
	s.close()
}

// RevokeOwner revokes every session whose policy named owner and returns
// once each has drained. An empty owner revokes nothing.
func (p *ScopedEgressProxy) RevokeOwner(owner string) {
	if owner == "" {
		return
	}
	p.revoke(func(s *scopedEgressSession) bool { return s.owner == owner })
}

// Close refuses new sessions, revokes every session and returns once all
// have drained, also when another Close is already running. It does not wait
// for OnDecision, so OnDecision may revoke sessions while Close runs; wait on
// Delivered for the decisions still queued.
func (p *ScopedEgressProxy) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.revoke(func(*scopedEgressSession) bool { return true })
	// Decisions come only from request handlers, and every handler has
	// returned, so nothing sends after this.
	if p.decisions != nil {
		p.endQueue.Do(func() { close(p.decisions) })
	}
}

// Delivered is closed once Close has run and every decision queued for
// OnDecision has been passed to it.
func (p *ScopedEgressProxy) Delivered() <-chan struct{} {
	return p.delivered
}

// revoke revokes every matching session at once and returns when all have
// drained, so one session whose handler is slow to end does not hold up the
// others.
func (p *ScopedEgressProxy) revoke(match func(*scopedEgressSession) bool) {
	p.mu.Lock()
	var ids []string
	for id, s := range p.sessions {
		if match(s) {
			ids = append(ids, id)
		}
	}
	p.mu.Unlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Go(func() { p.RevokeSession(id) })
	}
	wg.Wait()
}

// emit logs and counts d and queues it for OnDecision. When the queue is
// full, an allowed decision skips OnDecision and is counted, and a refusal
// waits for room, so OnDecision gets every refusal. Once ended is closed (the
// session is being revoked, perhaps by OnDecision itself) a waiting refusal
// stops waiting and is delivered after the queue.
func (p *ScopedEgressProxy) emit(d ScopedEgressDecision, ended <-chan struct{}) {
	outcome := "deny"
	if d.Allowed {
		outcome = "allow"
	}
	metricReason := d.Reason
	if metricReason == "" {
		metricReason = "allowed"
	}
	scopedEgressDecisionsTotal.WithLabelValues(outcome, metricReason).Inc()
	logger.Infow("Scoped Egress Decision", "owner", d.Owner, "labels", d.Labels,
		"session_id", d.SessionID, "method", d.Method, "destination", d.Destination, "address", d.Address,
		"allowed", d.Allowed, "status", d.Status, "response_status", d.ResponseStatus, "reason", d.Reason)
	if p.onDecision == nil {
		return
	}
	select {
	case p.decisions <- d:
		if p.behind.Swap(false) {
			logger.Infow("Scoped Egress OnDecision Caught Up", "queue", cap(p.decisions))
		}
		return
	default:
	}
	if !p.behind.Swap(true) {
		logger.Warnw("Scoped Egress OnDecision Is Behind: allowed decisions skip it and refusals wait", "queue", cap(p.decisions))
	}
	if d.Allowed {
		scopedEgressDecisionsDropped.Inc()
		return
	}
	scopedEgressRefusalsWaited.Inc()
	select {
	case p.decisions <- d:
	case <-ended:
		p.lateMu.Lock()
		p.late = append(p.late, d)
		p.lateMu.Unlock()
		select {
		case p.lateReady <- struct{}{}:
		default:
		}
	}
}

type scopedEgressSession struct {
	proxy *ScopedEgressProxy
	id    string
	// credentialHash is the SHA-256 of the credential; the credential
	// itself is returned to the caller and not kept.
	credentialHash [32]byte
	owner          string
	labels         map[string]string
	allow          []egressAllowHost
	life           context.Context
	cancel         context.CancelFunc
	done           chan struct{}

	mu       sync.Mutex
	closed   bool
	listener net.Listener
	server   *http.Server
	conns    map[net.Conn]struct{}
	// clients counts the open connections accepted from the workload.
	clients int
	// refusing is set while connections are being refused, so the log
	// says so once rather than for every connection.
	refusing bool
	// refusals counts the 503 answers being written to connections over
	// the limit. Each is in conns and active until it ends.
	refusals int
	active   sync.WaitGroup
}

// ServeHTTP serves one request on the session's own listener.
func (s *scopedEgressSession) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.begin() {
		http.Error(w, "scoped egress session closed", http.StatusServiceUnavailable)
		return
	}
	defer s.active.Done()
	req := &scopedEgressRequest{session: s, method: r.Method, destination: r.Host}
	defer req.finish()
	w = &scopedStatusWriter{ResponseWriter: w, req: req}
	if !s.authorized(r) {
		req.deny(http.StatusProxyAuthRequired, "proxy_credential_mismatch")
		w.Header().Set("Proxy-Authenticate", `Basic realm="agentmesh"`)
		refuse(w, http.StatusProxyAuthRequired, "Proxy Authentication Required", proxyStatusDenied)
		return
	}
	switch {
	case r.Method == http.MethodConnect:
		s.serveConnect(w, r, req)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		s.serveForward(w, r, req)
	default:
		req.deny(http.StatusBadRequest, "invalid_proxy_request")
		refuse(w, http.StatusBadRequest, "only absolute http requests and CONNECT are supported", proxyStatusDenied)
	}
}

// authorized accepts only Proxy-Authorization Basic with any user name and
// the session's credential as the password.
func (s *scopedEgressSession) authorized(r *http.Request) bool {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Proxy-Authorization")), " ")
	if !ok || !strings.EqualFold(scheme, "basic") {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return false
	}
	_, pass, ok := strings.Cut(string(dec), ":")
	if !ok || pass == "" {
		return false
	}
	got := sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(got[:], s.credentialHash[:]) == 1
}

// permits checks the destination against the session's list and then the
// proxy's ceiling, and records a refusal.
// An entry without a port allows defaultPort: 443 for CONNECT and 80 for a
// plain HTTP request, as in gateway.egress_proxy.allow_hosts.
func (s *scopedEgressSession) permits(req *scopedEgressRequest, host string, port, defaultPort int) bool {
	switch {
	case isCloudMetadataName(host):
		req.deny(http.StatusForbidden, "cloud_metadata_denied")
	case !matchEgressAllowHosts(host, port, defaultPort, s.allow):
		req.deny(http.StatusForbidden, "session_host_not_allowed")
	case !matchEgressAllowHosts(host, port, defaultPort, s.proxy.ceiling):
		req.deny(http.StatusForbidden, "host_not_allowed")
	default:
		return true
	}
	return false
}

func (s *scopedEgressSession) serveConnect(w http.ResponseWriter, r *http.Request, req *scopedEgressRequest) {
	host, port, err := parseConnectHostPort(r)
	if err != nil {
		req.deny(http.StatusBadRequest, "invalid_host")
		refuse(w, http.StatusBadRequest, err.Error(), proxyStatusDenied)
		return
	}
	req.destination = net.JoinHostPort(host, strconv.Itoa(port))
	if !s.permits(req, host, port, 443) {
		refuse(w, http.StatusForbidden, "destination outside session policy", proxyStatusDenied)
		return
	}
	// Dial while the server still owns the client connection, so a refused
	// destination gets an HTTP error rather than a closed tunnel.
	upstream, err := s.dial(r.Context(), req, host, port)
	if err != nil {
		req.deny(http.StatusBadGateway, "dial_refused")
		refuse(w, http.StatusBadGateway, "checked egress dial failed", proxyStatusDestinationUnreachable)
		return
	}
	defer func() { _ = upstream.Close() }()

	clientConn, clientBuf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		req.deny(http.StatusInternalServerError, "hijack_failed")
		http.Error(w, "TCP tunnel hijacking not supported", http.StatusInternalServerError)
		return
	}
	defer func() { _ = clientConn.Close() }()
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	req.sent = http.StatusOK

	var reader io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		buffered, _ := clientBuf.Peek(clientBuf.Reader.Buffered())
		_, _ = clientBuf.Discard(len(buffered))
		reader = io.MultiReader(bytes.NewReader(buffered), clientConn)
	}
	if port == 443 {
		_ = clientConn.SetReadDeadline(time.Now().Add(clientHelloReadTimeout))
		hello, sni, err := tlsinspect.VerifyClientHello(reader, host)
		_ = clientConn.SetReadDeadline(time.Time{})
		if err != nil {
			logger.Warnw("Scoped Egress CONNECT SNI Denied", "session_id", s.id, "host", host, "sni", sni, "error", err.Error())
			req.deny(http.StatusForbidden, "sni_mismatch")
			return
		}
		if _, err := upstream.Write(hello); err != nil {
			return
		}
	}
	req.allow(http.StatusOK)
	spliceScopedTunnel(clientConn, reader, upstream)
}

// spliceScopedTunnel copies both directions until each side has finished
// sending. Revoking the session closes both connections, which ends it.
func spliceScopedTunnel(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(upstream, clientReader)
		closeWrite(upstream)
	})
	wg.Go(func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
	})
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (s *scopedEgressSession) serveForward(w http.ResponseWriter, r *http.Request, req *scopedEgressRequest) {
	target, terr := parseForwardProxyTarget(r)
	if terr != nil {
		req.destination = terr.destination
		req.deny(http.StatusBadRequest, terr.reason)
		refuse(w, http.StatusBadRequest, terr.Error(), proxyStatusDenied)
		return
	}
	host, port, defaultPort := target.host, target.port, target.defaultPort
	req.destination = target.hostPort()
	if !s.permits(req, host, port, defaultPort) {
		refuse(w, http.StatusForbidden, "destination outside session policy", proxyStatusDenied)
		return
	}
	// Resolve and dial here, so the transport gets exactly one checked
	// connection and cannot start another lookup or dial of its own.
	conn, err := s.dial(r.Context(), req, host, port)
	if err != nil {
		req.deny(http.StatusBadGateway, "dial_refused")
		refuse(w, http.StatusBadGateway, "checked egress dial failed", proxyStatusDestinationUnreachable)
		return
	}
	defer func() { _ = conn.Close() }()
	var taken atomic.Bool
	transport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if !taken.CompareAndSwap(false, true) {
				return nil, errors.New("scoped request has one checked connection")
			}
			return conn, nil
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()

	canonicalHost := canonicalForwardProxyHost(host, port, defaultPort)
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Host = canonicalHost
	outReq.Host = canonicalHost
	stripProxyAndMeshHeaders(outReq.Header)
	// RoundTrip follows no redirects; the session deadline bounds the body.
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		req.deny(http.StatusBadGateway, "upstream_dial_error")
		refuse(w, http.StatusBadGateway, "forward proxy upstream error", proxyStatusDestinationUnreachable)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	respHdr := resp.Header.Clone()
	stripHopByHopHeaders(respHdr)
	for k, vals := range respHdr {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	req.allow(resp.StatusCode)
	_, _ = io.Copy(flushWriter{w: w}, resp.Body)
}

// flushWriter flushes after every write, so a streamed response reaches the
// workload as it arrives.
type flushWriter struct {
	w http.ResponseWriter
}

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if err == nil {
		if fl, ok := f.w.(http.Flusher); ok {
			fl.Flush()
		}
	}
	return n, err
}

func (s *scopedEgressSession) dial(ctx context.Context, req *scopedEgressRequest, host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, scopedEgressDialTimeout)
	defer cancel()
	conn, address, err := s.proxy.dialer.dial(ctx, host, port, s.own)
	if address.IsValid() {
		req.address = address.String()
	}
	return conn, err
}

func (s *scopedEgressSession) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.life.Err() != nil {
		return false
	}
	s.active.Add(1)
	return true
}

func (s *scopedEgressSession) closing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed || s.life.Err() != nil
}

// own makes c the session's, so that revocation closes it.
func (s *scopedEgressSession) own(c net.Conn) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.life.Err() != nil {
		_ = c.Close()
		return nil, errors.New("scoped egress session closed")
	}
	s.conns[c] = struct{}{}
	return &scopedEgressConn{Conn: c, session: s}, nil
}

// ownClient owns a connection accepted from the workload. When the session
// already has the maximum number open, it refuses c and returns
// errScopedEgressBusy.
func (s *scopedEgressSession) ownClient(c net.Conn) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.life.Err() != nil {
		_ = c.Close()
		return nil, errors.New("scoped egress session closed")
	}
	if s.clients >= s.proxy.maxClientConns {
		if !s.refusing {
			s.refusing = true
			logger.Warnw("Scoped Egress Connections Refused: session at its limit", "session_id", s.id, "owner", s.owner, "limit", s.proxy.maxClientConns)
		}
		scopedEgressConnsRefused.Inc()
		s.refuseLocked(c)
		return nil, errScopedEgressBusy
	}
	s.refusing = false
	s.clients++
	s.conns[c] = struct{}{}
	return &scopedEgressConn{Conn: c, session: s, client: true}, nil
}

// refuseLocked turns away a connection over the limit. While fewer than
// maxRefusals are being written, it answers 503 on a goroutine that the
// session owns like a request, so revocation closes the connection and waits
// for the goroutine. Otherwise it closes the connection at once. s.mu is held.
func (s *scopedEgressSession) refuseLocked(c net.Conn) {
	if s.refusals >= s.proxy.maxRefusals {
		_ = c.Close()
		return
	}
	s.refusals++
	s.conns[c] = struct{}{}
	s.active.Add(1)
	go func() {
		defer s.active.Done()
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.refusals--
		s.mu.Unlock()
	}()
}

// close revokes the session: it closes the listener and every connection,
// waits for every request handler and 503 refusal to end, and removes the
// session from the registry before closing done. A second caller waits for
// the first to finish.
func (s *scopedEgressSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.done
		return
	}
	s.closed = true
	scopedEgressSessions.Dec()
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
	s.active.Wait()
	// Unregister and close done together, so anyone who sees done also
	// finds the session gone.
	p := s.proxy
	p.mu.Lock()
	if p.sessions[s.id] == s {
		delete(p.sessions, s.id)
	}
	close(s.done)
	p.mu.Unlock()
	logger.Infow("Scoped Egress Session Revoked", "session_id", s.id, "owner", s.owner)
}

// scopedEgressRequest follows one request. Only the request's handler
// goroutine touches it.
type scopedEgressRequest struct {
	session     *scopedEgressSession
	method      string
	destination string
	address     string
	// sent is the status line sent to the client so far, 0 if none.
	sent int
	// refusal waits for the handler to return, so that its ResponseStatus
	// is what was actually sent.
	refusal  *ScopedEgressDecision
	reported bool
}

func (r *scopedEgressRequest) decision(allowed bool, status int, reason string) ScopedEgressDecision {
	s := r.session
	return ScopedEgressDecision{Owner: s.owner, Labels: maps.Clone(s.labels), SessionID: s.id,
		Method: r.method, Destination: r.destination, Address: r.address,
		Allowed: allowed, Status: status, Reason: reason}
}

// allow reports the request at once, after its status line was sent, so a
// long tunnel or stream is reported when it starts.
func (r *scopedEgressRequest) allow(status int) {
	if r.reported || r.refusal != nil {
		return
	}
	r.reported = true
	d := r.decision(true, status, "")
	d.ResponseStatus = r.sent
	r.session.proxy.emit(d, r.session.life.Done())
}

// deny keeps the first refusal until the handler returns.
func (r *scopedEgressRequest) deny(status int, reason string) {
	if r.reported || r.refusal != nil {
		return
	}
	d := r.decision(false, status, reason)
	r.refusal = &d
}

// finish reports a waiting refusal, or a request that ended without a
// decision, with the status line that was actually sent.
func (r *scopedEgressRequest) finish() {
	if r.reported {
		return
	}
	r.reported = true
	d := r.decision(false, http.StatusBadGateway, "request_ended")
	if r.refusal != nil {
		d = *r.refusal
	}
	d.ResponseStatus = r.sent
	r.session.proxy.emit(d, r.session.life.Done())
}

// scopedStatusWriter records the status line a handler sends.
// http.ResponseController reaches Hijack through Unwrap.
type scopedStatusWriter struct {
	http.ResponseWriter
	req *scopedEgressRequest
}

func (w *scopedStatusWriter) WriteHeader(code int) {
	if w.req.sent == 0 && code >= http.StatusOK {
		w.req.sent = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *scopedStatusWriter) Write(b []byte) (int, error) {
	if w.req.sent == 0 {
		w.req.sent = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *scopedStatusWriter) Flush() {
	if w.req.sent == 0 {
		w.req.sent = http.StatusOK
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *scopedStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type scopedEgressListener struct {
	net.Listener
	session *scopedEgressSession
}

func (l *scopedEgressListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		owned, err := l.session.ownClient(c)
		if errors.Is(err, errScopedEgressBusy) {
			continue
		}
		return owned, err
	}
}

type scopedEgressConn struct {
	net.Conn
	session *scopedEgressSession
	// client is set for a connection accepted from the workload.
	client bool
	once   sync.Once
}

func (c *scopedEgressConn) Close() error {
	c.once.Do(func() {
		_ = c.Conn.Close()
		c.session.mu.Lock()
		delete(c.session.conns, c.Conn)
		if c.client {
			c.session.clients--
		}
		c.session.mu.Unlock()
	})
	return nil
}

func (c *scopedEgressConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
