// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/nttcom/pola/pkg/logger"
	"google.golang.org/grpc"

	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
	"github.com/nttcom/pola/pkg/tcpmd5"
)

const defaultSendCloseTimeout = 2 * time.Second

// Server manages PCEP sessions and server lifecycle.
type Server struct {
	sessionMu        sync.RWMutex
	sessionList      []*Session
	sessionIDs       sessionIDAllocator
	tedMu            sync.RWMutex
	ted              *table.LsTED
	tedReady         bool // true after the first TED snapshot
	logger           *logger.Logger
	asn              uint32
	localKeepalive   uint8
	localDeadTimer   uint8
	timerPolicy      pcep.TimerPolicy
	allowNegotiation bool
	tcpMD5           []tcpmd5.Peer
	listenerMu       sync.Mutex
	listener         net.Listener
	closed           bool
	sendCloseTimeout time.Duration
	peerStatsMu      sync.Mutex
	peerStats        map[netip.Addr]*peerSetupStats
}

// peerSetupStats counts session establishment outcomes per peer.
// Entries outlive individual Session objects.
type peerSetupStats struct {
	ok   uint64
	fail uint64
}

// sessionIDAllocator allocates session IDs per peer.
// IDs advance across reconnects so a new session does not immediately reuse
// the previous session's ID.
type sessionIDAllocator struct {
	mu   sync.Mutex
	next map[netip.Addr]uint8
}

func (a *sessionIDAllocator) allocate(peerAddr netip.Addr) uint8 {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.next == nil {
		a.next = make(map[netip.Addr]uint8)
	}

	id := a.next[peerAddr]
	a.next[peerAddr] = id + 1

	return id
}

// TED returns the current TED snapshot.
func (s *Server) TED() *table.LsTED {
	s.tedMu.RLock()
	defer s.tedMu.RUnlock()

	return s.ted
}

func (s *Server) tedState() (ted *table.LsTED, ready bool) {
	s.tedMu.RLock()
	defer s.tedMu.RUnlock()

	return s.ted, s.tedReady
}

func (s *Server) setTED(ted *table.LsTED) {
	s.tedMu.Lock()
	defer s.tedMu.Unlock()

	s.ted = ted
}

func (s *Server) applyTEDSnapshot(ted *table.LsTED) (initial bool) {
	s.tedMu.Lock()
	defer s.tedMu.Unlock()

	initial = !s.tedReady
	s.ted = ted
	s.tedReady = true

	return initial
}

func (s *Server) recomputeSessions() {
	s.sessionMu.RLock()
	sessions := slices.Clone(s.sessionList)
	s.sessionMu.RUnlock()

	for _, ss := range sessions {
		// Run per session so a slow peer cannot stall TED updates.
		go ss.recomputePending()
	}
}

// PCEOptions contains configuration options for the PCE server.
type PCEOptions struct {
	PCEPAddr         string
	PCEPPort         string
	GRPCAddr         string
	GRPCPort         string
	TEDEnable        bool
	USidMode         bool
	ASN              uint32
	Keepalive        *uint8
	DeadTimer        *uint8
	MinKeepalive     *uint8
	MaxKeepalive     *uint8
	MinDeadTimer     *uint8
	MaxDeadTimer     *uint8
	AllowNegotiation *bool
	TCPMD5           []tcpmd5.Peer
}

func resolveOptions(o *PCEOptions) (timerPolicy pcep.TimerPolicy, err error) {
	if o == nil {
		return timerPolicy, errors.New("PCEOptions must not be nil")
	}

	keepalive := defaultLocalKeepalive
	if o.Keepalive != nil {
		keepalive = *o.Keepalive
	}

	if err := pcep.ValidateTimers(keepalive, o.DeadTimer); err != nil {
		return timerPolicy, err
	}

	timerPolicy, err = pcep.NewTimerPolicy(o.MinKeepalive, o.MaxKeepalive, o.MinDeadTimer, o.MaxDeadTimer)
	if err != nil {
		return timerPolicy, fmt.Errorf("timer bounds: %w", err)
	}

	if len(o.TCPMD5) > 0 {
		listen, err := netip.ParseAddr(o.PCEPAddr)
		if err != nil {
			return timerPolicy, fmt.Errorf("failed to parse address %s: %w", o.PCEPAddr, err)
		}

		if err := tcpmd5.Validate(listen, o.TCPMD5); err != nil {
			return timerPolicy, fmt.Errorf("tcpMD5: %w", err)
		}
	}

	return timerPolicy, nil
}

func resolveLocalTimers(keepalive, deadTimer *uint8) (localKeepalive, localDeadTimer uint8) {
	localKeepalive = defaultLocalKeepalive
	if keepalive != nil {
		localKeepalive = *keepalive
	}

	if deadTimer != nil {
		return localKeepalive, *deadTimer
	}

	return localKeepalive, pcep.DeadTimerFor(localKeepalive)
}

// NewPCE starts the PCEP and gRPC servers.
func NewPCE(ctx context.Context, o *PCEOptions, lg *logger.Logger, tedElemsChan chan []table.TEDElem) Error {
	timerPolicy, err := resolveOptions(o)
	if err != nil {
		return Error{Server: "config", Error: err}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	localKeepalive, localDeadTimer := resolveLocalTimers(o.Keepalive, o.DeadTimer)
	allowNegotiation := o.AllowNegotiation == nil || *o.AllowNegotiation

	s := &Server{
		logger:           lg,
		asn:              o.ASN,
		localKeepalive:   localKeepalive,
		localDeadTimer:   localDeadTimer,
		timerPolicy:      timerPolicy,
		allowNegotiation: allowNegotiation,
		tcpMD5:           o.TCPMD5,
	}
	if o.TEDEnable {
		s.setTED(&table.LsTED{
			Nodes: map[string]*table.LsNode{},
		})
		go s.syncTEDLoop(ctx, tedElemsChan, o.ASN)
	}

	grpcServer := grpc.NewServer()
	apiServer := NewAPIServer(s, grpcServer, o.USidMode, lg)

	type result struct {
		server string
		err    error
	}

	resultChan := make(chan result, 2)

	go func() {
		resultChan <- result{server: "pcep", err: s.Serve(ctx, o.PCEPAddr, o.PCEPPort)}
	}()

	go func() {
		resultChan <- result{server: "grpc", err: apiServer.Serve(ctx, o.GRPCAddr, o.GRPCPort)}
	}()

	go s.awaitShutdown(ctx, grpcServer.GracefulStop)

	var firstErr Error

	for range 2 {
		r := <-resultChan
		if r.err == nil {
			continue
		}

		lg.Error("Server encountered an error", logger.String("server", r.server), logger.Error(r.err))

		if firstErr.Error == nil {
			firstErr = Error{Server: r.server, Error: r.err}

			cancel()
		}
	}

	return firstErr
}

func (s *Server) syncTEDLoop(ctx context.Context, tedElemsChan <-chan []table.TEDElem, asn uint32) {
	for {
		select {
		case <-ctx.Done():
			return
		case tedElems, ok := <-tedElemsChan:
			if !ok {
				return
			}

			ted := &table.LsTED{
				Nodes: map[string]*table.LsNode{},
			}
			ted.Update(tedElems, asn)

			initial := s.applyTEDSnapshot(ted)

			s.logger.Debug("Update TED")

			if initial {
				s.recomputeSessions()
			}
		}
	}
}

func parseListenAddrPort(address, port string) (netip.AddrPort, error) {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("failed to parse address %s: %w", address, err)
	}

	p, err := strconv.Atoi(port)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("failed to convert port %s: %w", port, err)
	}

	if p < 0 || p > math.MaxUint16 {
		return netip.AddrPort{}, errors.New("invalid PCEP listen port")
	}

	return netip.AddrPortFrom(a, uint16(p)), nil
}

func parseRemoteAddr(conn net.Conn) (netip.Addr, error) {
	remoteAddrStr := conn.RemoteAddr().String()

	addrPort, err := netip.ParseAddrPort(remoteAddrStr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("failed to parse remote address %s: %w", remoteAddrStr, err)
	}

	// A dual-stack listener reports IPv4 peers as IPv4-mapped IPv6; normalize
	// so session lookups use a consistent address representation.
	return addrPort.Addr().Unmap(), nil
}

// Serve starts the PCEP server. ctx applies only to listener setup;
// Shutdown stops the accept loop.
func (s *Server) Serve(ctx context.Context, address, port string) error {
	localAddr, err := parseListenAddrPort(address, port)
	if err != nil {
		return err
	}

	s.logger.Info("start listening on PCEP port", logger.String("address", localAddr.String()))

	lc := net.ListenConfig{Control: tcpmd5.Control(s.tcpMD5)}

	l, err := lc.Listen(ctx, listenNetwork(len(s.tcpMD5) > 0, localAddr.Addr()), localAddr.String())
	if err != nil {
		return fmt.Errorf("failed to listen on PCEP port %s: %w", localAddr.String(), err)
	}

	return s.acceptLoop(l)
}

// listenNetwork selects tcp4 for IPv4 TCP-MD5 listeners because a dual-stack
// socket rejects AF_INET TCP-MD5 keys.
func listenNetwork(hasTCPMD5 bool, addr netip.Addr) string {
	if hasTCPMD5 && addr.Unmap().Is4() {
		return "tcp4"
	}

	return "tcp"
}

func (s *Server) acceptLoop(l net.Listener) error {
	s.listenerMu.Lock()
	if s.closed {
		// Shutdown ran before the listener was registered; don't accept connections.
		s.listenerMu.Unlock()

		if err := l.Close(); err != nil {
			return fmt.Errorf("close PCEP listener during shutdown race: %w", err)
		}

		return nil
	}

	s.listener = l
	s.listenerMu.Unlock()

	defer func() {
		s.listenerMu.Lock()
		s.listener = nil
		s.listenerMu.Unlock()

		if err := l.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.logger.Warn("failed to close PCEP listener", logger.Error(err))
		}
	}()

	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}

			return fmt.Errorf("failed to accept TCP connection: %w", err)
		}

		if err := s.handleAccept(conn); err != nil {
			return err
		}
	}
}

// handleAccept registers the connection and starts its PCEP session.
func (s *Server) handleAccept(conn net.Conn) error {
	peerAddr, err := parseRemoteAddr(conn)
	if err != nil {
		s.closeRejectedConn(conn, "unparsable remote address")
		return err
	}

	ss := s.registerSession(conn, peerAddr)
	if ss == nil {
		return nil
	}

	ss.logger.Info("start PCEP session")
	go func() {
		if err := ss.Established(); err != nil {
			s.recordSetupResult(ss.peerAddr, false)
		}

		s.closeSession(ss)
		ss.logger.Info("close PCEP session")
	}()

	return nil
}

func (s *Server) registerSession(conn net.Conn, peerAddr netip.Addr) *Session {
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()

	if s.closed {
		s.closeRejectedConn(conn, "accepted after shutdown")
		return nil
	}

	ted := s.TED()

	s.sessionMu.Lock()
	if slices.ContainsFunc(s.sessionList, func(ss *Session) bool { return ss.peerAddr == peerAddr }) {
		s.sessionMu.Unlock()
		s.recordSetupResult(peerAddr, false)
		s.rejectSecondSession(conn, peerAddr)

		return nil
	}

	sessionID := s.sessionIDs.allocate(peerAddr)
	localOpen := OpenParams{SessionID: sessionID, Keepalive: s.localKeepalive, DeadTimer: s.localDeadTimer}
	ss := NewSession(localOpen, peerAddr, conn, s.logger, ted, s.asn)
	ss.timerPolicy = s.timerPolicy
	ss.allowNegotiation = s.allowNegotiation
	ss.tedSource = s.tedState
	ss.onEstablished = func() { s.recordSetupResult(peerAddr, true) }
	ss.tcpMD5 = tcpmd5.Covers(s.tcpMD5, peerAddr)
	s.sessionList = append(s.sessionList, ss)
	s.sessionMu.Unlock()

	return ss
}

func (s *Server) rejectSecondSession(conn net.Conn, peerAddr netip.Addr) {
	s.logger.Warn("rejecting second PCEP session attempt from peer", logger.String("peer", peerAddr.String()))

	pcerrMessage := pcep.NewPCErrMessage(pcepErrorTypeSecondSessionAttempt, pcepErrorValueSecondSessionAttempt, nil)
	if byteMessage, err := pcerrMessage.Serialize(); err != nil {
		s.logger.Warn("failed to serialize PCErr for second session attempt", logger.Error(err))
	} else if _, err := conn.Write(byteMessage); err != nil {
		s.logger.Warn("failed to send PCErr for second session attempt", logger.Error(err))
	}

	s.closeRejectedConn(conn, "second PCEP session attempt from peer")
}

func (s *Server) closeRejectedConn(conn net.Conn, why string) {
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		s.logger.Warn("failed to close rejected TCP connection",
			logger.String("reason", why), logger.Error(err))
	}
}

func (s *Server) awaitShutdown(ctx context.Context, stopGRPC func()) {
	<-ctx.Done()
	s.logger.Info("shutdown requested, stopping PCE server")

	if err := s.Shutdown(); err != nil {
		s.logger.Warn("failed to shut down PCEP server", logger.Error(err))
	}

	stopGRPC()
}

// Shutdown stops accepting connections and gracefully closes established sessions.
func (s *Server) Shutdown() error {
	s.listenerMu.Lock()
	s.closed = true
	l := s.listener
	s.sessionMu.RLock()
	sessions := slices.Clone(s.sessionList)
	s.sessionMu.RUnlock()
	s.listenerMu.Unlock()

	var err error
	if l != nil {
		if err = l.Close(); errors.Is(err, net.ErrClosed) {
			err = nil
		}
	}

	var wg sync.WaitGroup
	for _, ss := range sessions {
		wg.Go(func() {
			s.terminateSession(ss)
		})
	}

	wg.Wait()

	return err
}

// The timeout is independent of write deadlines; closing the connection
// unblocks a stalled Close write.
func (s *Server) terminateSession(ss *Session) {
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)

		if err := ss.Terminate(pcep.CloseReasonNoExplanationProvided); err != nil {
			s.logger.Warn("failed to send PCEP close message", logger.String("session", ss.peerAddr.String()), logger.Error(err))
		}
	}()

	timeout := s.sendCloseTimeout
	if timeout <= 0 {
		timeout = defaultSendCloseTimeout
	}

	select {
	case <-sendDone:
	case <-time.After(timeout):
		s.logger.Warn("timed out sending PCEP close message", logger.String("session", ss.peerAddr.String()))
	}

	s.closeSession(ss)
}

// Safe to call from both the teardown path and the session goroutine.
func (s *Server) closeSession(session *Session) {
	session.abort()
	session.clearSRPolicyIntents()

	s.sessionMu.Lock()
	if i := slices.Index(s.sessionList, session); i >= 0 {
		s.sessionList[i] = s.sessionList[len(s.sessionList)-1]
		s.sessionList = s.sessionList[:len(s.sessionList)-1]
	}
	s.sessionMu.Unlock()
}

// SearchSession returns the session for the given peer address.
func (s *Server) SearchSession(peerAddr netip.Addr) *Session {
	s.sessionMu.RLock()
	defer s.sessionMu.RUnlock()

	for _, pcepSession := range s.sessionList {
		if pcepSession.peerAddr == peerAddr {
			return pcepSession
		}
	}

	return nil
}

// Sessions returns a copy of the current session list.
func (s *Server) Sessions() []*Session {
	s.sessionMu.RLock()
	defer s.sessionMu.RUnlock()

	return slices.Clone(s.sessionList)
}

func (s *Server) recordSetupResult(addr netip.Addr, ok bool) {
	s.peerStatsMu.Lock()
	defer s.peerStatsMu.Unlock()

	if s.peerStats == nil {
		s.peerStats = make(map[netip.Addr]*peerSetupStats)
	}

	stats, exists := s.peerStats[addr]
	if !exists {
		stats = &peerSetupStats{}
		s.peerStats[addr] = stats
	}

	if ok {
		stats.ok++
	} else {
		stats.fail++
	}
}

// PeerSetupStats returns cumulative session establishment outcomes for addr.
// Counters persist across session teardown to match RFC 9826 sess-setup-ok/fail.
func (s *Server) PeerSetupStats(addr netip.Addr) (ok, fail uint64) {
	s.peerStatsMu.Lock()
	defer s.peerStatsMu.Unlock()

	if stats, exists := s.peerStats[addr]; exists {
		return stats.ok, stats.fail
	}

	return 0, 0
}
