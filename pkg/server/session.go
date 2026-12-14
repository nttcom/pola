// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nttcom/pola/pkg/cspf"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"

	"github.com/nttcom/pola/pkg/logger"
)

const (
	defaultSRPolicyIntentTTL           = 60 * time.Second
	defaultSRPolicyIntentSweepInterval = 10 * time.Second

	// Unrecognized-message rate limit defined by RFC 5440 §6.9.
	defaultMaxUnknownMsgs   = 5
	defaultUnknownMsgWindow = 1 * time.Minute

	// RFC 5440 §6.2: OpenWait and KeepWait have a fixed value of 1 minute.
	openWaitTimer = 1 * time.Minute
	keepWaitTimer = 1 * time.Minute

	// A peer that cannot drain data for this long would miss Keepalives anyway.
	defaultWriteTimeout = 30 * time.Second

	// RFC 5440 §7.3 RECOMMENDED Keepalive frequency.
	defaultLocalKeepalive uint8 = 30

	// Keepalive is set below the advertised DeadTimer per RFC 5440 §7.3.
	// The divisor is a Pola safety margin, not an RFC requirement.
	localDeadTimerKeepaliveDivisor = 4
)

// PCEP error codes.
const (
	// Session establishment (RFC 5440 §7.15).
	pcepErrorTypeSessionEstablishmentFailure  uint8 = 1
	pcepErrorValueInvalidOpenMessage          uint8 = 1
	pcepErrorValueOpenWaitTimerExpired        uint8 = 2
	pcepErrorValueUnacceptableNonNegotiable   uint8 = 3
	pcepErrorValueUnacceptableNegotiable      uint8 = 4
	pcepErrorValueSecondOpenStillUnacceptable uint8 = 5
	pcepErrorValueUnacceptableProposal        uint8 = 6
	pcepErrorValueKeepWaitTimerExpired        uint8 = 7
	pcepErrorTypeCapabilityNotSupported       uint8 = 2
	pcepErrorTypeSecondSessionAttempt         uint8 = 9
	pcepErrorValueSecondSessionAttempt        uint8 = 1
	pcepErrorValueUnassigned                  uint8 = 0

	// Reception of an invalid object (RFC 5440 §7.15).
	pcepErrorTypeInvalidObject    uint8 = 10
	pcepErrorValueMalformedObject uint8 = 11

	// Missing SRPOLICY-CAPABILITY TLV (RFC 9862 §5.1, §6.3).
	pcepErrorValueMissingSRPolicyCapability uint8 = 44

	// Invalid traffic engineering path setup type (RFC 8408 §8.3).
	pcepErrorTypeInvalidPathSetupType     uint8 = 21
	pcepErrorValueMismatchedPathSetupType uint8 = 2

	// Mandatory Object Missing (RFC 5440 §7.15, RFC 9862 §6.3).
	pcepErrorTypeMandatoryObjectMissing       uint8 = 6
	pcepErrorValueMissingSRPolicyMandatoryTLV uint8 = 21
	pcepErrorValueMissingSRPolicyAssociation  uint8 = 22

	// Association Error (RFC 8697 §6.4, RFC 9862 §6.3).
	pcepErrorTypeAssociationError                 uint8 = 26
	pcepErrorValueAssociationTypeNotSupported     uint8 = 1
	pcepErrorValueCannotJoinAssociationGroup      uint8 = 7
	pcepErrorValueSRPolicyIdentifierMismatch      uint8 = 20
	pcepErrorValueSRPolicyCandidatePathIDMismatch uint8 = 21
)

// legacyAcceptedAssocTypes lists vendor-specific Association Types that are
// accepted but not advertised.
var legacyAcceptedAssocTypes = []pcep.AssocType{
	pcep.AssocTypeSRPolicyAssociationCisco,
	pcep.AssocTypeSRPolicyAssociationJuniper,
}

var acceptedAssocTypes = append(pcep.PolaAssocTypes(), legacyAcceptedAssocTypes...)

// SessionState represents the PCEP session state (RFC 5440 Appendix A).
type SessionState uint8

// Session states, in the order a session progresses through them.
const (
	SessionStateTCPPending SessionState = iota
	SessionStateOpenWait
	SessionStateKeepWait
	SessionStateUp
)

// SyncState is the LSP-DB synchronization state of RFC 8231 §5.6.
type SyncState uint8

// LSP-DB synchronization states.
const (
	SyncStatePending  SyncState = iota // no PCRpt with the S-flag seen yet
	SyncStateOngoing                   // S-flag reports received, end-of-sync pending
	SyncStateFinished                  // PCRpt with PLSP-ID 0 received
)

// SessionInitiator records which side started the TCP connection.
type SessionInitiator uint8

// Session initiators.
const (
	SessionInitiatorRemote SessionInitiator = iota
	SessionInitiatorLocal
)

// sessionStats holds per-session PCEP message counters (RFC 9826).
type sessionStats struct {
	mu             sync.Mutex
	openSent       uint64
	openRcvd       uint64
	keepaliveSent  uint64
	keepaliveRcvd  uint64
	closeSent      uint64
	closeRcvd      uint64
	pcerrSent      uint64
	pcerrRcvd      uint64
	pcntfRcvd      uint64
	pcreqRcvd      uint64
	pcrepRcvd      uint64
	rptRcvd        uint64
	updSent        uint64
	pcinitiateSent uint64
	unknownRcvd    uint64
	corruptRcvd    uint64
}

func (s *sessionStats) inc(counter *uint64) {
	s.mu.Lock()
	*counter++
	s.mu.Unlock()
}

// SessionStats is a snapshot of per-session PCEP message counters (RFC 9826).
type SessionStats struct {
	OpenSent       uint64
	OpenRcvd       uint64
	KeepaliveSent  uint64
	KeepaliveRcvd  uint64
	CloseSent      uint64
	CloseRcvd      uint64
	PCErrSent      uint64
	PCErrRcvd      uint64
	PCNtfRcvd      uint64
	PCReqRcvd      uint64
	PCRepRcvd      uint64
	RptRcvd        uint64
	UpdSent        uint64
	PCInitiateSent uint64
	UnknownRcvd    uint64
	CorruptRcvd    uint64
}

func (s *sessionStats) snapshot() SessionStats {
	s.mu.Lock()
	defer s.mu.Unlock()

	return SessionStats{
		OpenSent:       s.openSent,
		OpenRcvd:       s.openRcvd,
		KeepaliveSent:  s.keepaliveSent,
		KeepaliveRcvd:  s.keepaliveRcvd,
		CloseSent:      s.closeSent,
		CloseRcvd:      s.closeRcvd,
		PCErrSent:      s.pcerrSent,
		PCErrRcvd:      s.pcerrRcvd,
		PCNtfRcvd:      s.pcntfRcvd,
		PCReqRcvd:      s.pcreqRcvd,
		PCRepRcvd:      s.pcrepRcvd,
		RptRcvd:        s.rptRcvd,
		UpdSent:        s.updSent,
		PCInitiateSent: s.pcinitiateSent,
		UnknownRcvd:    s.unknownRcvd,
		CorruptRcvd:    s.corruptRcvd,
	}
}

// OpenParams contains PCEP session parameters advertised in an OPEN object.
type OpenParams struct {
	SessionID uint8
	Keepalive uint8
	DeadTimer uint8
}

// Session represents a PCEP session with a PCC.
type Session struct {
	peerAddr     netip.Addr
	tcpConn      net.Conn
	sendMu       sync.Mutex
	writeTimeout time.Duration

	// Local Close sets closed under sendMu; other termination paths close
	// the connection to unblock in-flight writes.
	closed atomic.Bool

	stateMu           sync.RWMutex
	srpIDMu           sync.Mutex
	srpIDHead         uint32
	srpIDMax          uint32
	srPoliciesMu      sync.RWMutex
	srPolicies        []*table.SRPolicy
	srPolicyIntentsMu sync.Mutex
	srPolicyIntents   map[uint32]srPolicyIntent
	srPolicyIntentTTL time.Duration
	sweepInterval     time.Duration
	sweepMu           sync.Mutex
	sweepStop         chan struct{}
	sweepDone         chan struct{}
	unknownMsgMu      sync.Mutex
	unknownMsgTimes   []time.Time
	maxUnknownMsgs    uint32
	unknownMsgWindow  time.Duration
	logger            *logger.Logger
	state             SessionState
	createdAt         time.Time
	establishedAt     time.Time

	// RFC 8231 LSP-DB synchronization state.
	syncState SyncState

	// Records which side started the TCP connection.
	initiator SessionInitiator

	// TCP-MD5 authentication status. Set before publication and immutable.
	tcpMD5 bool

	stats sessionStats

	// RFC 5440 §6.2 session establishment timers.
	openWait time.Duration
	keepWait time.Duration

	localSessionID uint8
	localKeepalive uint8
	localDeadTimer uint8

	timerPolicy      pcep.TimerPolicy
	allowNegotiation bool

	localOpen *OpenParams
	pccOpen   *OpenParams

	pccType                 pcep.PccType
	advertisedCapabilities  []pcep.CapabilityInterface
	receivedPccCapabilities []pcep.CapabilityInterface
	ted                     *table.LsTED
	asn                     uint32

	// tedSource provides the live TED and takes precedence over ted.
	tedSource func() (ted *table.LsTED, ready bool)

	// reportMu serializes report handling and recomputation.
	reportMu sync.Mutex

	// srpaBindings records the SR Policy Association identifiers reported
	// per PLSP-ID (RFC 9862 §4.1, §4.2). Guarded by reportMu.
	srpaBindings map[uint32]srpaBinding

	// pendingMu guards pendingRecompute.
	pendingMu        sync.Mutex
	pendingRecompute map[uint32]*pcep.StateReport

	// onEstablished is called when the session is established.
	onEstablished func()
}

// srPolicyIntent stores policy information not reported by PCEP.
type srPolicyIntent struct {
	candidatePath table.CandidatePath

	// The symbolic name correlates a PCInitiate request with a PCC-reported
	// LSP when the PCC reports it before responding (RFC 8231 §7.3.2).
	initiatedName string
	expiresAt     time.Time
}

// rememberSRPolicyIntent records policy intent by SRP-ID.
func (ss *Session) rememberSRPolicyIntent(srpID uint32, initiatedName string, candidatePath table.CandidatePath) {
	if srpID == 0 {
		return
	}

	ss.srPolicyIntentsMu.Lock()
	defer ss.srPolicyIntentsMu.Unlock()

	if ss.srPolicyIntents == nil {
		ss.srPolicyIntents = make(map[uint32]srPolicyIntent)
	}

	ss.srPolicyIntents[srpID] = srPolicyIntent{
		candidatePath: candidatePath,
		initiatedName: initiatedName,
		expiresAt:     time.Now().Add(ss.srPolicyIntentTTL),
	}
}

// initiationPending reports whether a PCInitiate for the symbolic name
// is still tracked, awaiting a solicited PCRpt.
//
// Expired intents remain pending until the sweeper removes them.
func (ss *Session) initiationPending(name string) bool {
	if name == "" {
		return false
	}

	ss.srPolicyIntentsMu.Lock()
	defer ss.srPolicyIntentsMu.Unlock()

	for _, intent := range ss.srPolicyIntents {
		if intent.initiatedName == name {
			return true
		}
	}

	return false
}

func (ss *Session) srPolicyIntentExists(srpID uint32) bool {
	ss.srPolicyIntentsMu.Lock()
	defer ss.srPolicyIntentsMu.Unlock()

	_, ok := ss.srPolicyIntents[srpID]

	return ok
}

// sweepExpiredSRPolicyIntents removes expired intents.
func (ss *Session) sweepExpiredSRPolicyIntents() {
	now := time.Now()

	ss.srPolicyIntentsMu.Lock()
	defer ss.srPolicyIntentsMu.Unlock()

	for srpID, intent := range ss.srPolicyIntents {
		if now.After(intent.expiresAt) {
			delete(ss.srPolicyIntents, srpID)
		}
	}
}

// startIntentSweep starts the intent sweeper. It is idempotent.
func (ss *Session) startIntentSweep() {
	ss.sweepMu.Lock()
	defer ss.sweepMu.Unlock()

	if ss.sweepStop != nil {
		return
	}

	ss.sweepStop = make(chan struct{})

	ss.sweepDone = make(chan struct{})
	go ss.runIntentSweep(ss.sweepStop, ss.sweepDone)
}

func (ss *Session) runIntentSweep(stop, done chan struct{}) {
	defer close(done)

	ticker := time.NewTicker(ss.sweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ss.sweepExpiredSRPolicyIntents()
		}
	}
}

func (ss *Session) stopIntentSweep() {
	ss.sweepMu.Lock()
	if ss.sweepStop == nil {
		ss.sweepMu.Unlock()
		return
	}

	stop := ss.sweepStop
	done := ss.sweepDone
	ss.sweepStop = nil
	ss.sweepDone = nil
	ss.sweepMu.Unlock()

	close(stop)
	<-done
}

// takeSRPolicyIntent returns and removes the intent for srpID.
// SRP-ID 0 never consumes an intent.
func (ss *Session) takeSRPolicyIntent(srpID uint32) (srPolicyIntent, bool) {
	if srpID == 0 {
		return srPolicyIntent{}, false
	}

	ss.srPolicyIntentsMu.Lock()
	defer ss.srPolicyIntentsMu.Unlock()

	intent, ok := ss.srPolicyIntents[srpID]
	delete(ss.srPolicyIntents, srpID)

	return intent, ok
}

// forgetSRPolicyIntent discards an intent that will no longer be consumed.
func (ss *Session) forgetSRPolicyIntent(srpID uint32) {
	if srpID == 0 {
		return
	}

	ss.srPolicyIntentsMu.Lock()
	defer ss.srPolicyIntentsMu.Unlock()

	delete(ss.srPolicyIntents, srpID)
}

// clearSRPolicyIntents discards all remembered intents when the session ends.
func (ss *Session) clearSRPolicyIntents() {
	ss.srPolicyIntentsMu.Lock()
	defer ss.srPolicyIntentsMu.Unlock()

	ss.srPolicyIntents = nil
}

// NewSession creates a new PCEP session with the given local Open parameters.
func NewSession(localOpen OpenParams, peerAddr netip.Addr, tcpConn net.Conn, lg *logger.Logger, ted *table.LsTED, asn uint32) *Session {
	return &Session{
		localSessionID:         localOpen.SessionID,
		localKeepalive:         localOpen.Keepalive,
		localDeadTimer:         localOpen.DeadTimer,
		openWait:               openWaitTimer,
		keepWait:               keepWaitTimer,
		writeTimeout:           defaultWriteTimeout,
		createdAt:              time.Now(),
		srpIDHead:              uint32(1),
		srpIDMax:               math.MaxUint32,
		srPolicyIntentTTL:      defaultSRPolicyIntentTTL,
		sweepInterval:          defaultSRPolicyIntentSweepInterval,
		maxUnknownMsgs:         defaultMaxUnknownMsgs,
		unknownMsgWindow:       defaultUnknownMsgWindow,
		logger:                 lg.With(logger.String("server", "pcep"), logger.String("session", peerAddr.String())),
		pccType:                pcep.RFCCompliant,
		peerAddr:               peerAddr,
		tcpConn:                tcpConn,
		ted:                    ted,
		asn:                    asn,
		advertisedCapabilities: pcep.DefaultCapabilities(),
	}
}

// Established runs the PCEP session until it terminates.
func (ss *Session) Established() error {
	if err := ss.Open(); err != nil {
		ss.logger.Debug("ERROR! PCEP session establishment failed", logger.Error(err))
		return err
	}

	if ss.onEstablished != nil {
		ss.onEstablished()
	}

	ss.logger.Debug("PCEP session established")

	ss.startIntentSweep()
	defer ss.stopIntentSweep()

	done := make(chan struct{}, 1)

	go func() {
		if err := ss.ReceivePCEPMessage(); err != nil {
			ss.logger.Debug("ERROR! Receive PCEP Message", logger.Error(err))
		}

		done <- struct{}{}
	}()

	interval := ss.keepaliveInterval()
	if interval == 0 {
		<-done
		return nil
	}

	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return nil
		case <-ticker.C:
			if err := ss.SendKeepalive(); err != nil {
				ss.logger.Debug("ERROR! Send Keepalive Message", logger.Error(err))
				return nil
			}
		}
	}
}

// ErrSessionClosed is returned when sending on a terminated session.
var ErrSessionClosed = errors.New("PCEP session closed")

// sendPCEPMessage serializes writes and terminates the session on write failure,
// since a partial write leaves the TCP stream unusable (RFC 5440 §4.2.7).
func (ss *Session) sendPCEPMessage(message pcep.Message) error {
	byteMessage, err := message.Serialize()
	if err != nil {
		return fmt.Errorf("serialize PCEP message: %w", err)
	}

	ss.sendMu.Lock()
	defer ss.sendMu.Unlock()

	if ss.closed.Load() {
		return ErrSessionClosed
	}

	if err := ss.write(byteMessage); err != nil {
		if ss.closed.Swap(true) {
			return ErrSessionClosed
		}

		ss.closeConn()

		return err
	}

	return nil
}

// The deadline prevents a peer that stops reading from blocking other sends,
// including Close.
func (ss *Session) write(b []byte) error {
	if err := ss.tcpConn.SetWriteDeadline(time.Now().Add(ss.writeTimeout)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}

	if _, err := ss.tcpConn.Write(b); err != nil {
		return fmt.Errorf("write PCEP message: %w", err)
	}

	return nil
}

// Terminate sends Close only for an established session, after any in-flight
// message (RFC 5440 §4.2.7), and closes the connection regardless of success.
func (ss *Session) Terminate(reason pcep.CloseReason) error {
	defer ss.closeConn()

	if ss.State() != SessionStateUp {
		ss.closed.Store(true)
		return nil
	}

	closeMessage := pcep.NewCloseMessage(reason)

	byteMessage, err := closeMessage.Serialize()
	if err != nil {
		ss.closed.Store(true)
		return fmt.Errorf("serialize PCEP Close message: %w", err)
	}

	ss.sendMu.Lock()
	defer ss.sendMu.Unlock()

	if !ss.closed.CompareAndSwap(false, true) {
		return nil
	}

	ss.logger.Debug("Send Close Message",
		logger.Uint8("reason", uint8(closeMessage.CloseObject.Reason)),
		logger.String("detail", "See https://www.iana.org/assignments/pcep/pcep.xhtml#close-object-reason-field"))

	if err := ss.write(byteMessage); err != nil {
		return err
	}

	ss.stats.inc(&ss.stats.closeSent)

	return nil
}

// abort terminates the session without sending Close. It does not wait on
// sendMu, allowing an in-flight write to be interrupted.
func (ss *Session) abort() {
	ss.closed.Store(true)
	ss.closeConn()
}

func (ss *Session) closeConn() {
	if err := ss.tcpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		ss.logger.Warn("failed to close TCP connection", logger.Error(err))
	}
}

// maxLocalOpenRetries limits resends of Pola's Open after adopting a peer's
// proposed session characteristics. A peer that rejects its own proposal
// cannot provide a convergent next negotiation round.
const maxLocalOpenRetries = 1

// openNegotiation tracks the Open negotiation state, including the independent
// RemoteOK and LocalOK conditions (RFC 5440 Appendix A).
type openNegotiation struct {
	remoteOK          bool
	localOK           bool
	peerOpensRejected int
	localOpenRetries  int
	deadline          time.Time
}

type negotiationVars struct {
	remoteOK, localOK                   bool
	peerOpensRejected, localOpenRetries int
}

func (neg *openNegotiation) vars() negotiationVars {
	return negotiationVars{neg.remoteOK, neg.localOK, neg.peerOpensRejected, neg.localOpenRetries}
}

func (neg *openNegotiation) established() bool {
	return neg.remoteOK && neg.localOK
}

// peerOpened reports whether the peer has sent an Open.
func (neg *openNegotiation) peerOpened() bool {
	return neg.remoteOK || neg.peerOpensRejected > 0
}

func (neg *openNegotiation) state() SessionState {
	switch {
	case neg.established():
		return SessionStateUp
	case neg.peerOpened() && !neg.localOK:
		return SessionStateKeepWait
	default:
		return SessionStateOpenWait
	}
}

// Open establishes the PCEP session (RFC 5440 §6.2).
func (ss *Session) Open() error {
	if err := ss.SendOpen(); err != nil {
		return err
	}

	return ss.negotiateOpen(&openNegotiation{})
}

func (ss *Session) negotiateOpen(neg *openNegotiation) error {
	ss.restartInitializationTimer(neg)

	var stopNegotiationKeepalive func()
	defer func() {
		if stopNegotiationKeepalive != nil {
			stopNegotiationKeepalive()
		}
	}()

	for {
		ss.setState(neg.state())

		if neg.established() {
			return nil
		}

		before := neg.vars()

		messageType, body, err := ss.readNegotiationMessage(neg)
		if err != nil {
			return err
		}

		switch messageType {
		case pcep.MessageTypeOpen:
			err = ss.handlePeerOpen(body, neg)
		case pcep.MessageTypeKeepalive:
			if !neg.peerOpened() {
				ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)
				return errors.New("received a Keepalive before the peer's Open message")
			}

			ss.logger.Debug("Received Keepalive acknowledging Pola's Open")

			neg.localOK = true
		case pcep.MessageTypeError:
			if !neg.peerOpened() {
				ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)
				return errors.New("received a PCErr before the peer's Open message")
			}

			err = ss.handleNegotiationPCErr(body, neg)
		default:
			ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)
			return fmt.Errorf("received %s while establishing the PCEP session", messageType)
		}

		if err != nil {
			return err
		}

		ss.applyNegotiationTransition(neg, before, &stopNegotiationKeepalive)
	}
}

// applyNegotiationTransition updates timers and Keepalive state.
func (ss *Session) applyNegotiationTransition(neg *openNegotiation, before negotiationVars, stopNegotiationKeepalive *func()) {
	after := neg.vars()
	if after != before {
		ss.restartInitializationTimer(neg)
	}

	if !before.remoteOK && after.remoteOK && *stopNegotiationKeepalive == nil {
		*stopNegotiationKeepalive = ss.startNegotiationKeepalive()
	}
}

func (ss *Session) restartInitializationTimer(neg *openNegotiation) {
	timer := ss.openWait
	if neg.state() == SessionStateKeepWait {
		timer = ss.keepWait
	}

	neg.deadline = time.Now().Add(timer)
}

// startNegotiationKeepalive sends Keepalives during Open negotiation.
func (ss *Session) startNegotiationKeepalive() func() {
	interval := ss.keepaliveInterval()
	if interval == 0 {
		return func() {}
	}

	stop := make(chan struct{})

	done := make(chan struct{})
	go func() {
		defer close(done)

		ticker := time.NewTicker(time.Duration(interval) * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := ss.SendKeepalive(); err != nil {
					ss.logger.Debug("ERROR! Send Keepalive Message during negotiation", logger.Error(err))
					return
				}
			}
		}
	}()

	return func() {
		close(stop)
		<-done
	}
}

// readNegotiationMessage reads one message before the initialization timer expires.
func (ss *Session) readNegotiationMessage(neg *openNegotiation) (pcep.MessageType, []uint8, error) {
	deadline := neg.deadline

	headerBytes := make([]uint8, pcep.CommonHeaderLength)
	if err := ss.readFullWithDeadline(headerBytes, deadline); err != nil {
		if isDeadlineExceeded(err) {
			return 0, nil, ss.negotiationTimerExpired(neg, "without a message from the peer")
		}

		return 0, nil, err
	}

	var commonHeader pcep.CommonHeader
	if err := commonHeader.DecodeFromBytes(headerBytes); err != nil {
		ss.stats.inc(&ss.stats.corruptRcvd)
		ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)

		return 0, nil, err
	}

	ss.countReceived(commonHeader.MessageType)

	body, err := ss.readMessageBody(commonHeader.MessageLength, deadline)
	if err != nil {
		if isDeadlineExceeded(err) {
			return 0, nil, ss.negotiationTimerExpired(neg, "before the message was complete")
		}

		return 0, nil, err
	}

	return commonHeader.MessageType, body, nil
}

// negotiationTimerExpired reports an initialization timer expiration using
// the error value for the current negotiation state.
func (ss *Session) negotiationTimerExpired(neg *openNegotiation, detail string) error {
	timer, errorValue := "OpenWait", pcepErrorValueOpenWaitTimerExpired
	if neg.state() == SessionStateKeepWait {
		timer, errorValue = "KeepWait", pcepErrorValueKeepWaitTimerExpired
	}

	ss.sendPCErrBestEffort(errorValue)

	return fmt.Errorf("%s timer expired %s", timer, detail)
}

// handlePeerOpen processes an Open received during session establishment.
func (ss *Session) handlePeerOpen(body []uint8, neg *openNegotiation) error {
	openMessage := &pcep.OpenMessage{}
	if err := openMessage.DecodeFromBytes(body); err != nil {
		ss.stats.inc(&ss.stats.corruptRcvd)
		ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)

		return err
	}

	if neg.remoteOK {
		ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)

		return fmt.Errorf("received a further Open (Keepalive=%d, DeadTimer=%d) after the peer's Open was already accepted",
			openMessage.OpenObject.Keepalive, openMessage.OpenObject.Deadtime)
	}

	peerOpen, pccType, caps := ss.decodePeerOpen(openMessage)

	if err := ss.rejectOnUnsupportedSRv6MSDType(caps); err != nil {
		return err
	}

	if err := ss.rejectOnEmptyPathSetupTypeList(caps); err != nil {
		return err
	}

	// Refuse the session when the peer has no path setup type in common (RFC 8408 §5).
	if err := ss.rejectOnPathSetupTypeMismatch(caps); err != nil {
		return err
	}

	if ss.acceptableOpen(peerOpen) {
		ss.commitPeerOpen(peerOpen, pccType, caps)

		if err := ss.SendKeepalive(); err != nil {
			return err
		}

		neg.remoteOK = true

		return nil
	}

	if neg.peerOpensRejected > 0 {
		ss.sendPCErrBestEffort(pcepErrorValueSecondOpenStillUnacceptable)

		return fmt.Errorf("peer's second Open still advertises unacceptable session characteristics (Keepalive=%d, DeadTimer=%d)",
			peerOpen.Keepalive, peerOpen.DeadTimer)
	}

	if !ss.allowNegotiation {
		ss.sendPCErrBestEffort(pcepErrorValueUnacceptableNonNegotiable)

		return fmt.Errorf("peer's session characteristics (Keepalive=%d, DeadTimer=%d) are unacceptable and non-negotiable",
			peerOpen.Keepalive, peerOpen.DeadTimer)
	}

	if err := ss.proposeAcceptableOpen(peerOpen); err != nil {
		return err
	}

	neg.peerOpensRejected++

	return nil
}

// decodePeerOpen decodes the peer's Open without committing it to session state.
func (ss *Session) decodePeerOpen(openMessage *pcep.OpenMessage) (OpenParams, pcep.PccType, []pcep.CapabilityInterface) {
	receivedCaps := slices.Clone(openMessage.OpenObject.Caps)

	ss.validateCapabilities(receivedCaps)

	pccType := pcep.DeterminePccType(receivedCaps)
	ss.logger.Debug("Determine PCC Type", logger.Int("pcc-type", int(pccType)))

	peerOpen := OpenParams{
		SessionID: openMessage.OpenObject.Sid,
		Keepalive: openMessage.OpenObject.Keepalive,
		DeadTimer: openMessage.OpenObject.Deadtime,
	}
	if peerOpen.Keepalive == 0 && peerOpen.DeadTimer != 0 {
		ss.logger.Warn("peer advertised Keepalive=0 with a nonzero DeadTimer (RFC 5440 §7.3 SHOULD); ignoring the DeadTimer",
			logger.Uint8("deadtimer", peerOpen.DeadTimer))
	}

	return peerOpen, pccType, receivedCaps
}

// commitPeerOpen publishes an accepted peer Open as session state.
func (ss *Session) commitPeerOpen(peerOpen OpenParams, pccType pcep.PccType, caps []pcep.CapabilityInterface) {
	ss.stateMu.Lock()
	ss.receivedPccCapabilities = caps
	ss.pccType = pccType
	ss.pccOpen = &peerOpen
	ss.stateMu.Unlock()
}

// handleNegotiationPCErr processes a PCErr during session establishment.
// Negotiation continues only for Error 1/4.
func (ss *Session) handleNegotiationPCErr(body []uint8, neg *openNegotiation) error {
	pcerrMessage := &pcep.PCErrMessage{}
	if err := pcerrMessage.DecodeFromBytes(body); err != nil {
		ss.stats.inc(&ss.stats.corruptRcvd)
		ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)

		return fmt.Errorf("received malformed PCErr while establishing the PCEP session: %w", err)
	}

	ss.logger.Debug("Received PCErr while establishing the PCEP session",
		logger.String("errors", formatPCErrErrors(pcerrMessage.Errors)))

	// Error 1/4 may be accompanied by unrelated PCEP-ERROR objects.
	negotiable := slices.ContainsFunc(pcerrMessage.Errors, func(errObj *pcep.ErrorObject) bool {
		return errObj.ErrorType == pcepErrorTypeSessionEstablishmentFailure &&
			errObj.ErrorValue == pcepErrorValueUnacceptableNegotiable
	})
	if !negotiable {
		return fmt.Errorf("peer rejected session establishment (%s)", formatPCErrErrors(pcerrMessage.Errors))
	}

	return ss.adoptProposedOpen(pcerrMessage.Open, neg)
}

func formatPCErrErrors(errObjs []*pcep.ErrorObject) string {
	reasons := make([]string, 0, len(errObjs))
	for _, errObj := range errObjs {
		reasons = append(reasons, fmt.Sprintf("error-type=%d, error-value=%d", errObj.ErrorType, errObj.ErrorValue))
	}

	return strings.Join(reasons, "; ")
}

// adoptProposedOpen adopts the peer's proposed session characteristics and
// re-sends Pola's Open.
func (ss *Session) adoptProposedOpen(proposedOpen *pcep.OpenObject, neg *openNegotiation) error {
	if proposedOpen == nil {
		ss.sendPCErrBestEffort(pcepErrorValueUnacceptableProposal)
		return errors.New("peer rejected Pola's session characteristics without proposing acceptable ones")
	}

	proposed := OpenParams{
		SessionID: proposedOpen.Sid,
		Keepalive: proposedOpen.Keepalive,
		DeadTimer: proposedOpen.Deadtime,
	}

	if neg.localOpenRetries >= maxLocalOpenRetries {
		ss.sendPCErrBestEffort(pcepErrorValueUnacceptableProposal)

		return fmt.Errorf("peer rejected Pola's re-sent Open with a further proposal (Keepalive=%d, DeadTimer=%d)",
			proposed.Keepalive, proposed.DeadTimer)
	}

	if !ss.acceptableOpen(proposed) {
		ss.sendPCErrBestEffort(pcepErrorValueUnacceptableProposal)

		return fmt.Errorf("peer proposed unacceptable session characteristics (Keepalive=%d, DeadTimer=%d)",
			proposed.Keepalive, proposed.DeadTimer)
	}

	// The adopted values become Pola's advertised timers and must satisfy
	// the advertised timer rules. With Keepalive 0, DeadTimer SHOULD be 0
	// (RFC 5440 §7.3).
	if proposed.Keepalive == 0 && proposed.DeadTimer != 0 {
		ss.logger.Debug("peer proposed Keepalive=0 with a nonzero DeadTimer; advertising DeadTimer=0 (RFC 5440 §7.3)",
			logger.Uint8("deadtimer", proposed.DeadTimer))

		proposed.DeadTimer = 0
	}

	if err := pcep.ValidateTimers(proposed.Keepalive, &proposed.DeadTimer); err != nil {
		ss.sendPCErrBestEffort(pcepErrorValueUnacceptableProposal)

		return fmt.Errorf("peer proposed session characteristics Pola cannot advertise (Keepalive=%d, DeadTimer=%d): %w",
			proposed.Keepalive, proposed.DeadTimer, err)
	}

	ss.stateMu.Lock()
	ss.localKeepalive = proposed.Keepalive
	ss.localDeadTimer = proposed.DeadTimer
	ss.stateMu.Unlock()
	ss.logger.Debug("Adopting peer-proposed session characteristics",
		logger.Uint8("keepalive", proposed.Keepalive), logger.Uint8("deadtimer", proposed.DeadTimer))

	if err := ss.SendOpen(); err != nil {
		return err
	}

	neg.localOpenRetries++
	neg.localOK = false

	return nil
}

func (ss *Session) readDeadline() time.Duration {
	pccOpen, ok := ss.PccOpen()
	if !ok || pccOpen.Keepalive == 0 || pccOpen.DeadTimer == 0 {
		return 0
	}

	return time.Duration(pccOpen.DeadTimer) * time.Second
}

func isDeadlineExceeded(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded)
}

func (ss *Session) sendPCErrBestEffort(errorValue uint8) {
	ss.sendTypedPCErrBestEffort(pcepErrorTypeSessionEstablishmentFailure, errorValue)
}

func (ss *Session) sendTypedPCErrBestEffort(errorType, errorValue uint8) {
	if err := ss.SendPCErr(errorType, errorValue); err != nil {
		ss.logger.Debug("ERROR! Send PCErr Message", logger.Error(err))
	}
}

// rejectOnEmptyPathSetupTypeList rejects an empty PST list (RFC 8408 §3).
func (ss *Session) rejectOnEmptyPathSetupTypeList(caps []pcep.CapabilityInterface) error {
	pstCap := firstPathSetupTypeCapability(caps)
	if pstCap == nil || len(pstCap.PathSetupTypeList()) > 0 {
		return nil
	}

	ss.sendTypedPCErrBestEffort(pcepErrorTypeInvalidObject, pcepErrorValueMalformedObject)

	return errors.New("peer advertised a PATH-SETUP-TYPE-CAPABILITY with an empty path setup type list")
}

// rejectOnPathSetupTypeMismatch rejects when no PST is shared with the peer (RFC 8408 §5).
// Peers without the capability are accepted for legacy compatibility.
func (ss *Session) rejectOnPathSetupTypeMismatch(caps []pcep.CapabilityInterface) error {
	peerCap := firstPathSetupTypeCapability(caps)
	localCap := firstPathSetupTypeCapability(ss.AdvertisedCapabilities())

	if peerCap == nil || localCap == nil {
		return nil
	}

	peerPSTs, localPSTs := peerCap.PathSetupTypeList(), localCap.PathSetupTypeList()
	if slices.ContainsFunc(localPSTs, func(pst pcep.Pst) bool { return slices.Contains(peerPSTs, pst) }) {
		return nil
	}

	ss.sendTypedPCErrBestEffort(pcepErrorTypeInvalidPathSetupType, pcepErrorValueMismatchedPathSetupType)

	return fmt.Errorf("peer advertised no path setup type in common with Pola (peer: %v, Pola: %v)", peerPSTs, localPSTs)
}

// rejectOnUnsupportedSRv6MSDType rejects unsupported SRv6 MSD-Types (RFC 9603 §5.1).
func (ss *Session) rejectOnUnsupportedSRv6MSDType(caps []pcep.CapabilityInterface) error {
	for _, capability := range pcep.FlattenCapabilities(caps) {
		srv6Cap, ok := capability.(*pcep.SRv6PCECapability)
		if !ok {
			continue
		}

		if msdType, unsupported := srv6Cap.UnsupportedMSDType(); unsupported {
			ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)

			return fmt.Errorf("peer advertised SRv6-PCE-CAPABILITY with unsupported MSD-Type %d (RFC 9603 §5.1)", msdType)
		}
	}

	return nil
}

// validateCapabilities validates peer capabilities and logs known RFC deviations.
func (ss *Session) validateCapabilities(caps []pcep.CapabilityInterface) {
	var hasSRCapability, hasSRv6Capability bool

	for _, capability := range pcep.FlattenCapabilities(caps) {
		switch c := capability.(type) {
		case *pcep.SRPCECapability:
			hasSRCapability = true

			if c.HasInvalidZeroMSD() {
				ss.logger.Warn("peer advertised SR-PCE-CAPABILITY with X=0 and MSD=0 (RFC 8664 §5.1); tolerating as a known deployed-peer deviation")
			}
		case *pcep.SRv6PCECapability:
			hasSRv6Capability = true
		}
	}

	for _, capability := range caps {
		pst, ok := capability.(*pcep.PathSetupTypeCapability)
		if !ok {
			continue
		}

		if pst.HasPathSetupType(pcep.PathSetupTypeSRTE) && !hasSRCapability {
			ss.logger.Warn("peer advertised PST=1 (SR-TE) without an SR-PCE-CAPABILITY sub-TLV (RFC 8664 §4.1.2)")
		}

		if pst.HasPathSetupType(pcep.PathSetupTypeSRv6TE) && !hasSRv6Capability {
			ss.logger.Warn("peer advertised PST=3 (SRv6-TE) without an SRv6-PCE-CAPABILITY sub-TLV (RFC 9603 §4.1.1)")
		}
	}
}

func (ss *Session) readFullWithDeadline(buf []uint8, deadline time.Time) error {
	if err := ss.tcpConn.SetReadDeadline(deadline); err != nil {
		return fmt.Errorf("set read deadline: %w", err)
	}

	if _, err := io.ReadFull(ss.tcpConn, buf); err != nil {
		return fmt.Errorf("read PCEP message: %w", err)
	}

	return nil
}

func (ss *Session) messageDeadline() time.Time {
	var deadline time.Time
	if d := ss.readDeadline(); d > 0 {
		deadline = time.Now().Add(d)
	}

	return deadline
}

func (ss *Session) acceptableOpen(peerOpen OpenParams) bool {
	return ss.timerPolicy.Accepts(peerOpen.Keepalive, peerOpen.DeadTimer)
}

func (ss *Session) proposeAcceptableOpen(peerOpen OpenParams) error {
	keepalive, deadTimer := ss.timerPolicy.Propose(peerOpen.Keepalive)
	openObject := pcep.NewOpenObject(peerOpen.SessionID, keepalive, deadTimer, nil)

	pcerrMessage := pcep.NewPCErrMessageWithOpen(pcepErrorTypeSessionEstablishmentFailure, pcepErrorValueUnacceptableNegotiable, openObject)
	ss.logger.Debug("Send PCErr Message proposing session characteristics",
		logger.Uint8("error-Type", pcepErrorTypeSessionEstablishmentFailure),
		logger.Uint8("error-value", pcepErrorValueUnacceptableNegotiable),
		logger.Uint8("proposed-keepalive", keepalive),
		logger.Uint8("proposed-deadtimer", deadTimer))

	if err := ss.sendPCEPMessage(pcerrMessage); err != nil {
		return err
	}

	ss.stats.inc(&ss.stats.pcerrSent)

	return nil
}

// SendKeepalive sends a PCEP Keepalive message to the peer.
func (ss *Session) SendKeepalive() error {
	keepaliveMessage := pcep.NewKeepaliveMessage()

	ss.logger.Debug("Send Keepalive Message")

	if err := ss.sendPCEPMessage(keepaliveMessage); err != nil {
		return err
	}

	ss.stats.inc(&ss.stats.keepaliveSent)

	return nil
}

// SendPCErr sends a PCEP Error message carrying the given Error-Type and Error-value.
func (ss *Session) SendPCErr(errorType, errorValue uint8) error {
	pcerrMessage := pcep.NewPCErrMessage(errorType, errorValue, nil)

	ss.logger.Debug("Send PCErr Message",
		logger.Uint8("error-Type", errorType),
		logger.Uint8("error-value", errorValue),
		logger.String("detail", "See https://www.iana.org/assignments/pcep/pcep.xhtml#pcep-error-object"))

	if err := ss.sendPCEPMessage(pcerrMessage); err != nil {
		return err
	}

	ss.stats.inc(&ss.stats.pcerrSent)

	return nil
}

var errMalformedMessage = errors.New("malformed PCEP message")

func (ss *Session) malformed(err error) error {
	ss.stats.inc(&ss.stats.corruptRcvd)

	return fmt.Errorf("%w: %w", errMalformedMessage, err)
}

// ReceivePCEPMessage reads and dispatches PCEP messages until the session ends.
func (ss *Session) ReceivePCEPMessage() error {
	for {
		done, err := ss.receiveOnePCEPMessage()
		if err != nil {
			ss.terminateOnReceiveError(err)

			return err
		}

		if done {
			return nil
		}
	}
}

// RFC 5440 §6.8 and Appendix A (UP state) require Close for DeadTimer
// expiry and malformed messages. Other failures leave the connection unusable.
func (ss *Session) terminateOnReceiveError(err error) {
	var reason pcep.CloseReason

	switch {
	case isDeadlineExceeded(err):
		reason = pcep.CloseReasonDeadTimerExpired
	case errors.Is(err, errMalformedMessage):
		reason = pcep.CloseReasonMalformedPCEPMessage
	default:
		return
	}

	if closeErr := ss.Terminate(reason); closeErr != nil {
		ss.logger.Debug("ERROR! Send Close Message", logger.Error(closeErr))
	}
}

func (ss *Session) receiveOnePCEPMessage() (done bool, err error) {
	deadline := ss.messageDeadline()

	commonHeader, err := ss.readCommonHeader(deadline)
	if err != nil {
		return false, err
	}

	ss.countReceived(commonHeader.MessageType)

	switch commonHeader.MessageType {
	case pcep.MessageTypeKeepalive:
		ss.logger.Debug("Received Keepalive")
	case pcep.MessageTypeReport:
		if err := ss.handlePCRpt(commonHeader.MessageLength, deadline); err != nil {
			return false, err
		}
	case pcep.MessageTypeError:
		if err := ss.receivePCErr(commonHeader.MessageLength, deadline); err != nil {
			return false, err
		}
	case pcep.MessageTypeClose:
		return true, ss.receiveClose(commonHeader.MessageLength, deadline)
	case pcep.MessageTypeOpen:
		if err := ss.handleUnexpectedOpen(commonHeader.MessageLength, deadline); err != nil {
			return false, err
		}
	case pcep.MessageTypeNotification:
		if _, err := ss.readMessageBody(commonHeader.MessageLength, deadline); err != nil {
			return false, err
		}

		ss.logger.Debug("Received Notification")
	default:
		if err := ss.handleUnsupportedMessage(commonHeader, deadline); err != nil {
			return false, err
		}
	}

	return false, nil
}

// countReceived updates the RFC 9826 receive counter for a message type.
func (ss *Session) countReceived(mt pcep.MessageType) {
	switch mt {
	case pcep.MessageTypeOpen:
		ss.stats.inc(&ss.stats.openRcvd)
	case pcep.MessageTypeKeepalive:
		ss.stats.inc(&ss.stats.keepaliveRcvd)
	case pcep.MessageTypeReport:
		ss.stats.inc(&ss.stats.rptRcvd)
	case pcep.MessageTypeError:
		ss.stats.inc(&ss.stats.pcerrRcvd)
	case pcep.MessageTypeNotification:
		ss.stats.inc(&ss.stats.pcntfRcvd)
	case pcep.MessageTypeClose:
		ss.stats.inc(&ss.stats.closeRcvd)
	case pcep.MessageTypePcreq:
		ss.stats.inc(&ss.stats.pcreqRcvd)
	case pcep.MessageTypePcrep:
		ss.stats.inc(&ss.stats.pcrepRcvd)
	default:
		ss.stats.inc(&ss.stats.unknownRcvd)
	}
}

func (ss *Session) receivePCErr(messageLength uint16, deadline time.Time) error {
	bytePCErrMessageBody, err := ss.readMessageBody(messageLength, deadline)
	if err != nil {
		return err
	}

	pcerrMessage := &pcep.PCErrMessage{}
	if err := pcerrMessage.DecodeFromBytes(bytePCErrMessageBody); err != nil {
		return ss.malformed(err)
	}

	ss.handlePCErr(pcerrMessage)

	return nil
}

func (ss *Session) receiveClose(messageLength uint16, deadline time.Time) error {
	byteCloseMessageBody, err := ss.readMessageBody(messageLength, deadline)
	if err != nil {
		return err
	}

	closeMessage := &pcep.CloseMessage{}
	if err := closeMessage.DecodeFromBytes(byteCloseMessageBody); err != nil {
		return ss.malformed(err)
	}

	// RFC 5440 §6.8: no further messages may be sent after receiving Close.
	ss.abort()

	ss.logger.Debug("Received Close",
		logger.String("reason", closeMessage.CloseObject.Reason.String()),
		logger.String("detail", "See https://www.iana.org/assignments/pcep/pcep.xhtml#close-object-reason-field"))

	return nil
}

// handleUnexpectedOpen rejects Open received in the Up state, which is not
// defined as an event by RFC 5440 Appendix A.
func (ss *Session) handleUnexpectedOpen(messageLength uint16, deadline time.Time) error {
	if _, err := ss.readMessageBody(messageLength, deadline); err != nil {
		return err
	}

	ss.logger.Debug("Received Open message while session is already Up")
	ss.sendPCErrBestEffort(pcepErrorValueInvalidOpenMessage)

	return nil
}

func (ss *Session) handleUnsupportedMessage(commonHeader *pcep.CommonHeader, deadline time.Time) error {
	if _, err := ss.readMessageBody(commonHeader.MessageLength, deadline); err != nil {
		return err
	}

	ss.logger.Debug("Received unsupported MessageType",
		logger.String("MessageType", commonHeader.MessageType.String()))

	if err := ss.SendPCErr(pcepErrorTypeCapabilityNotSupported, pcepErrorValueUnassigned); err != nil {
		ss.logger.Debug("ERROR! Send PCErr Message", logger.Error(err))
	}

	if ss.recordUnknownMessage() {
		if err := ss.Terminate(pcep.CloseReasonTooManyUnrecognizedPCEPMessages); err != nil {
			ss.logger.Debug("ERROR! Send Close Message", logger.Error(err))
		}

		return fmt.Errorf("too many unrecognized PCEP messages received within %s", ss.unknownMsgWindow)
	}

	return nil
}

func (ss *Session) readCommonHeader(deadline time.Time) (*pcep.CommonHeader, error) {
	commonHeaderBytes := make([]uint8, pcep.CommonHeaderLength)
	if err := ss.readFullWithDeadline(commonHeaderBytes, deadline); err != nil {
		return nil, err
	}

	commonHeader := &pcep.CommonHeader{}
	if err := commonHeader.DecodeFromBytes(commonHeaderBytes); err != nil {
		return nil, ss.malformed(err)
	}

	return commonHeader, nil
}

func (ss *Session) readMessageBody(messageLength uint16, deadline time.Time) ([]uint8, error) {
	body := make([]uint8, messageLength-pcep.CommonHeaderLength)
	if err := ss.readFullWithDeadline(body, deadline); err != nil {
		return nil, err
	}

	return body, nil
}

// recordUnknownMessage records an unrecognized message and reports whether
// the rate limit has been exceeded within unknownMsgWindow.
func (ss *Session) recordUnknownMessage() bool {
	ss.unknownMsgMu.Lock()
	defer ss.unknownMsgMu.Unlock()

	now := time.Now()
	cutoff := now.Add(-ss.unknownMsgWindow)
	ss.unknownMsgTimes = slices.DeleteFunc(ss.unknownMsgTimes, func(t time.Time) bool {
		return !t.After(cutoff)
	})
	ss.unknownMsgTimes = append(ss.unknownMsgTimes, now)

	return int64(len(ss.unknownMsgTimes)) > int64(ss.maxUnknownMsgs)
}

func (ss *Session) handlePCErr(pcerrMessage *pcep.PCErrMessage) {
	srpIDs := pcerrMessage.SRPIDs()
	for _, errObj := range pcerrMessage.Errors {
		ss.logger.Debug("Received PCErr",
			logger.Uint8("error-Type", errObj.ErrorType),
			logger.Uint8("error-value", errObj.ErrorValue),
			logger.Uint32s("srp-ids", srpIDs),
			logger.String("detail", "See https://www.iana.org/assignments/pcep/pcep.xhtml#pcep-error-object"))
	}

	for _, srpID := range srpIDs {
		ss.forgetSRPolicyIntent(srpID)
	}
}

func (ss *Session) handlePCRpt(length uint16, deadline time.Time) error {
	ss.logger.Debug("Received PCRpt Message")

	messageBodyBytes, err := ss.readMessageBody(length, deadline)
	if err != nil {
		return err
	}

	message := pcep.NewPCRptMessage()
	if err := message.DecodeFromBytes(messageBodyBytes); err != nil {
		return ss.malformed(err)
	}

	for _, sr := range message.StateReports {
		if err := ss.rejectSRPolicyAssociationWithoutCapability(sr); err != nil {
			return err
		}

		if err := ss.handleStateReport(sr, message); err != nil {
			ss.logger.Warn("Failed to handle state report",
				logger.Uint32("plspID", sr.LSPObject.PlspID), logger.Error(err))
		}
	}

	return nil
}

func (ss *Session) handleStateReport(sr *pcep.StateReport, message *pcep.PCRptMessage) error {
	ss.reportMu.Lock()
	defer ss.reportMu.Unlock()

	if err := ss.rejectUnsupportedAssocTypes(sr.AssociationObjects); err != nil {
		return err
	}

	if err := ss.validateSRPolicyAssociation(sr); err != nil {
		return err
	}

	if sr.LSPObject.SFlag {
		return ss.handleSynchronization(sr, message)
	}

	switch {
	case sr.LSPObject.PlspID == 0:
		ss.handleFinishSynchronization()
		return nil
	case sr.SrpObject.SrpID != 0:
		return ss.handleStatefulPCERequest(sr)
	default:
		return ss.handleSRPolicyWithPLSPID(sr)
	}
}

// RFC 9862 §5.1 requires an exchanged SRPOLICY-CAPABILITY TLV.
// Pre-RFC 9862 PCCs that advertise the association type in
// ASSOC-TYPE-LIST are tolerated. Vendor-specific association types are
// not subject to this check.
func (ss *Session) rejectSRPolicyAssociationWithoutCapability(sr *pcep.StateReport) error {
	hasSRPA := slices.ContainsFunc(sr.AssociationObjects, func(assoc *pcep.AssociationObject) bool {
		return assoc != nil && assoc.AssocType == pcep.AssocTypeSRPolicyAssociation
	})

	localCaps, peerCaps := ss.AdvertisedCapabilities(), ss.ReceivedCapabilities()
	if !hasSRPA || pcep.SRPolicyCapabilityExchanged(localCaps, peerCaps) {
		return nil
	}

	if pcep.SRPolicyAssociationTypeExchanged(localCaps, peerCaps) {
		ss.logger.Debug("Accepting SR Policy Association from a PCC that lists it in ASSOC-TYPE-LIST but omits SRPOLICY-CAPABILITY",
			logger.Uint32("plspID", sr.LSPObject.PlspID))

		return nil
	}

	ss.logger.Warn("Received SR Policy Association without an exchanged SRPOLICY-CAPABILITY TLV; closing the session",
		logger.Uint32("plspID", sr.LSPObject.PlspID))

	if err := ss.SendPCErr(pcepErrorTypeInvalidObject, pcepErrorValueMissingSRPolicyCapability); err != nil {
		ss.logger.Debug("ERROR! Send PCErr Message", logger.Error(err))
	}

	if err := ss.Terminate(pcep.CloseReasonNoExplanationProvided); err != nil {
		ss.logger.Debug("ERROR! Send Close Message", logger.Error(err))
	}

	return fmt.Errorf("received SR Policy Association for PlspID %d without an exchanged SRPOLICY-CAPABILITY TLV (RFC 9862 §5.1)",
		sr.LSPObject.PlspID)
}

func (ss *Session) rejectUnsupportedAssocTypes(assocs []*pcep.AssociationObject) error {
	for _, assoc := range assocs {
		if assoc == nil || slices.Contains(acceptedAssocTypes, assoc.AssocType) {
			continue
		}

		ss.logger.Warn("Received unsupported ASSOCIATION type",
			logger.String("assocType", assoc.AssocType.StringWithReference()))

		if err := ss.SendPCErr(pcepErrorTypeAssociationError, pcepErrorValueAssociationTypeNotSupported); err != nil {
			return fmt.Errorf("failed to send PCErr for unsupported ASSOCIATION type: %w", err)
		}
	}

	return nil
}

// srPolicyAssociation returns the RFC 9862 SR Policy Association if present.
// Otherwise, it returns the first accepted vendor-specific association.
func srPolicyAssociation(sr *pcep.StateReport) *pcep.AssociationObject {
	for _, assoc := range sr.AssociationObjects {
		if assoc != nil && assoc.AssocType == pcep.AssocTypeSRPolicyAssociation {
			return assoc
		}
	}

	for _, assoc := range sr.AssociationObjects {
		if assoc != nil && slices.Contains(acceptedAssocTypes, assoc.AssocType) {
			return assoc
		}
	}

	return nil
}

func (ss *Session) handleSynchronization(sr *pcep.StateReport, message *pcep.PCRptMessage) error {
	ss.setSyncState(SyncStateOngoing)
	ss.logger.Debug("Synchronize SR Policy information", logger.Any("Message", message))

	if !isDelegatedSRPolicyWithoutPath(sr) {
		ss.dropPendingRecompute(sr)
		return ss.handleReportedSRPolicy(sr)
	}

	if err := ss.RegisterSRPolicy(sr); err != nil {
		return err
	}

	// RFC 8231 §5.6 delays PCUpd until synchronization is complete.
	ss.deferRecompute(sr)

	return nil
}

func (ss *Session) handleFinishSynchronization() {
	ss.logger.Debug("Finish PCRpt state synchronization")
	ss.setSynced()
	ss.recomputePendingLocked()
}

// IsSynced reports whether the session has finished PCRpt state synchronization.
func (ss *Session) IsSynced() bool {
	return ss.SyncState() == SyncStateFinished
}

func (ss *Session) setSynced() {
	ss.stateMu.Lock()
	defer ss.stateMu.Unlock()

	ss.syncState = SyncStateFinished
}

// State returns the PCEP session state defined by RFC 5440 Appendix A.
func (ss *Session) State() SessionState {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return ss.state
}

func (ss *Session) setState(state SessionState) {
	ss.stateMu.Lock()
	defer ss.stateMu.Unlock()

	ss.state = state
	if state == SessionStateUp && ss.establishedAt.IsZero() {
		ss.establishedAt = time.Now()
	}
}

// CreatedAt returns when the TCP connection was accepted.
func (ss *Session) CreatedAt() time.Time {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return ss.createdAt
}

// EstablishedAt returns when the session reached the Up state.
// It returns the zero time if the session is not established.
func (ss *Session) EstablishedAt() time.Time {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return ss.establishedAt
}

// Initiator returns which side started the TCP connection.
func (ss *Session) Initiator() SessionInitiator {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return ss.initiator
}

// SyncState returns the RFC 8231 LSP-DB synchronization state.
func (ss *Session) SyncState() SyncState {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return ss.syncState
}

func (ss *Session) setSyncState(state SyncState) {
	ss.stateMu.Lock()
	defer ss.stateMu.Unlock()

	if ss.syncState == SyncStateFinished {
		return
	}

	ss.syncState = state
}

// Stats returns a snapshot of the session's RFC 9826 message counters.
func (ss *Session) Stats() SessionStats {
	return ss.stats.snapshot()
}

// Up reports whether the PCEP session is up.
func (ss *Session) Up() bool {
	return ss.State() == SessionStateUp
}

// PccType returns the PCC implementation type detected from the Open handshake.
func (ss *Session) PccType() pcep.PccType {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return ss.pccType
}

// LocalOpen returns the session characteristics Pola advertised.
func (ss *Session) LocalOpen() (OpenParams, bool) {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	if ss.localOpen == nil {
		return OpenParams{}, false
	}

	return *ss.localOpen, true
}

// srPolicyEncoding returns the SR Policy encoding used on this session.
// RFC 9862 §4 requires the SR Policy Association for every SR Policy LSP
// when SRPOLICY-CAPABILITY is negotiated, overriding legacy vendor encodings.
func (ss *Session) srPolicyEncoding() pcep.PccType {
	if pcep.SRPolicyAssociationNegotiated(ss.AdvertisedCapabilities(), ss.ReceivedCapabilities()) {
		return pcep.RFCCompliant
	}

	return ss.PccType()
}

// PccOpen returns the session characteristics the PCC advertised.
func (ss *Session) PccOpen() (OpenParams, bool) {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	if ss.pccOpen == nil {
		return OpenParams{}, false
	}

	return *ss.pccOpen, true
}

func (ss *Session) keepaliveInterval() uint8 {
	localOpen, ok := ss.LocalOpen()
	if !ok {
		return 0
	}

	return effectiveKeepalive(localOpen.Keepalive, localOpen.DeadTimer)
}

// effectiveKeepalive returns the Keepalive interval Pola uses, limited by
// Pola's advertised DeadTimer.
func effectiveKeepalive(localKeepalive, localDeadTimer uint8) uint8 {
	if localKeepalive == 0 || localDeadTimer == 0 {
		return localKeepalive
	}

	limit := localDeadTimer / localDeadTimerKeepaliveDivisor
	if limit == 0 {
		// RFC 5440 §4.2.2: the minimum Keepalive timer value is 1 second.
		limit = 1
	}

	return min(localKeepalive, limit)
}

// sessionSnapshot is a consistent view of session state.
type sessionSnapshot struct {
	state                   SessionState
	pccType                 pcep.PccType
	localOpen               *OpenParams
	pccOpen                 *OpenParams
	initiator               SessionInitiator
	syncState               SyncState
	createdAt               time.Time
	establishedAt           time.Time
	advertisedCapabilities  []pcep.CapabilityInterface
	receivedPccCapabilities []pcep.CapabilityInterface
}

func (ss *Session) snapshot() sessionSnapshot {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return sessionSnapshot{
		state:                   ss.state,
		pccType:                 ss.pccType,
		localOpen:               ss.localOpen,
		pccOpen:                 ss.pccOpen,
		initiator:               ss.initiator,
		syncState:               ss.syncState,
		createdAt:               ss.createdAt,
		establishedAt:           ss.establishedAt,
		advertisedCapabilities:  slices.Clone(ss.advertisedCapabilities),
		receivedPccCapabilities: slices.Clone(ss.receivedPccCapabilities),
	}
}

// keepaliveInterval returns Pola's effective Keepalive interval.
func (snap sessionSnapshot) keepaliveInterval() uint8 {
	if snap.localOpen == nil {
		return 0
	}

	return effectiveKeepalive(snap.localOpen.Keepalive, snap.localOpen.DeadTimer)
}

// readDeadline returns the deadline derived from the peer's DeadTimer.
func (snap sessionSnapshot) readDeadline() time.Duration {
	if snap.pccOpen == nil || snap.pccOpen.Keepalive == 0 || snap.pccOpen.DeadTimer == 0 {
		return 0
	}

	return time.Duration(snap.pccOpen.DeadTimer) * time.Second
}

// ReceivedCapabilities returns a snapshot of the capabilities advertised by the PCC.
func (ss *Session) ReceivedCapabilities() []pcep.CapabilityInterface {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return slices.Clone(ss.receivedPccCapabilities)
}

// AdvertisedCapabilities returns a snapshot of the capabilities Pola advertises to the PCC.
func (ss *Session) AdvertisedCapabilities() []pcep.CapabilityInterface {
	ss.stateMu.RLock()
	defer ss.stateMu.RUnlock()

	return slices.Clone(ss.advertisedCapabilities)
}

// Response to request from PCE (SrpID != 0).
func (ss *Session) handleStatefulPCERequest(sr *pcep.StateReport) error {
	ss.logger.Debug("Finish Stateful PCE request", logger.Uint32("srpID", sr.SrpObject.SrpID))

	if sr.LSPObject.RFlag {
		ss.DeleteSRPolicy(sr)
	} else if err := ss.RegisterSRPolicy(sr); err != nil {
		ss.logger.Error("Failed to register SR Policy for Stateful PCE request", logger.Error(err), logger.Uint32("plspID", sr.LSPObject.PlspID))
		return err
	}

	// The acknowledged attributes supersede any report queued for recomputation.
	ss.dropPendingRecompute(sr)

	return nil
}

func (ss *Session) currentTED() (ted *table.LsTED, ready bool) {
	if ss.tedSource != nil {
		return ss.tedSource()
	}

	return ss.ted, ss.ted != nil
}

func (ss *Session) deferRecompute(sr *pcep.StateReport) {
	if ss.isStalePolicyReport(sr) {
		return
	}

	ss.pendingMu.Lock()
	defer ss.pendingMu.Unlock()

	if ss.pendingRecompute == nil {
		ss.pendingRecompute = make(map[uint32]*pcep.StateReport)
	}

	plspID := sr.LSPObject.PlspID
	if prev, ok := ss.pendingRecompute[plspID]; !ok || prev.LSPObject.LSPID <= sr.LSPObject.LSPID {
		ss.pendingRecompute[plspID] = sr
	}
}

func (ss *Session) isStalePolicyReport(sr *pcep.StateReport) bool {
	ss.srPoliciesMu.RLock()
	defer ss.srPoliciesMu.RUnlock()

	p, ok := ss.searchSRPolicyLocked(sr.LSPObject.PlspID)

	return ok && p.LSPID > sr.LSPObject.LSPID
}

// dropPendingRecompute preserves pending work when sr is older than the registered policy.
func (ss *Session) dropPendingRecompute(sr *pcep.StateReport) {
	if ss.isStalePolicyReport(sr) {
		return
	}

	ss.pendingMu.Lock()
	defer ss.pendingMu.Unlock()

	delete(ss.pendingRecompute, sr.LSPObject.PlspID)
}

func (ss *Session) hasPendingSyncDelegation(plspID uint32) bool {
	ss.pendingMu.Lock()
	defer ss.pendingMu.Unlock()

	sr := ss.pendingRecompute[plspID]

	return sr != nil && sr.LSPObject.SFlag
}

func (ss *Session) takePendingRecompute() []*pcep.StateReport {
	ss.pendingMu.Lock()
	defer ss.pendingMu.Unlock()

	reports := make([]*pcep.StateReport, 0, len(ss.pendingRecompute))
	for _, sr := range ss.pendingRecompute {
		reports = append(reports, sr)
	}

	ss.pendingRecompute = nil

	slices.SortFunc(reports, func(a, b *pcep.StateReport) int {
		return cmp.Compare(a.LSPObject.PlspID, b.LSPObject.PlspID)
	})

	return reports
}

func (ss *Session) recomputePending() {
	ss.reportMu.Lock()
	defer ss.reportMu.Unlock()

	ss.recomputePendingLocked()
}

// recomputePendingLocked requires reportMu to be held.
func (ss *Session) recomputePendingLocked() {
	if _, ready := ss.currentTED(); !ready || ss.SyncState() == SyncStateOngoing {
		return
	}

	for _, sr := range ss.takePendingRecompute() {
		plspID := sr.LSPObject.PlspID

		// Do not overwrite an explicit path acknowledged after the report was queued.
		if ss.hasExplicitPath(plspID) {
			continue
		}

		ss.logger.Debug("Recompute deferred SR Policy", logger.Uint32("plspID", plspID))

		if err := ss.handleSRPolicyWithPLSPID(sr); err != nil {
			ss.logger.Warn("Failed to recompute deferred SR Policy",
				logger.Uint32("plspID", plspID), logger.Error(err))
		}
	}
}

func (ss *Session) handleSRPolicyWithPLSPID(sr *pcep.StateReport) error {
	ss.logger.Debug("Received SR Policy", logger.Uint32("plspID", sr.LSPObject.PlspID))

	if !sr.LSPObject.DFlag && ss.hasPendingSyncDelegation(sr.LSPObject.PlspID) {
		ss.dropPendingRecompute(sr)
		return ss.handleReportedSRPolicy(sr)
	}

	// Ignore early PCRpt recomputation to preserve the requested path.
	// Match by symbolic name because the report has no SRP-ID.
	if !sr.LSPObject.RFlag && ss.initiationPending(sr.LSPObject.Name) {
		ss.logger.Debug("Report precedes the response to PCInitiate, not recomputing",
			logger.Uint32("plspID", sr.LSPObject.PlspID), logger.String("name", sr.LSPObject.Name))

		if err := ss.handleReportedSRPolicy(sr); err != nil {
			ss.logger.Debug("Report not registered before the PCInitiate response", logger.Error(err))
		}

		return nil
	}

	ted, ready := ss.currentTED()

	// Skip path computation for removed SR Policies, disabled TED, or explicit paths.
	if sr.LSPObject.RFlag || ted == nil || ss.hasExplicitPath(sr.LSPObject.PlspID) {
		ss.dropPendingRecompute(sr)
		return ss.handleReportedSRPolicy(sr)
	}

	// Defer path computation until the TED is synchronized.
	if !ready {
		ss.logger.Debug("TED not synchronized yet, deferring path computation", logger.Uint32("plspID", sr.LSPObject.PlspID))
		ss.deferRecompute(sr)

		return ss.handleReportedSRPolicy(sr)
	}

	ss.dropPendingRecompute(sr)

	computedSegmentList, err := ss.computePathFromTED(sr, ted)
	if err != nil {
		ss.logger.Error("Failed to compute path from TED", logger.Error(err))
		return err
	}

	eroObject, err := createEroFromSegmentList(computedSegmentList)
	if err != nil {
		ss.logger.Error("Failed to create ERO from computed segment list", logger.Error(err))
		return err
	}

	reportedEro := sr.EroObject
	sr.EroObject = eroObject

	policy, err := ss.policyToUpdate(sr)
	if err != nil {
		ss.logger.Error("Failed to build SR Policy for PC update", logger.Error(err), logger.Uint32("plspID", sr.LSPObject.PlspID))
		return err
	}

	// Do not store the computed path until PCUpd succeeds.
	if err := ss.SendPCUpdate(policy); err != nil {
		ss.logger.Error("Failed to send PC update", logger.Uint32("plspID", sr.LSPObject.PlspID), logger.Error(err))

		sr.EroObject = reportedEro
		if regErr := ss.RegisterSRPolicy(sr); regErr != nil {
			ss.logger.Debug("Reported SR Policy not registered", logger.Uint32("plspID", sr.LSPObject.PlspID), logger.Error(regErr))
		}

		return err
	}

	return ss.RegisterSRPolicy(sr)
}

func (ss *Session) policyToUpdate(sr *pcep.StateReport) (table.SRPolicy, error) {
	segmentList, err := validateSegmentList(sr)
	if err != nil {
		return table.SRPolicy{}, err
	}

	_, preference := ss.resolveColorPreference(sr)

	ss.srPoliciesMu.RLock()
	stored, found := ss.searchSRPolicyLocked(sr.LSPObject.PlspID)

	var policy table.SRPolicy
	if found {
		policy = *stored
	}

	ss.srPoliciesMu.RUnlock()

	if !found {
		src, dst, err := reportEndpoints(sr)
		if err != nil {
			return table.SRPolicy{}, err
		}

		policy = table.SRPolicy{PlspID: sr.LSPObject.PlspID, Headend: src, Endpoint: dst}
	}

	policy.Name = sr.LSPObject.Name
	policy.SegmentList = segmentList
	policy.CandidatePath.Preference = preference

	return policy, nil
}

// Register (or delete) an SR Policy exactly as reported by the PCC.
func (ss *Session) handleReportedSRPolicy(sr *pcep.StateReport) error {
	if sr.LSPObject.RFlag {
		ss.DeleteSRPolicy(sr)
	} else if err := ss.RegisterSRPolicy(sr); err != nil {
		ss.logger.Error("Failed to register reported SR Policy", logger.Error(err), logger.Uint32("plspID", sr.LSPObject.PlspID))
		return err
	}

	return nil
}

func (ss *Session) computePathFromTED(sr *pcep.StateReport, ted *table.LsTED) ([]table.Segment, error) {
	if ted == nil {
		return nil, errors.New("TED not available")
	}

	srcRouterID, dstRouterID, err := ss.extractSrcDstRouterIDs(sr, ted)
	if err != nil {
		return nil, fmt.Errorf("failed to extract router IDs: %w", err)
	}

	plane, err := ss.planeFromReport(sr)
	if err != nil {
		return nil, fmt.Errorf("resolve underlay plane: %w", err)
	}

	metricType := table.UnspecifiedMetric

	var waypoints []table.Waypoint

	if cp, ok := ss.storedCandidatePath(sr.LSPObject.PlspID); ok && cp.Dynamic != nil {
		waypoints = cp.Dynamic.Waypoints
	}

	// Flex-Algo uses the metric defined by the FAD. Only default SPF
	// takes the metric from the report or stored candidate path.
	if !plane.Algorithm.IsFlexAlgo() {
		metricType = ss.selectMetricType(sr)

		if cp, ok := ss.storedCandidatePath(sr.LSPObject.PlspID); ok && cp.Dynamic != nil &&
			cp.Dynamic.Metric != table.UnspecifiedMetric && cp.Dynamic.Metric.IsValid() {
			metricType = cp.Dynamic.Metric
		}
	}

	ss.logger.Debug("Computed CSPF parameters",
		logger.String("srcRouterID", srcRouterID),
		logger.String("dstRouterID", dstRouterID),
		logger.String("metricType", metricType.String()),
		logger.String("family", plane.Family.String()),
		logger.String("dataPlane", plane.DataPlane.String()),
		logger.String("algorithm", plane.Algorithm.String()))

	segmentList, err := cspf.Compute(ted, cspf.Request{
		Src: srcRouterID, Dst: dstRouterID, Waypoints: waypoints, Plane: plane, Metric: metricType,
	})
	if err != nil {
		return nil, fmt.Errorf("CSPF computation failed: %w", err)
	}

	return segmentList, nil
}

// planeFromReport prefers the policy's underlay plane because endpoint
// and underlay families are independent.
func (ss *Session) planeFromReport(sr *pcep.StateReport) (table.Plane, error) {
	if plane, ok := ss.dynamicPlane(sr.LSPObject.PlspID); ok {
		return plane, nil
	}

	family := table.FamilyOfAddr(sr.LSPObject.SrcAddr)
	if family == table.AFUnspecified || family != table.FamilyOfAddr(sr.LSPObject.DstAddr) {
		return table.Plane{}, errors.New("LSP source and destination addresses must be valid and share an address family")
	}

	dataPlane, err := ss.dataPlaneFromPeerCapabilities(family)
	if err != nil {
		return table.Plane{}, err
	}

	return table.Plane{Family: family, DataPlane: dataPlane}, nil
}

func (ss *Session) dynamicPlane(plspID uint32) (table.Plane, bool) {
	cp, ok := ss.storedCandidatePath(plspID)
	if !ok || cp.Dynamic == nil {
		return table.Plane{}, false
	}

	plane := cp.Dynamic.Plane

	return plane, plane.Validate() == nil
}

func (ss *Session) hasExplicitPath(plspID uint32) bool {
	cp, ok := ss.storedCandidatePath(plspID)
	return ok && cp.Explicit != nil
}

func (ss *Session) storedCandidatePath(plspID uint32) (table.CandidatePath, bool) {
	ss.srPoliciesMu.RLock()
	defer ss.srPoliciesMu.RUnlock()

	p, ok := ss.searchSRPolicyLocked(plspID)
	if !ok {
		return table.CandidatePath{}, false
	}

	return p.CandidatePath, true
}

func (ss *Session) dataPlaneFromPeerCapabilities(af table.AddressFamily) (table.DataPlane, error) {
	caps := ss.ReceivedCapabilities()

	srv6 := af == table.AFIPv6 && peerSupportsPST(caps, pcep.PathSetupTypeSRv6TE)
	srmpls := peerSupportsPST(caps, pcep.PathSetupTypeSRTE)

	switch {
	case srv6 && !srmpls:
		return table.DPSRv6, nil
	case srmpls && !srv6:
		return table.DPSRMPLS, nil
	case srv6 && srmpls:
		return table.DPUnspecified, errors.New("PCC advertises both SR-MPLS and SRv6 path setup types; the data plane is ambiguous")
	default:
		return table.DPUnspecified, errors.New("PCC does not advertise a Segment Routing path setup type")
	}
}

func (ss *Session) extractSrcDstRouterIDs(sr *pcep.StateReport, ted *table.LsTED) (srcRouterID, dstRouterID string, err error) {
	var srcAddr, dstAddr netip.Addr

	if sr.LSPObject.SrcAddr.IsValid() {
		srcAddr = sr.LSPObject.SrcAddr
	}

	if sr.LSPObject.DstAddr.IsValid() {
		dstAddr = sr.LSPObject.DstAddr
	}

	if !srcAddr.IsValid() || !dstAddr.IsValid() {
		return "", "", errors.New("could not extract valid source and destination addresses")
	}

	routerIDIndex := ted.RouterIDIndex()
	addrIndex := ted.AddressRouterIDIndex()

	srcRouterID, err = ss.findRouterIDFromAddress(routerIDIndex, addrIndex, srcAddr)
	if err != nil {
		return "", "", fmt.Errorf("cannot find source router ID for %s: %w", srcAddr, err)
	}

	dstRouterID, err = ss.findRouterIDFromAddress(routerIDIndex, addrIndex, dstAddr)
	if err != nil {
		return "", "", fmt.Errorf("cannot find destination router ID for %s: %w", dstAddr, err)
	}

	return srcRouterID, dstRouterID, nil
}

// RouterIDIndex is authoritative; AddressRouterIDIndex is a fallback for
// non-loopback addresses and uses "" for ambiguous advertisements.
func (ss *Session) findRouterIDFromAddress(routerIDIndex, addrIndex map[netip.Addr]string, addr netip.Addr) (string, error) {
	if routerID, ok := routerIDIndex[addr]; ok {
		return routerID, nil
	}

	if routerID, ok := addrIndex[addr]; ok && routerID != "" {
		return routerID, nil
	}

	return "", fmt.Errorf("address %s not found in TED", addr)
}

// selectMetricType maps the PCEP METRIC object's T field to the internal MetricType.
// T=1, 2, and 3 correspond to IGP metric, TE metric, and hop count, respectively.
func (ss *Session) selectMetricType(sr *pcep.StateReport) table.MetricType {
	if len(sr.MetricObjects) > 0 {
		switch sr.MetricObjects[0].MetricType {
		case 1:
			return table.IGPMetric
		case 2:
			return table.TEMetric
		case 3:
			return table.HopcountMetric
		default:
			ss.logger.Warn("unsupported METRIC type, falling back to TE", logger.Int("metricType", int(sr.MetricObjects[0].MetricType)))
			return table.TEMetric
		}
	}

	// Only Juniper legacy PCCs default to IGP metric; Cisco legacy and
	// RFC-compliant PCCs both default to TE metric.
	if ss.pccType == pcep.JuniperLegacy {
		return table.IGPMetric
	}

	return table.TEMetric
}

func createEroFromSegmentList(segmentList []table.Segment) (*pcep.EroObject, error) {
	eroObject := &pcep.EroObject{
		ObjectType:    pcep.ObjectTypeEROExplicitRoute,
		EroSubobjects: make([]pcep.EroSubobject, 0),
	}

	for _, segment := range segmentList {
		switch seg := segment.(type) {
		case table.SegmentSRMPLS:
			subobj, err := pcep.NewSREroSubobject(seg)
			if err != nil {
				return nil, fmt.Errorf("failed to build SR-MPLS ERO subobject: %w", err)
			}

			eroObject.EroSubobjects = append(eroObject.EroSubobjects, subobj)
		case table.SegmentSRv6:
			subobj, err := pcep.NewSRv6EroSubobject(seg)
			if err != nil {
				return nil, fmt.Errorf("failed to build SRv6 ERO subobject: %w", err)
			}

			eroObject.EroSubobjects = append(eroObject.EroSubobjects, subobj)
		}
	}

	return eroObject, nil
}

type sidDepthCapability interface {
	MaxSIDs() (maxSIDs uint8, ok bool)
}

// firstSIDDepthCapability returns the first matching capability.
// Later capabilities are ignored per RFC 8664 §5.1 and RFC 9603 §5.1.
func firstSIDDepthCapability(caps []pcep.CapabilityInterface, pst pcep.Pst) sidDepthCapability {
	for _, capability := range caps {
		switch c := capability.(type) {
		case *pcep.SRPCECapability:
			if pst == pcep.PathSetupTypeSRTE {
				return c
			}
		case *pcep.SRv6PCECapability:
			if pst == pcep.PathSetupTypeSRv6TE {
				return c
			}
		}
	}

	return nil
}

// firstPathSetupTypeCapability returns the first PATH-SETUP-TYPE-CAPABILITY.
// Later instances are ignored per RFC 8408 §3.
func firstPathSetupTypeCapability(caps []pcep.CapabilityInterface) *pcep.PathSetupTypeCapability {
	for _, capability := range caps {
		if pstCap, ok := capability.(*pcep.PathSetupTypeCapability); ok {
			return pstCap
		}
	}

	return nil
}

// peerSupportsPST reports whether the peer supports the given path setup type.
// Legacy SR-CAPABILITY-TLV provides the fallback behavior (RFC 8408 §3, RFC 8664 Appendix A).
func peerSupportsPST(caps []pcep.CapabilityInterface, pst pcep.Pst) bool {
	if pstCap := firstPathSetupTypeCapability(caps); pstCap != nil {
		return pstCap.HasPathSetupType(pst)
	}

	if firstSIDDepthCapability(caps, pcep.PathSetupTypeSRTE) != nil {
		return pst == pcep.PathSetupTypeRSVPTE || pst == pcep.PathSetupTypeSRTE
	}

	return pst == pcep.PathSetupTypeRSVPTE
}

// peerMaxSIDs returns the advertised SID depth for the given path setup type.
// The top-level capability is a legacy fallback for SRTE (RFC 8664 Appendix A).
func peerMaxSIDs(caps []pcep.CapabilityInterface, pst pcep.Pst) (maxSIDs uint8, ok bool) {
	if pstCap := firstPathSetupTypeCapability(caps); pstCap != nil {
		if !pstCap.HasPathSetupType(pst) {
			return 0, false
		}

		if sub := firstSIDDepthCapability(pstCap.SubCapabilities(), pst); sub != nil {
			return sub.MaxSIDs()
		}

		return 0, false
	}

	if topLevel := firstSIDDepthCapability(caps, pst); topLevel != nil {
		return topLevel.MaxSIDs()
	}

	return 0, false
}

// peerSupportsNAI reports whether the peer supports NAI resolution for pst.
func peerSupportsNAI(caps []pcep.CapabilityInterface, pst pcep.Pst) bool {
	var depthCap sidDepthCapability

	if pstCap := firstPathSetupTypeCapability(caps); pstCap != nil {
		depthCap = firstSIDDepthCapability(pstCap.SubCapabilities(), pst)
	} else {
		depthCap = firstSIDDepthCapability(caps, pst)
	}

	switch c := depthCap.(type) {
	case *pcep.SRPCECapability:
		return c.IsNAISupported
	case *pcep.SRv6PCECapability:
		return c.IsNAISupported
	}

	return false
}

func hasSIDAbsentSegment(segmentList []table.Segment) bool {
	for _, seg := range segmentList {
		switch s := seg.(type) {
		case table.SegmentSRMPLS:
			if s.SidAbsent {
				return true
			}
		case table.SegmentSRv6:
			if s.SidAbsent {
				return true
			}
		}
	}

	return false
}

func (ss *Session) validatePathSetupTypeForPeer(segmentList []table.Segment) error {
	pst, ok := pcep.PathSetupTypeForSegments(segmentList)
	if !ok {
		// An empty or unknown segment list is caught when the message is built.
		return nil
	}

	if !peerSupportsPST(ss.ReceivedCapabilities(), pst) {
		return fmt.Errorf("the PCC did not advertise the path setup type this segment list requires: %s", pst)
	}

	return nil
}

// Juniper legacy SR Policy encoding supports only IPv4 endpoints, even on IPv6 PCEP sessions (RFC 8697).
func (ss *Session) validateEndpointFamilyForPeer(endpoint netip.Addr) error {
	if ss.srPolicyEncoding() == pcep.JuniperLegacy && !endpoint.Is4() {
		return fmt.Errorf("the PCC uses Juniper legacy SR Policy encoding, which only supports IPv4 endpoints: got %s", endpoint)
	}

	return nil
}

// validateSegmentListForPeer rejects segment lists unsupported by the peer.
func (ss *Session) validateSegmentListForPeer(segmentList []table.Segment) error {
	if err := ss.validatePathSetupTypeForPeer(segmentList); err != nil {
		return err
	}

	pst, ok := pcep.PathSetupTypeForSegments(segmentList)
	if !ok {
		return nil
	}

	if hasSIDAbsentSegment(segmentList) && !peerSupportsNAI(ss.ReceivedCapabilities(), pst) {
		return fmt.Errorf("segment list has SID-absent segments, but the PCC did not advertise NAI resolution for %s", pst)
	}

	if maxSIDs, ok := peerMaxSIDs(ss.ReceivedCapabilities(), pst); ok && len(segmentList) > int(maxSIDs) {
		return fmt.Errorf("segment list has %d SIDs, exceeding the maximum SID depth of %d advertised by the PCC", len(segmentList), maxSIDs)
	}

	return nil
}

// RequestAllSRPolicyDeleted requests deletion of all SR Policies for this session.
func (ss *Session) RequestAllSRPolicyDeleted() error {
	var srPolicy table.SRPolicy
	return ss.SendPCInitiate(srPolicy, true)
}

// RequestSRPolicyDeleted requests deletion of the given SR Policy.
func (ss *Session) RequestSRPolicyDeleted(srPolicy table.SRPolicy) error {
	return ss.SendPCInitiate(srPolicy, true)
}

// RequestSRPolicyCreated requests creation of the given SR Policy.
func (ss *Session) RequestSRPolicyCreated(srPolicy table.SRPolicy) error {
	return ss.SendPCInitiate(srPolicy, false)
}

// SendOpen sends a PCEP Open message to the peer.
func (ss *Session) SendOpen() error {
	ss.stateMu.RLock()
	sessionID, keepalive, deadTimer := ss.localSessionID, ss.localKeepalive, ss.localDeadTimer
	ss.stateMu.RUnlock()

	openMessage := pcep.NewOpenMessage(sessionID, keepalive, deadTimer, ss.AdvertisedCapabilities())
	ss.logger.Debug("Send Open Message")

	if err := ss.sendPCEPMessage(openMessage); err != nil {
		return err
	}

	ss.stateMu.Lock()
	ss.localOpen = &OpenParams{
		SessionID: openMessage.OpenObject.Sid,
		Keepalive: openMessage.OpenObject.Keepalive,
		DeadTimer: openMessage.OpenObject.Deadtime,
	}
	ss.stateMu.Unlock()
	ss.stats.inc(&ss.stats.openSent)

	return nil
}

// nextUnusedSRPID returns an unused SRP-ID, wrapping at limit.
// It returns an error if all non-reserved IDs are in use.
func nextUnusedSRPID(
	head, limit uint32,
	used func(uint32) bool,
) (srpID, nextHead uint32, err error) {
	capacity := limit - 1 // valid range is [1, limit-1]; 0 and limit are reserved.
	for range capacity {
		if head == 0 || head >= limit {
			head = 1
		}

		candidate := head

		head++
		if !used(candidate) {
			return candidate, head, nil
		}
	}

	return 0, head, errors.New("no SRP-ID available: all SRP-IDs are in use")
}

// allocateSRPID allocates an unused SRP-ID and records its intent.
func (ss *Session) allocateSRPID(initiatedName string, candidatePath table.CandidatePath) (uint32, error) {
	ss.srpIDMu.Lock()
	defer ss.srpIDMu.Unlock()

	srpID, nextHead, err := nextUnusedSRPID(ss.srpIDHead, ss.srpIDMax, ss.srPolicyIntentExists)
	if err != nil {
		return 0, err
	}

	ss.srpIDHead = nextHead
	ss.rememberSRPolicyIntent(srpID, initiatedName, candidatePath)

	return srpID, nil
}

// SendPCInitiate sends a PCEP PC-Initiate message to request creation or deletion of an SR Policy.
func (ss *Session) SendPCInitiate(srPolicy table.SRPolicy, lspDelete bool) error {
	// Deletion imposes no SID, so only the path setup type is checked.
	validate, action := ss.validateSegmentListForPeer, "instantiate"
	if lspDelete {
		validate, action = ss.validatePathSetupTypeForPeer, "delete"
	}

	if err := validate(srPolicy.SegmentList); err != nil {
		return fmt.Errorf("cannot %s SR policy %q: %w", action, srPolicy.Name, err)
	}

	if !lspDelete {
		if err := ss.validateEndpointFamilyForPeer(srPolicy.Endpoint); err != nil {
			return fmt.Errorf("cannot %s SR policy %q: %w", action, srPolicy.Name, err)
		}
	}

	var initiatedName string
	if !lspDelete {
		initiatedName = srPolicy.Name
	}

	srpID, err := ss.allocateSRPID(initiatedName, srPolicy.CandidatePath)
	if err != nil {
		return err
	}

	var pcinitiateMessage *pcep.PCInitiateMessage
	if lspDelete {
		pcinitiateMessage, err = pcep.NewPCInitiateDeleteMessage(srpID, srPolicy)
	} else {
		localCaps, peerCaps := ss.AdvertisedCapabilities(), ss.ReceivedCapabilities()
		pcinitiateMessage, err = pcep.NewPCInitiateMessage(srpID, srPolicy,
			pcep.VendorSpecific(ss.srPolicyEncoding()), pcep.OriginatorASN(ss.asn), pcep.OriginatorAddr(ss.localAddr()),
			pcep.LocalCapabilities(localCaps),
			pcep.PeerColorCapability(pcep.HasColorCapability(peerCaps)),
			pcep.SRPolicyAssociation(pcep.SRPolicyAssociationTypeExchanged(localCaps, peerCaps)))
	}

	if err != nil {
		ss.forgetSRPolicyIntent(srpID)
		return fmt.Errorf("build PC-Initiate message for SR policy %q: %w", srPolicy.Name, err)
	}

	ss.logger.Debug("Send PCInitiate Message")

	if err := ss.sendPCEPMessage(pcinitiateMessage); err != nil {
		ss.forgetSRPolicyIntent(srpID)
		return err
	}

	ss.stats.inc(&ss.stats.pcinitiateSent)

	return nil
}

// SendPCUpdate sends a PCEP PC-Update message to update an existing SR Policy.
func (ss *Session) SendPCUpdate(srPolicy table.SRPolicy) error {
	if err := ss.validateSegmentListForPeer(srPolicy.SegmentList); err != nil {
		return fmt.Errorf("cannot update SR policy %q: %w", srPolicy.Name, err)
	}

	srpID, err := ss.allocateSRPID("", srPolicy.CandidatePath)
	if err != nil {
		return err
	}

	pcupdateMessage, err := pcep.NewPCUpdMessage(srpID, srPolicy)
	if err != nil {
		ss.forgetSRPolicyIntent(srpID)
		return fmt.Errorf("build PC-Update message for SR policy %q: %w", srPolicy.Name, err)
	}

	ss.logger.Debug("Send Update Message")

	if err := ss.sendPCEPMessage(pcupdateMessage); err != nil {
		ss.forgetSRPolicyIntent(srpID)
		return err
	}

	ss.stats.inc(&ss.stats.updSent)

	return nil
}

// RegisterSRPolicy registers an SR Policy from a PCEP state report.
func (ss *Session) RegisterSRPolicy(sr *pcep.StateReport) error {
	color, preference := ss.resolveColorPreference(sr)
	state := resolvePolicyState(sr.LSPObject.OFlag)

	segmentList, err := validateSegmentList(sr)
	if err != nil {
		return err
	}

	return ss.updateOrCreatePolicy(sr, segmentList, color, preference, state)
}

// resolveColorPreference returns the color and preference for the SR Policy.
// A nil color or preference means the PCC did not report one.
func (ss *Session) resolveColorPreference(sr *pcep.StateReport) (color, preference *uint32) {
	if ss.srPolicyEncoding() == pcep.CiscoLegacy {
		return reportedValue(sr.VendorInformationObject.Color()), reportedValue(sr.VendorInformationObject.Preference())
	}

	assoc := srPolicyAssociation(sr)
	if assoc != nil {
		color = reportedValue(assoc.Color())
		preference = associationPreference(assoc)

		// RFC 9863 §2 requires ignoring the COLOR TLV when an SR Policy Association is present.
		if assoc.AssocType == pcep.AssocTypeSRPolicyAssociation {
			return color, preference
		}
	}

	// For vendor associations, prefer the association color over the COLOR TLV.
	if color == nil && pcep.HasColorCapability(ss.receivedPccCapabilities) {
		color = reportedValue(sr.LSPObject.Color())
	}

	return color, preference
}

func reportedValue(v uint32, ok bool) *uint32 {
	if !ok {
		return nil
	}

	return &v
}

// RFC 9862 §4.5.4 specifies a default preference of 100 for an absent SRPA preference;
// vendor-specific associations have no defined default.
func associationPreference(assoc *pcep.AssociationObject) *uint32 {
	if p, ok := assoc.Preference(); ok {
		return &p
	}

	if assoc.AssocType == pcep.AssocTypeSRPolicyAssociation {
		return new(table.DefaultPreference)
	}

	return nil
}

// resolvePolicyState converts O-Flag to internal PolicyState.
func resolvePolicyState(oflag uint8) table.PolicyState {
	switch oflag {
	case 0x00:
		return table.PolicyDown
	case 0x01:
		return table.PolicyUp
	case 0x02:
		return table.PolicyActive
	default:
		return table.PolicyUnknown
	}
}

// isDelegatedSRPolicyWithoutPath identifies the empty ERO allowed by
// RFC 8231 §6.1 for a delegated SR Policy with no path.
func isDelegatedSRPolicyWithoutPath(sr *pcep.StateReport) bool {
	assoc := srPolicyAssociation(sr)

	return sr.LSPObject.DFlag && !sr.LSPObject.RFlag && sr.LSPObject.OFlag == 0 &&
		sr.EroObject != nil && len(sr.EroObject.EroSubobjects) == 0 && assoc != nil && assoc.AssocType == pcep.AssocTypeSRPolicyAssociation
}

// validateSegmentList accepts an empty ERO on a delegated SR Policy awaiting a path.
func validateSegmentList(sr *pcep.StateReport) ([]table.Segment, error) {
	if sr.EroObject == nil {
		return nil, fmt.Errorf("EroObject is nil for PlspID %d", sr.LSPObject.PlspID)
	}

	list := sr.EroObject.ToSegmentList()
	if len(list) == 0 && !isDelegatedSRPolicyWithoutPath(sr) {
		return nil, fmt.Errorf("SegmentList is empty for PlspID %d", sr.LSPObject.PlspID)
	}

	return list, nil
}

// updateOrCreatePolicy updates an existing SR Policy or creates a new one.
func (ss *Session) updateOrCreatePolicy(sr *pcep.StateReport, segmentList []table.Segment, color, preference *uint32, state table.PolicyState) error {
	lspID := sr.LSPObject.LSPID

	ss.srPoliciesMu.Lock()
	defer ss.srPoliciesMu.Unlock()

	if p, ok := ss.searchSRPolicyLocked(sr.LSPObject.PlspID); ok {
		// Consume the acknowledged intent even if the report is stale.
		intent, hasIntent := ss.takeSRPolicyIntent(sr.SrpObject.SrpID)

		if hasIntent && p.LSPID > lspID && p.CandidatePath.Dynamic == nil && p.CandidatePath.Explicit == nil {
			reportedPreference := p.CandidatePath.Preference
			p.CandidatePath = intent.candidatePath
			p.CandidatePath.Preference = reportedPreference
		}

		if p.LSPID <= lspID {
			if hasIntent {
				p.CandidatePath = intent.candidatePath
			}

			p.Update(table.PolicyDiff{
				Name:        &sr.LSPObject.Name,
				SegmentList: segmentList,
				LSPID:       lspID,
				State:       state,
			})

			p.Color = color
			p.CandidatePath.Preference = preference
		}

		return nil
	}

	src, dst, err := reportEndpoints(sr)
	if err != nil {
		return err
	}

	p := table.NewSRPolicy(sr.LSPObject.PlspID, sr.LSPObject.Name, segmentList, src, dst, color, preference, lspID, state)
	if intent, ok := ss.takeSRPolicyIntent(sr.SrpObject.SrpID); ok {
		// Restore the candidate path from intent, but keep the resolved preference.
		p.CandidatePath = intent.candidatePath
		p.CandidatePath.Preference = preference
	}

	ss.srPolicies = append(ss.srPolicies, p)

	return nil
}

// reportEndpoints returns the LSP endpoints, falling back to the association
// when they are absent from the LSP object.
func reportEndpoints(sr *pcep.StateReport) (src, dst netip.Addr, err error) {
	assoc := srPolicyAssociation(sr)

	src = sr.LSPObject.SrcAddr
	if !src.IsValid() && assoc != nil {
		src = assoc.AssocSrc
	}

	if !src.IsValid() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid source address for PlspID %d", sr.LSPObject.PlspID)
	}

	dst = sr.LSPObject.DstAddr
	if !dst.IsValid() && assoc != nil {
		dst = assoc.Endpoint()
	}

	if !dst.IsValid() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid destination address for PlspID %d", sr.LSPObject.PlspID)
	}

	return src, dst, nil
}

// DeleteSRPolicy deletes an SR Policy from the session.
func (ss *Session) DeleteSRPolicy(sr *pcep.StateReport) {
	lspID := sr.LSPObject.LSPID

	ss.dropPendingRecompute(sr)

	ss.srPoliciesMu.Lock()
	defer ss.srPoliciesMu.Unlock()

	for i, v := range ss.srPolicies {
		// If the LSP ID is old, it is not the latest data update.
		if v.PlspID == sr.LSPObject.PlspID && v.LSPID <= lspID {
			ss.forgetSRPolicyIntent(sr.SrpObject.SrpID)
			ss.srPolicies[i] = ss.srPolicies[len(ss.srPolicies)-1]
			ss.srPolicies = ss.srPolicies[:len(ss.srPolicies)-1]

			break
		}
	}
}

// searchSRPolicyLocked searches srPolicies without locking.
func (ss *Session) searchSRPolicyLocked(plspID uint32) (*table.SRPolicy, bool) {
	for _, v := range ss.srPolicies {
		if v.PlspID == plspID {
			return v, true
		}
	}

	return nil, false
}

// SearchSRPolicy returns a snapshot of the SR Policy with the given PLSP-ID.
func (ss *Session) SearchSRPolicy(plspID uint32) (*table.SRPolicy, bool) {
	ss.srPoliciesMu.RLock()
	defer ss.srPoliciesMu.RUnlock()

	p, found := ss.searchSRPolicyLocked(plspID)
	if !found {
		return nil, false
	}

	return cloneSRPolicy(p), true
}

// SearchPlspID returns the PLSP-ID of a registered SR Policy, along with a boolean value indicating if it was found.
func (ss *Session) SearchPlspID(color uint32, endpoint netip.Addr) (uint32, bool) {
	ss.srPoliciesMu.RLock()
	defer ss.srPoliciesMu.RUnlock()

	for _, v := range ss.srPolicies {
		if v.Color != nil && *v.Color == color && v.Endpoint == endpoint {
			return v.PlspID, true
		}
	}

	return 0, false
}

// SRPolicies returns a snapshot of the registered SR Policies.
func (ss *Session) SRPolicies() []*table.SRPolicy {
	ss.srPoliciesMu.RLock()
	defer ss.srPoliciesMu.RUnlock()

	policies := make([]*table.SRPolicy, len(ss.srPolicies))
	for i, p := range ss.srPolicies {
		policies[i] = cloneSRPolicy(p)
	}

	return policies
}

// cloneSRPolicy returns a deep copy of p.
func cloneSRPolicy(p *table.SRPolicy) *table.SRPolicy {
	clone := *p

	clone.Color = cloneUint32Ptr(p.Color)
	clone.SegmentList = cloneSegments(p.SegmentList)
	clone.CandidatePath.Preference = cloneUint32Ptr(p.CandidatePath.Preference)

	if d := p.CandidatePath.Dynamic; d != nil {
		dc := *d
		dc.Waypoints = slices.Clone(d.Waypoints)
		clone.CandidatePath.Dynamic = &dc
	}

	if e := p.CandidatePath.Explicit; e != nil {
		clone.CandidatePath.Explicit = &table.ExplicitPath{SegmentList: cloneSegments(e.SegmentList)}
	}

	return &clone
}

func cloneSegments(segs []table.Segment) []table.Segment {
	if segs == nil {
		return nil
	}

	out := slices.Clone(segs)

	for i, seg := range out {
		switch v := seg.(type) {
		case table.SegmentSRv6:
			v.Structure = v.Structure.Clone()
			v.LocalIfaceID = cloneUint32Ptr(v.LocalIfaceID)
			v.RemoteIfaceID = cloneUint32Ptr(v.RemoteIfaceID)
			out[i] = v
		case table.SegmentSRMPLS:
			v.LocalIfaceID = cloneUint32Ptr(v.LocalIfaceID)
			v.RemoteIfaceID = cloneUint32Ptr(v.RemoteIfaceID)
			out[i] = v
		}
	}

	return out
}

func cloneUint32Ptr(v *uint32) *uint32 {
	if v == nil {
		return nil
	}

	c := *v

	return &c
}

func (ss *Session) localAddr() netip.Addr {
	if ss.tcpConn == nil {
		return netip.Addr{}
	}

	tcpAddr, ok := ss.tcpConn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return netip.Addr{}
	}

	addr, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		return netip.Addr{}
	}

	return addr.Unmap()
}
