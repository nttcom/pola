// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recordConn struct {
	r io.Reader

	blockFirst bool
	entered    chan struct{}
	release    chan struct{}
	firstOnce  sync.Once

	closeOnce sync.Once
	closedCh  chan struct{}

	mu     sync.Mutex
	types  []pcep.MessageType
	closes int
}

func newRecordConn(inbound []byte, blockFirst bool) *recordConn {
	return &recordConn{
		r:          bytes.NewReader(inbound),
		blockFirst: blockFirst,
		entered:    make(chan struct{}),
		release:    make(chan struct{}),
		closedCh:   make(chan struct{}),
	}
}

func (c *recordConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *recordConn) Write(p []byte) (int, error) {
	if c.blockFirst {
		first := false

		c.firstOnce.Do(func() { first = true })

		if first {
			close(c.entered)

			select {
			case <-c.release:
			case <-c.closedCh:
				return 0, net.ErrClosed
			}
		}
	}

	select {
	case <-c.closedCh:
		return 0, net.ErrClosed
	default:
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.types = append(c.types, pcep.MessageType(p[1]))

	return len(p), nil
}

func (c *recordConn) Close() error {
	c.mu.Lock()
	c.closes++
	c.mu.Unlock()

	err := net.ErrClosed

	c.closeOnce.Do(func() {
		close(c.closedCh)

		err = nil
	})

	return err
}

func (c *recordConn) sent() []pcep.MessageType {
	c.mu.Lock()
	defer c.mu.Unlock()

	return append([]pcep.MessageType{}, c.types...)
}

func (c *recordConn) isClosed() bool {
	select {
	case <-c.closedCh:
		return true
	default:
		return false
	}
}

func (c *recordConn) LocalAddr() net.Addr              { return nil }
func (c *recordConn) RemoteAddr() net.Addr             { return nil }
func (c *recordConn) SetDeadline(time.Time) error      { return nil }
func (c *recordConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordConn) SetWriteDeadline(time.Time) error { return nil }

func newUpSession(conn net.Conn) *Session {
	ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), conn, logger.NewNop(), nil, 0)
	ss.setState(SessionStateUp)

	return ss
}

func closeMessageBytes(t *testing.T) []byte {
	t.Helper()

	b, err := pcep.NewCloseMessage(pcep.CloseReasonNoExplanationProvided).Serialize()
	require.NoError(t, err)

	return b
}

func requireAllSendsClosed(t *testing.T, ss *Session) {
	t.Helper()

	for name, err := range map[string]error{
		"Keepalive":  ss.SendKeepalive(),
		"PCErr":      ss.SendPCErr(1, 1),
		"PCUpdate":   ss.SendPCUpdate(table.SRPolicy{}),
		"PCInitiate": ss.SendPCInitiate(table.SRPolicy{}, true),
	} {
		require.ErrorIs(t, err, ErrSessionClosed, name)
	}
}

// RFC 5440 §4.2.7 requires the Close message to precede TCP connection closure.
func TestTerminate_SendsCloseThenClosesConnection(t *testing.T) {
	t.Parallel()

	conn := newRecordConn(nil, false)
	ss := newUpSession(conn)

	require.NoError(t, ss.SendKeepalive())
	require.NoError(t, ss.Terminate(pcep.CloseReasonDeadTimerExpired))

	assert.Equal(t, []pcep.MessageType{pcep.MessageTypeKeepalive, pcep.MessageTypeClose}, conn.sent())
	assert.True(t, conn.isClosed())
	assert.Equal(t, uint64(1), ss.Stats().CloseSent)
	requireAllSendsClosed(t, ss)

	require.NoError(t, ss.Terminate(pcep.CloseReasonNoExplanationProvided), "Terminate is idempotent")
	assert.Equal(t, []pcep.MessageType{pcep.MessageTypeKeepalive, pcep.MessageTypeClose}, conn.sent())
}

func TestTerminate_WaitsForInFlightMessage(t *testing.T) {
	t.Parallel()

	conn := newRecordConn(nil, true)
	ss := newUpSession(conn)

	kaDone := make(chan error, 1)
	go func() { kaDone <- ss.SendKeepalive() }()

	<-conn.entered

	termDone := make(chan error, 1)
	go func() { termDone <- ss.Terminate(pcep.CloseReasonNoExplanationProvided) }()

	close(conn.release)
	require.NoError(t, <-kaDone)
	require.NoError(t, <-termDone)

	assert.Equal(t, []pcep.MessageType{pcep.MessageTypeKeepalive, pcep.MessageTypeClose}, conn.sent())
	assert.True(t, conn.isClosed())
}

func TestTerminate_CloseIsLastMessageUnderConcurrentSends(t *testing.T) {
	t.Parallel()

	server, client := newTCPConnPair(t)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })

	ss := newUpSession(server)

	received := make(chan []pcep.MessageType, 1)

	go func() {
		var types []pcep.MessageType

		r := bufio.NewReader(client)

		for {
			header := make([]byte, pcep.CommonHeaderLength)
			if _, err := io.ReadFull(r, header); err != nil {
				received <- types
				return
			}

			var h pcep.CommonHeader
			if !assert.NoError(t, h.DecodeFromBytes(header)) {
				received <- types
				return
			}

			if _, err := io.ReadFull(r, make([]byte, int(h.MessageLength)-int(pcep.CommonHeaderLength))); !assert.NoError(t, err) {
				received <- types
				return
			}

			types = append(types, h.MessageType)
		}
	}()

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				if err := ss.SendKeepalive(); err != nil {
					assert.ErrorIs(t, err, ErrSessionClosed)
					return
				}
			}
		})
	}

	for range 4 {
		wg.Go(func() { assert.NoError(t, ss.Terminate(pcep.CloseReasonNoExplanationProvided)) })
	}

	wg.Wait()

	types := <-received
	require.NotEmpty(t, types)
	assert.Equal(t, pcep.MessageTypeClose, types[len(types)-1], "Close must be the last message")
	assert.Equal(t, 1, countType(types, pcep.MessageTypeClose), "exactly one Close")
}

func countType(types []pcep.MessageType, want pcep.MessageType) int {
	n := 0

	for _, mt := range types {
		if mt == want {
			n++
		}
	}

	return n
}

// RFC 5440 §4.2.7: Close is sent only on an established session.
func TestTerminate_BeforeUpClosesConnectionWithoutClose(t *testing.T) {
	t.Parallel()

	for _, state := range []SessionState{SessionStateTCPPending, SessionStateOpenWait, SessionStateKeepWait} {
		conn := newRecordConn(nil, false)
		ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), conn, logger.NewNop(), nil, 0)
		ss.setState(state)

		require.NoError(t, ss.Terminate(pcep.CloseReasonNoExplanationProvided))

		assert.Empty(t, conn.sent(), "state %d", state)
		assert.True(t, conn.isClosed(), "state %d", state)
		require.ErrorIs(t, ss.SendOpen(), ErrSessionClosed)
	}
}

// RFC 5440 §6.8.
func TestReceiveClose_ClosesConnectionAndForbidsSends(t *testing.T) {
	t.Parallel()

	conn := newRecordConn(closeMessageBytes(t), false)
	ss := newUpSession(conn)

	require.NoError(t, ss.ReceivePCEPMessage())

	assert.True(t, conn.isClosed(), "the receiver must close the TCP connection itself")
	requireAllSendsClosed(t, ss)
	require.NoError(t, ss.Terminate(pcep.CloseReasonNoExplanationProvided))
	assert.Empty(t, conn.sent(), "no PCEP message, Close included, may follow a received Close")
}

func TestReceiveClose_ReleasesStalledWrite(t *testing.T) {
	t.Parallel()

	conn := newRecordConn(closeMessageBytes(t), true)
	ss := newUpSession(conn)

	kaDone := make(chan error, 1)
	go func() { kaDone <- ss.SendKeepalive() }()

	<-conn.entered

	require.NoError(t, ss.ReceivePCEPMessage())
	require.ErrorIs(t, <-kaDone, ErrSessionClosed)
	assert.Empty(t, conn.sent())
}

func TestSimultaneousClose(t *testing.T) {
	t.Parallel()

	t.Run("local first", func(t *testing.T) {
		t.Parallel()

		conn := newRecordConn(closeMessageBytes(t), false)
		ss := newUpSession(conn)

		require.NoError(t, ss.Terminate(pcep.CloseReasonNoExplanationProvided))
		require.NoError(t, ss.ReceivePCEPMessage())

		assert.Equal(t, []pcep.MessageType{pcep.MessageTypeClose}, conn.sent())
	})

	t.Run("remote first", func(t *testing.T) {
		t.Parallel()

		conn := newRecordConn(closeMessageBytes(t), false)
		ss := newUpSession(conn)

		require.NoError(t, ss.ReceivePCEPMessage())
		require.NoError(t, ss.Terminate(pcep.CloseReasonNoExplanationProvided))

		assert.Empty(t, conn.sent())
	})
}

func TestSend_WriteFailureTerminatesSession(t *testing.T) {
	t.Parallel()

	conn := &fakeConn{r: bytes.NewReader(nil), writeErr: errors.New("write: broken pipe")}
	ss := newUpSession(conn)

	err := ss.SendKeepalive()
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSessionClosed, "the first failure reports the write error itself")

	requireAllSendsClosed(t, ss)
	require.NoError(t, ss.Terminate(pcep.CloseReasonNoExplanationProvided))
	assert.Len(t, conn.writes(), 1, "no Close is attempted on a failed connection")
}

func TestSend_StalledPeerTimesOutAndTerminates(t *testing.T) {
	t.Parallel()

	server, client := net.Pipe()

	t.Cleanup(func() { assert.NoError(t, client.Close()) })

	ss := newUpSession(server)
	ss.writeTimeout = 20 * time.Millisecond

	require.ErrorIs(t, ss.SendKeepalive(), os.ErrDeadlineExceeded)
	require.ErrorIs(t, ss.SendKeepalive(), ErrSessionClosed)

	_, err := client.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the connection must be closed after the failed write")
}

func TestServerCloseSession_ForbidsLaterSends(t *testing.T) {
	t.Parallel()

	conn := newRecordConn(nil, false)
	ss := newUpSession(conn)
	s := &Server{sessionList: []*Session{ss}, logger: logger.NewNop()}

	s.closeSession(ss)

	assert.True(t, conn.isClosed())
	assert.Empty(t, s.Sessions())
	requireAllSendsClosed(t, ss)
}

func TestPCEPSendStatus(t *testing.T) {
	t.Parallel()

	err := pcepSendStatus(ErrSessionClosed, "send PC update")
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Equal(t, ReasonPCEPSessionNotFound, errInfoReason(t, err))

	err = pcepSendStatus(errors.New("write: broken pipe"), "send PC update")
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Equal(t, ReasonPCEPRequestFailed, errInfoReason(t, err))
}

// RFC 5440 Appendix A (UP state), §6.8.
func TestReceive_MalformedMessageSendsCloseAndTerminates(t *testing.T) {
	t.Parallel()

	header := []byte{0x20, byte(pcep.MessageTypeReport), 0x00, byte(pcep.CommonHeaderLength)}
	conn := newRecordConn(header, false)
	ss := newUpSession(conn)

	err := ss.ReceivePCEPMessage()
	require.ErrorIs(t, err, errMalformedMessage)

	assert.Equal(t, []pcep.MessageType{pcep.MessageTypeClose}, conn.sent())
	assert.True(t, conn.isClosed())
	assert.Equal(t, uint64(1), ss.Stats().CorruptRcvd)
	requireAllSendsClosed(t, ss)
}

func TestReceive_ReadErrorSendsNoClose(t *testing.T) {
	t.Parallel()

	conn := newRecordConn(nil, false)
	ss := newUpSession(conn)

	require.Error(t, ss.ReceivePCEPMessage())
	assert.Empty(t, conn.sent())
}

// RFC 5440 §6.8: a received Close cancels pending requests.
func TestReceiveClose_CancelsPendingRequests(t *testing.T) {
	t.Parallel()

	conn := newRecordConn(closeMessageBytes(t), false)
	ss := newUpSession(conn)
	s := &Server{sessionList: []*Session{ss}, logger: logger.NewNop()}

	require.NoError(t, ss.SendPCInitiate(table.SRPolicy{
		Name:          "pending",
		Headend:       netip.MustParseAddr("10.255.0.1"),
		Endpoint:      netip.MustParseAddr("10.255.0.2"),
		Color:         new(uint32(100)),
		CandidatePath: table.CandidatePath{Preference: new(table.DefaultPreference), Dynamic: &table.DynamicPath{Metric: table.TEMetric}},
	}, false))
	require.True(t, ss.initiationPending("pending"))

	require.NoError(t, ss.ReceivePCEPMessage())
	s.closeSession(ss) // Called by the session owner after the receive loop exits.

	assert.False(t, ss.initiationPending("pending"), "pending request must be cancelled")
	assert.True(t, conn.isClosed())
	assert.Empty(t, s.Sessions())
	requireAllSendsClosed(t, ss)
	assert.Equal(t, []pcep.MessageType{pcep.MessageTypeLSPInitReq}, conn.sent(), "only the earlier PCInitiate; nothing after the Close")
}
