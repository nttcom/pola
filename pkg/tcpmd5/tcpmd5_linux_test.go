// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package tcpmd5_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/tcpmd5"
)

// The kernel drops unsigned or incorrectly signed traffic from covered peers;
// peers outside the configured prefixes use plain TCP.
func TestControl_ListenSocketKey(t *testing.T) {
	t.Parallel()

	const key = "shared-secret"

	peer, err := tcpmd5.NewPeer("127.0.0.2", key)
	require.NoError(t, err)

	lc := net.ListenConfig{Control: tcpmd5.Control([]tcpmd5.Peer{peer})}
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close()) })

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			//nolint:errcheck // test helper.
			_ = c.Close()
		}
	}()

	dial := func(source string, clientKey string) error {
		d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}

		if clientKey != "" {
			clientPeer, err := tcpmd5.NewPeer("127.0.0.1", clientKey)
			require.NoError(t, err)

			d.Control = tcpmd5.Control([]tcpmd5.Peer{clientPeer})
		}

		c, err := d.DialContext(context.Background(), "tcp", l.Addr().String())
		if err != nil {
			return err
		}

		return c.Close()
	}

	require.NoError(t, dial("127.0.0.2", key), "matching key must connect")
	require.Error(t, dial("127.0.0.2", "wrong-secret"), "mismatched key must not connect")
	require.Error(t, dial("127.0.0.2", ""), "covered peer without a key must not connect")
	require.NoError(t, dial("127.0.0.1", ""), "uncovered peer connects as plain TCP")
}

// IPv6 loopback has only one address; the non-host prefix tests prefix encoding.
func TestControl_IPv6Prefix(t *testing.T) {
	t.Parallel()

	const key = "shared-secret"

	if plain, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	} else {
		require.NoError(t, plain.Close())
	}

	peer, err := tcpmd5.NewPeer("::/120", key)
	require.NoError(t, err)

	lc := net.ListenConfig{Control: tcpmd5.Control([]tcpmd5.Peer{peer})}
	l, err := lc.Listen(context.Background(), "tcp6", "[::1]:0")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close()) })

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			//nolint:errcheck // test helper.
			_ = c.Close()
		}
	}()

	dial := func(clientKey string) error {
		d := net.Dialer{Timeout: time.Second}

		if clientKey != "" {
			clientPeer, err := tcpmd5.NewPeer("::1", clientKey)
			require.NoError(t, err)

			d.Control = tcpmd5.Control([]tcpmd5.Peer{clientPeer})
		}

		c, err := d.DialContext(context.Background(), "tcp6", l.Addr().String())
		if err != nil {
			return err
		}

		return c.Close()
	}

	require.NoError(t, dial(key), "matching key must connect")
	require.Error(t, dial("wrong-secret"), "mismatched key must not connect")
	require.Error(t, dial(""), "covered peer without a key must not connect")
}

func TestControl_IPv4PeerOnWildcardTCP4(t *testing.T) {
	t.Parallel()

	peer, err := tcpmd5.NewPeer("127.0.0.2", "k")
	require.NoError(t, err)

	lc := net.ListenConfig{Control: tcpmd5.Control([]tcpmd5.Peer{peer})}

	l, err := lc.Listen(context.Background(), "tcp4", "0.0.0.0:0")
	require.NoError(t, err)
	require.NoError(t, l.Close())
}
