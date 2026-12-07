// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

//go:build !linux

package tcpmd5_test

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/tcpmd5"
)

func TestControl_UnsupportedPlatform(t *testing.T) {
	t.Parallel()

	peer, err := tcpmd5.NewPeer("127.0.0.1", "k")
	require.NoError(t, err)

	lc := net.ListenConfig{Control: tcpmd5.Control([]tcpmd5.Peer{peer})}
	_, err = lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.ErrorContains(t, err, "only supported on Linux")

	lc = net.ListenConfig{Control: tcpmd5.Control(nil)}
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, l.Close())
}
