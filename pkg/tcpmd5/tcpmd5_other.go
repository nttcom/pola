// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

//go:build !linux

package tcpmd5

import (
	"errors"
	"syscall"
)

// Control rejects TCP-MD5 configuration on unsupported platforms.
func Control(peers []Peer) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		if len(peers) > 0 {
			return errors.New("TCP-MD5 (pcep.tcpMD5) is only supported on Linux")
		}

		return nil
	}
}
