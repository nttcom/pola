// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package tcpmd5

import (
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Control returns a net.ListenConfig.Control hook that installs TCP-MD5
// keys on the listen socket. Peers without configured keys use plain TCP.
func Control(peers []Peer) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var setErr error

		err := c.Control(func(fd uintptr) {
			for _, p := range peers {
				if setErr = setKey(int(fd), p); setErr != nil {
					return
				}
			}
		})
		if err != nil {
			return fmt.Errorf("access listen socket: %w", err)
		}

		return setErr
	}
}

func setKey(fd int, p Peer) error {
	// Peer may be constructed directly, bypassing NewPeer's validation.
	if !p.Prefix.IsValid() {
		return fmt.Errorf("invalid TCP-MD5 peer prefix %s", p.Prefix)
	}

	if len(p.Key) == 0 || len(p.Key) > MaxKeyLen {
		return fmt.Errorf("key for %s must be 1-%d bytes", p.Prefix, MaxKeyLen)
	}

	sig := unix.TCPMD5Sig{
		Flags:     unix.TCP_MD5SIG_FLAG_PREFIX,
		Prefixlen: uint8(p.Prefix.Bits()), //nolint:gosec // at most 128
		Keylen:    uint16(len(p.Key)),     //nolint:gosec // checked above
	}
	copy(sig.Key[:], p.Key)
	putSockaddr(&sig.Addr, p.Prefix.Addr())

	//nolint:gosec // TCP_MD5SIG_EXT takes the raw struct; SetsockoptString passes the bytes unchanged.
	raw := unsafe.String((*byte)(unsafe.Pointer(&sig)), unsafe.Sizeof(sig))
	if err := unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG_EXT, raw); err != nil {
		return fmt.Errorf("set TCP-MD5 key for %s: %w", p.Prefix, err)
	}

	return nil
}

func putSockaddr(dst *unix.SockaddrStorage, addr netip.Addr) {
	//nolint:gosec // SockaddrStorage is large enough and aligned for either sockaddr.
	if addr.Is4() {
		*(*unix.RawSockaddrInet4)(unsafe.Pointer(dst)) = unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: addr.As4()}
		return
	}

	//nolint:gosec // SockaddrStorage is large enough and aligned for either sockaddr.
	*(*unix.RawSockaddrInet6)(unsafe.Pointer(dst)) = unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: addr.As16()}
}
