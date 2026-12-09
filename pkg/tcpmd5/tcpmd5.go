// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

// Package tcpmd5 configures TCP-MD5 keys on PCEP listen sockets (RFC 2385).
package tcpmd5

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// MaxKeyLen is the Linux TCP_MD5SIG_MAXKEYLEN.
const MaxKeyLen = 80

// Key is a TCP-MD5 secret that is redacted when formatted or marshaled.
type Key string

const redacted = "[REDACTED]"

// String implements fmt.Stringer.
func (Key) String() string { return redacted }

// GoString implements fmt.GoStringer.
func (Key) GoString() string { return redacted }

// MarshalText implements encoding.TextMarshaler.
func (Key) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Peer defines a TCP-MD5 key for an address prefix.
type Peer struct {
	Prefix netip.Prefix
	Key    Key
}

// NewPeer creates a Peer from an IP address or CIDR prefix and a key.
func NewPeer(address, key string) (Peer, error) {
	prefix, err := parsePrefix(address)
	if err != nil {
		return Peer{}, err
	}

	if key == "" || len(key) > MaxKeyLen {
		return Peer{}, fmt.Errorf("key for %s must be 1-%d bytes", address, MaxKeyLen)
	}

	return Peer{Prefix: prefix, Key: Key(key)}, nil
}

func parsePrefix(address string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(address)
	if err != nil {
		addr, addrErr := netip.ParseAddr(address)
		if addrErr != nil {
			return netip.Prefix{}, fmt.Errorf("address %q is neither an IP literal nor a CIDR prefix", address)
		}

		// PrefixFrom would silently drop a zone.
		if addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("address %q must not have a zone", address)
		}

		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}

	if prefix.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("address %q must not be IPv4-mapped; use the IPv4 form", address)
	}

	return prefix.Masked(), nil
}

// Covers reports whether addr matches a peer prefix.
// The kernel rejects TCP segments with invalid or missing MD5 signatures.
// netip.Prefix.Contains rejects zoned addresses.
func Covers(peers []Peer, addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")

	return slices.ContainsFunc(peers, func(p Peer) bool { return p.Prefix.Contains(addr) })
}

// Validate checks that peer prefixes are unique and match the listen address family.
func Validate(listen netip.Addr, peers []Peer) error {
	var errs []error

	seen := make(map[netip.Prefix]bool, len(peers))

	for _, p := range peers {
		// Peer may bypass NewPeer, so normalize prefixes before comparison.
		if !p.Prefix.IsValid() {
			errs = append(errs, errors.New("invalid peer prefix"))

			continue
		}

		p.Prefix = p.Prefix.Masked()

		switch {
		case seen[p.Prefix]:
			errs = append(errs, fmt.Errorf("duplicate address %s", p.Prefix))
		case p.Prefix.Addr().Is4() != listen.Unmap().Is4():
			errs = append(errs, fmt.Errorf("address %s does not match the family of listen address %s", p.Prefix, listen))
		}

		seen[p.Prefix] = true
	}

	return errors.Join(errs...)
}
