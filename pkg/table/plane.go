// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package table

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
)

// AddressFamily identifies an IP address family.
// AFUnspecified is never valid where a concrete family is required.
type AddressFamily uint8

const (
	// AFUnspecified means no address family is specified.
	AFUnspecified AddressFamily = iota
	// AFIPv4 identifies IPv4.
	AFIPv4
	// AFIPv6 identifies IPv6.
	AFIPv6
)

// IsValid reports whether af is a concrete address family.
func (af AddressFamily) IsValid() bool {
	switch af {
	case AFIPv4, AFIPv6:
		return true
	default:
		return false
	}
}

// String returns the lowercase name of af.
func (af AddressFamily) String() string {
	switch af {
	case AFIPv4:
		return "ipv4"
	case AFIPv6:
		return "ipv6"
	default:
		return "unspecified"
	}
}

// AddressFamilySet is a bitset of AddressFamily values.
// Bit 0 is IPv4; bit 1 is IPv6.
type AddressFamilySet uint8

const (
	// AddressFamilySetIPv4 is the IPv4 bit.
	AddressFamilySetIPv4 AddressFamilySet = 1 << iota
	// AddressFamilySetIPv6 is the IPv6 bit.
	AddressFamilySetIPv6
)

// Has reports whether af is a member of s.
func (s AddressFamilySet) Has(af AddressFamily) bool {
	switch af {
	case AFIPv4:
		return s&AddressFamilySetIPv4 != 0
	case AFIPv6:
		return s&AddressFamilySetIPv6 != 0
	default:
		return false
	}
}

// DataPlane identifies a forwarding plane.
// DPUnspecified must be resolved explicitly where a concrete plane is required.
type DataPlane uint8

const (
	// DPUnspecified means no data plane was specified.
	DPUnspecified DataPlane = iota
	// DPSRMPLS means SR-MPLS.
	DPSRMPLS
	// DPSRv6 means SRv6.
	DPSRv6
)

// String returns the lowercase name of dp.
func (dp DataPlane) String() string {
	switch dp {
	case DPSRMPLS:
		return "sr-mpls"
	case DPSRv6:
		return "srv6"
	default:
		return "unspecified"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (af AddressFamily) MarshalText() ([]byte, error) { return []byte(af.String()), nil }

// MarshalText implements encoding.TextMarshaler.
func (dp DataPlane) MarshalText() ([]byte, error) { return []byte(dp.String()), nil }

// Algorithm identifies an IGP algorithm (RFC 9350 §4).
// Value 0 is the default SPF; values 128–255 identify Flexible Algorithms.
type Algorithm uint8

const (
	// AlgorithmSPF is the default SPF algorithm.
	AlgorithmSPF Algorithm = 0
	// FlexAlgoMin is the first Flexible Algorithm number.
	FlexAlgoMin Algorithm = 128
	// FlexAlgoMax is the last Flexible Algorithm number.
	FlexAlgoMax Algorithm = 255
)

// IsFlexAlgo reports whether a is a Flexible Algorithm.
func (a Algorithm) IsFlexAlgo() bool { return a >= FlexAlgoMin }

// Validate reports whether a is a supported IGP algorithm.
// Only SPF (0) and Flexible Algorithms (128–255) are supported.
func (a Algorithm) Validate() error {
	if a == AlgorithmSPF || a.IsFlexAlgo() {
		return nil
	}

	return fmt.Errorf("algorithm %d is not supported; use 0 (SPF) or 128-255 (Flex-Algo)", uint8(a))
}

// String returns the decimal representation of a.
func (a Algorithm) String() string { return strconv.FormatUint(uint64(a), 10) }

// Plane identifies the underlay for path computation by address family,
// data plane, and IGP algorithm.
type Plane struct {
	Family    AddressFamily `json:"family"`
	DataPlane DataPlane     `json:"dataPlane"`
	Algorithm Algorithm     `json:"algorithm"`
}

// Validate checks whether the plane combination is supported.
// SRv6 requires IPv6.
func (p Plane) Validate() error {
	if !p.Family.IsValid() {
		return errors.New("address family must be specified")
	}

	if err := p.Algorithm.Validate(); err != nil {
		return err
	}

	switch p.DataPlane {
	case DPSRMPLS:
		return nil
	case DPSRv6:
		if p.Family != AFIPv6 {
			return fmt.Errorf("SRv6 requires IPv6, got %s", p.Family)
		}

		return nil
	default:
		return errors.New("data plane must be specified")
	}
}

// FamilyOfAddr returns the address family of addr.
// IPv4-mapped IPv6 addresses are normalized to AFIPv4.
func FamilyOfAddr(addr netip.Addr) AddressFamily {
	if !addr.IsValid() {
		return AFUnspecified
	}

	addr = addr.Unmap()

	switch {
	case addr.Is4():
		return AFIPv4
	case addr.Is6():
		return AFIPv6
	default:
		return AFUnspecified
	}
}
