// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package table

import (
	"errors"
	"fmt"
)

// StandardAppFlexAlgo is the Flex-Algo bit in the Standard Application
// Identifier Bit Mask (RFC 9350 §12, RFC 8919 §4.1).
const StandardAppFlexAlgo = 3

// ApplicationMask contains the standard and user-defined application
// identifier bit masks of an ASLA advertisement.
type ApplicationMask struct {
	Standard    []byte
	UserDefined []byte
}

// IsEmpty reports whether no application-specific masks are advertised
// (RFC 8919 §4.2).
func (m ApplicationMask) IsEmpty() bool {
	return len(m.Standard) == 0 && len(m.UserDefined) == 0
}

// HasStandard reports whether the standard application mask contains bit.
func (m ApplicationMask) HasStandard(bit int) bool {
	octet, mask := bit/8, byte(0x80)>>(bit%8)

	return octet < len(m.Standard) && m.Standard[octet]&mask != 0
}

// LinkAttributes holds BGP-LS link attributes, optionally scoped to an
// application. A nil field means the attribute was not advertised.
type LinkAttributes struct {
	// Affinity is the Extended Administrative Group (EAG) or, if absent,
	// the Administrative Group (AG).
	Affinity Affinity
	// AffinityExtended indicates that Affinity came from EAG, which takes
	// precedence over AG when merging ASLAs.
	AffinityExtended bool
	// SRLGs are the Shared Risk Link Groups.
	SRLGs []uint32
	// TEMetric is the TE Default Metric.
	TEMetric *uint32
	// Delay is the unidirectional link delay (RFC 8571 §2.1).
	Delay *uint32
	// MinDelay is the minimum unidirectional link delay (RFC 8571 §2.2).
	MinDelay *uint32
}

// ASLA is an Application-Specific Link Attributes TLV (RFC 9294 §2).
type ASLA struct {
	Applications ApplicationMask
	Attributes   LinkAttributes
}

// merge fills unset attributes from other, preserving existing values.
// RFC 8919 §4.2 recommends the lowest-numbered LSP's advertisement;
// Pola uses the ASLA TLV order in the BGP-LS attribute.
func (a *LinkAttributes) merge(other LinkAttributes) {
	if a.Affinity == nil || (!a.AffinityExtended && other.AffinityExtended) {
		a.Affinity, a.AffinityExtended = other.Affinity, other.AffinityExtended
	}

	if a.SRLGs == nil {
		a.SRLGs = other.SRLGs
	}

	if a.TEMetric == nil {
		a.TEMetric = other.TEMetric
	}

	if a.Delay == nil {
		a.Delay = other.Delay
	}

	if a.MinDelay == nil {
		a.MinDelay = other.MinDelay
	}
}

// ErrMalformedASLA indicates that an ASLA TLV could not be decoded.
var ErrMalformedASLA = errors.New("link has a malformed application-specific attributes TLV")

// FlexAlgoAttributes returns link attributes for Flex-Algo path computation.
//
// Flex-Algo uses ASLA attributes rather than top-level BGP-LS TLVs, which
// are reserved for RSVP-TE (RFC 9350 §12, RFC 9294 §3). IS-IS legacy
// attributes are carried in ASLAs with the L-flag set (RFC 9294 §4).
//
// Flex-Algo ASLAs take precedence over ASLAs with empty application masks,
// which apply only when no Flex-Algo ASLA is present (RFC 8919 §4.2).
func (l *LsLink) FlexAlgoAttributes() (LinkAttributes, error) {
	if l.ASLAMalformed {
		return LinkAttributes{}, ErrMalformedASLA
	}

	var attrs LinkAttributes

	explicit := false

	for _, a := range l.ASLA {
		if a != nil && a.Applications.HasStandard(StandardAppFlexAlgo) {
			attrs.merge(a.Attributes)

			explicit = true
		}
	}

	if explicit {
		return attrs, nil
	}

	for _, a := range l.ASLA {
		if a != nil && a.Applications.IsEmpty() {
			attrs.merge(a.Attributes)
		}
	}

	return attrs, nil
}

// FlexAlgoMetric returns the metric minimized by a Flex-Algo with the given
// Metric-Type (RFC 9350 §5.1). IGP metrics come from the top-level BGP-LS
// attribute; TE and minimum delay come from FlexAlgoAttributes.
func (l *LsLink) FlexAlgoMetric(metricType MetricType) (uint32, error) {
	if metricType == IGPMetric {
		return l.Metric(IGPMetric)
	}

	attrs, err := l.FlexAlgoAttributes()
	if err != nil {
		return 0, err
	}

	var value *uint32

	switch metricType {
	case TEMetric:
		value = attrs.TEMetric
	case MinDelayMetric:
		value = attrs.MinDelay
	default:
		return 0, fmt.Errorf("metric %s is not a Flex-Algo metric", metricType)
	}

	if value == nil {
		return 0, fmt.Errorf("metric %s not advertised for Flex-Algo", metricType)
	}

	return *value, nil
}
