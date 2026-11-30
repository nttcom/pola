// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

// Package pcep implements PCEP (RFC 5440) message and object encoding and decoding.
package pcep

import "slices"

// CapabilityInterface identifies TLVs valid in an OPEN object's capability list.
type CapabilityInterface interface {
	TLVInterface
	isCapability()
}

// polaStatefulCapability returns Pola's Stateful PCE Capability.
func polaStatefulCapability() *StatefulPCECapability {
	return &StatefulPCECapability{
		LSPUpdateCapability:            true,
		IncludeDBVersion:               false,
		LSPInstantiationCapability:     true,
		TriggeredResync:                false,
		DeltaLSPSyncCapability:         false,
		TriggeredInitialSync:           false,
		P2mpCapability:                 false,
		P2mpLSPUpdateCapability:        false,
		P2mpLSPInstantiationCapability: false,
		LSPSchedulingCapability:        false,
		PdLSPCapability:                false,
		ColorCapability:                true,
		PathRecomputationCapability:    false,
		StrictPathCapability:           false,
		Relax:                          false,
	}
}

// polaPathSetupTypeCapability returns Pola's supported path setup types.
func polaPathSetupTypeCapability() *PathSetupTypeCapability {
	return &PathSetupTypeCapability{
		PathSetupTypes: Psts{PathSetupTypeSRTE, PathSetupTypeSRv6TE},
		SubTLVs: []TLVInterface{
			&SRPCECapability{HasUnlimitedMaxSIDDepth: true},
			&SRv6PCECapability{},
		},
	}
}

// polaAssocTypeList returns the IANA-assigned SR Policy Association type.
// Legacy Cisco (0x14) and Juniper (0xffe1) values are handled separately
// after the peer's OPEN is received.
func polaAssocTypeList() *AssocTypeList {
	return &AssocTypeList{
		AssocTypes: []AssocType{AssocTypeSRPolicyAssociation},
	}
}

// PolaAssocTypes returns the Association Types Pola advertises in its OPEN.
func PolaAssocTypes() []AssocType {
	types := polaAssocTypeList().AssocTypes

	return append([]AssocType(nil), types...)
}

// polaSRPolicyCapability returns Pola's SRPOLICY-CAPABILITY (RFC 9862 §5.1),
// advertised with SR Policy Association in ASSOC-TYPE-LIST.
// Pola does not support optional SR Policy TLVs or stateless operation.
func polaSRPolicyCapability() *SRPolicyCapability {
	return &SRPolicyCapability{}
}

// polaMultipathCapability advertises support for a single path per request.
func polaMultipathCapability() *MultipathCapability {
	return NewMultipathCapability(1, false, false, false, false)
}

// FlattenCapabilities normalizes the two capability nesting forms allowed by
// RFC 8664 Appendix A. Only one level of nesting is expanded.
func FlattenCapabilities(caps []CapabilityInterface) []CapabilityInterface {
	ret := make([]CapabilityInterface, 0, len(caps))
	ret = append(ret, caps...)

	for _, c := range caps {
		if pstCap, ok := c.(*PathSetupTypeCapability); ok {
			ret = append(ret, pstCap.SubCapabilities()...)
		}
	}

	return ret
}

// DefaultCapabilities returns the capabilities Pola advertises in its OPEN.
func DefaultCapabilities() []CapabilityInterface {
	return []CapabilityInterface{
		polaStatefulCapability(),
		polaPathSetupTypeCapability(),
		polaAssocTypeList(),
		polaSRPolicyCapability(),
		polaMultipathCapability(),
	}
}

// HasColorCapability reports whether caps advertise color in
// STATEFUL-PCE-CAPABILITY (RFC 9863 §2).
func HasColorCapability(caps []CapabilityInterface) bool {
	for _, c := range caps {
		if t, ok := c.(*StatefulPCECapability); ok && t.ColorCapability {
			return true
		}
	}

	return false
}

// HasSRPolicyCapability reports whether caps include the SRPOLICY-CAPABILITY
// TLV (RFC 9862 §5.1).
func HasSRPolicyCapability(caps []CapabilityInterface) bool {
	for _, c := range caps {
		if _, ok := c.(*SRPolicyCapability); ok {
			return true
		}
	}

	return false
}

// hasAssocType reports whether caps list assocType in an ASSOC-TYPE-LIST TLV.
func hasAssocType(caps []CapabilityInterface, assocType AssocType) bool {
	for _, c := range caps {
		if t, ok := c.(*AssocTypeList); ok && slices.Contains(t.AssocTypes, assocType) {
			return true
		}
	}

	return false
}

// AdvertisesSRPolicyAssociation reports whether caps indicate SR Policy
// Association via ASSOC-TYPE-LIST (RFC 9862 §4) or SRPOLICY-CAPABILITY
// (RFC 9862 §5.1). Either indication triggers the RFC 9863 §2 COLOR TLV
// restriction.
func AdvertisesSRPolicyAssociation(caps []CapabilityInterface) bool {
	return hasAssocType(caps, AssocTypeSRPolicyAssociation) || HasSRPolicyCapability(caps)
}

// SRPolicyCapabilityExchanged reports whether both Opens carry
// SRPOLICY-CAPABILITY (RFC 9862 §5.1).
func SRPolicyCapabilityExchanged(local, peer []CapabilityInterface) bool {
	return HasSRPolicyCapability(local) && HasSRPolicyCapability(peer)
}

// SRPolicyAssociationNegotiated reports whether both Opens list SR Policy
// Association in ASSOC-TYPE-LIST (RFC 9862 §4) and carry
// SRPOLICY-CAPABILITY (RFC 9862 §5.1).
func SRPolicyAssociationNegotiated(local, peer []CapabilityInterface) bool {
	return SRPolicyCapabilityExchanged(local, peer) && SRPolicyAssociationTypeExchanged(local, peer)
}

// SRPolicyAssociationTypeExchanged reports whether both Opens list SR Policy
// Association in ASSOC-TYPE-LIST (RFC 8697 §3.4, RFC 9862 §4), regardless of
// SRPOLICY-CAPABILITY.
//
// Implementations that predate RFC 9862, such as Junos 25.2R1.9, list the
// association type but omit SRPOLICY-CAPABILITY. As an interoperability
// fallback, Pola still sends and accepts the SR Policy Association on such
// sessions; otherwise these PCCs would receive no color at all.
func SRPolicyAssociationTypeExchanged(local, peer []CapabilityInterface) bool {
	return hasAssocType(local, AssocTypeSRPolicyAssociation) &&
		hasAssocType(peer, AssocTypeSRPolicyAssociation)
}
