// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
)

// srPolicyAssociationID is the fixed Association ID of an SR Policy
// Association (RFC 9862 §4.4).
const srPolicyAssociationID uint16 = 1

// srPolicyIdentifier is the <Headend, Color, Endpoint> tuple (RFC 9862 §4.1).
type srPolicyIdentifier struct {
	headend  netip.Addr
	color    uint32
	endpoint netip.Addr
}

// candidatePathIdentifier is the SR Policy Candidate Path Identifier
// (RFC 9862 §4.2).
type candidatePathIdentifier struct {
	protocolOrigin uint8
	originatorASN  uint32
	originatorAddr netip.Addr
	discriminator  uint32
}

// srpaBinding records the identifiers an LSP reported in its SR Policy
// Association.
type srpaBinding struct {
	policy srPolicyIdentifier
	cpath  candidatePathIdentifier
}

// srpaViolation is an RFC 9862 SR Policy Association error found in a report.
type srpaViolation struct {
	errorType  uint8
	errorValue uint8
	reason     string
}

// validateSRPolicyAssociation enforces the RFC 9862 §4 SR Policy Association
// rules on a state report. On a violation it sends the PCErr the RFC
// requires and returns an error so that the report is not processed.
// The caller must hold reportMu.
func (ss *Session) validateSRPolicyAssociation(sr *pcep.StateReport) error {
	plspID := sr.LSPObject.PlspID

	// The end-of-synchronization marker describes no LSP (RFC 8231 §5.6).
	if plspID == 0 {
		return nil
	}

	// A removed LSP no longer holds its identifiers.
	if sr.LSPObject.RFlag {
		delete(ss.srpaBindings, plspID)
		return nil
	}

	v, binding := ss.checkSRPolicyAssociation(sr)
	if v == nil {
		if binding != nil {
			if ss.srpaBindings == nil {
				ss.srpaBindings = make(map[uint32]srpaBinding)
			}

			ss.srpaBindings[plspID] = *binding
		}

		return nil
	}

	ss.logger.Warn("Rejected state report with an invalid SR Policy Association",
		logger.Uint32("plspID", plspID),
		logger.Uint8("error-Type", v.errorType),
		logger.Uint8("error-value", v.errorValue),
		logger.String("reason", v.reason))

	if err := ss.SendPCErr(v.errorType, v.errorValue); err != nil {
		return fmt.Errorf("failed to send PCErr (%d, %d) for PlspID %d: %w", v.errorType, v.errorValue, plspID, err)
	}

	return fmt.Errorf("rejected state report for PlspID %d: %s (PCErr %d, %d)", plspID, v.reason, v.errorType, v.errorValue)
}

func violation(errorType, errorValue uint8, reason string) *srpaViolation {
	return &srpaViolation{errorType: errorType, errorValue: errorValue, reason: reason}
}

// checkSRPolicyAssociation returns the violation found in sr, if any.
// Otherwise it returns the binding to record, or nil when sr carries no
// SR Policy Association.
func (ss *Session) checkSRPolicyAssociation(sr *pcep.StateReport) (*srpaViolation, *srpaBinding) {
	var srpas []*pcep.AssociationObject

	for _, assoc := range sr.AssociationObjects {
		if assoc != nil && assoc.AssocType == pcep.AssocTypeSRPolicyAssociation {
			srpas = append(srpas, assoc)
		}
	}

	if len(srpas) == 0 {
		if ss.requiresSRPolicyAssociation(sr) {
			return violation(pcepErrorTypeMandatoryObjectMissing, pcepErrorValueMissingSRPolicyAssociation,
				"SR Policy LSP without an SR Policy Association (RFC 9862 §4)"), nil
		}

		return nil, nil
	}

	// An LSP belongs to at most one SR Policy Association (RFC 9862 §4).
	for _, other := range srpas[1:] {
		if !sameAssociationGroup(srpas[0], other) {
			return violation(pcepErrorTypeAssociationError, pcepErrorValueCannotJoinAssociationGroup,
				"LSP joins more than one SR Policy Association (RFC 9862 §4)"), nil
		}
	}

	binding, v := bindingFromAssociation(srpas[0], sr.LSPObject.SrcAddr)
	if v != nil {
		return v, nil
	}

	if v := ss.checkBindingConflicts(sr.LSPObject.PlspID, binding); v != nil {
		return v, nil
	}

	return nil, &binding
}

// bindingFromAssociation checks the association parameters (RFC 9862 §4.4)
// and mandatory TLVs (RFC 9862 §4.5) of an SR Policy Association.
func bindingFromAssociation(assoc *pcep.AssociationObject, tunnelSender netip.Addr) (srpaBinding, *srpaViolation) {
	policy, reason, ok := policyIdentifierFromAssociation(assoc, tunnelSender)
	if !ok {
		return srpaBinding{}, violation(pcepErrorTypeAssociationError, pcepErrorValueSRPolicyIdentifierMismatch, reason)
	}

	cpath := assoc.CandidatePathIdentifier()
	if cpath == nil {
		return srpaBinding{}, violation(pcepErrorTypeMandatoryObjectMissing, pcepErrorValueMissingSRPolicyMandatoryTLV,
			"SR Policy Association without the SRPOLICY-CPATH-ID TLV (RFC 9862 §4.5)")
	}

	return srpaBinding{
		policy: policy,
		cpath: candidatePathIdentifier{
			protocolOrigin: cpath.ProtocolOrigin,
			originatorASN:  cpath.OriginatorASN,
			originatorAddr: cpath.OriginatorAddr,
			discriminator:  cpath.Discriminator,
		},
	}, nil
}

// checkBindingConflicts compares binding with the identifiers already
// reported on this session.
func (ss *Session) checkBindingConflicts(plspID uint32, binding srpaBinding) *srpaViolation {
	// Identifiers must not change for the lifetime of the session
	// (RFC 9862 §4.1, §4.2).
	if prev, ok := ss.srpaBindings[plspID]; ok {
		if prev.policy != binding.policy {
			return violation(pcepErrorTypeAssociationError, pcepErrorValueSRPolicyIdentifierMismatch,
				"SR Policy Identifier changed during the session (RFC 9862 §4.1)")
		}

		if prev.cpath != binding.cpath {
			return violation(pcepErrorTypeAssociationError, pcepErrorValueSRPolicyCandidatePathIDMismatch,
				"SR Policy Candidate Path Identifier changed during the session (RFC 9862 §4.2)")
		}
	}

	// Candidate Paths of one SR Policy must have distinct identifiers
	// (RFC 9862 §4.2).
	for otherID, other := range ss.srpaBindings {
		if otherID != plspID && other == binding {
			return violation(pcepErrorTypeAssociationError, pcepErrorValueSRPolicyCandidatePathIDMismatch,
				fmt.Sprintf("SR Policy Candidate Path Identifier already used by PlspID %d (RFC 9862 §4.2)", otherID))
		}
	}

	return nil
}

// requiresSRPolicyAssociation reports whether the PCC had to assign an SR
// Policy Association to the reported LSP (RFC 9862 §4): the PCC originated
// an SR Policy LSP on a session that negotiated the association, whether or
// not the PCC also advertised a legacy vendor association type.
func (ss *Session) requiresSRPolicyAssociation(sr *pcep.StateReport) bool {
	if sr.LSPObject.CFlag {
		return false
	}

	if !pcep.SRPolicyAssociationNegotiated(ss.AdvertisedCapabilities(), ss.ReceivedCapabilities()) {
		return false
	}

	return isSRPolicyLSP(sr)
}

// isSRPolicyLSP reports whether sr describes an SR path. A PCC must signal a
// non-RSVP-TE path setup type in the SRP object (RFC 8408 §5); an SR-ERO or
// SRv6-ERO subobject is accepted when the PATH-SETUP-TYPE TLV is absent.
func isSRPolicyLSP(sr *pcep.StateReport) bool {
	if sr.SrpObject != nil {
		if pst, ok := sr.SrpObject.PathSetupType(); ok {
			return pst == pcep.PathSetupTypeSRTE || pst == pcep.PathSetupTypeSRv6TE
		}
	}

	if sr.EroObject == nil {
		return false
	}

	return slices.ContainsFunc(sr.EroObject.EroSubobjects, func(so pcep.EroSubobject) bool {
		switch so.(type) {
		case *pcep.SREroSubobject, *pcep.SRv6EroSubobject:
			return true
		default:
			return false
		}
	})
}

// policyIdentifierFromAssociation checks the association parameters of an
// SR Policy Association (RFC 9862 §4.4) and returns its SR Policy Identifier.
// tunnelSender is the headend address from the LSP-IDENTIFIERS TLV
// (RFC 8231 §7.3.1), or the zero Addr if the TLV is absent.
func policyIdentifierFromAssociation(assoc *pcep.AssociationObject, tunnelSender netip.Addr) (srPolicyIdentifier, string, bool) {
	if assoc.AssocID != srPolicyAssociationID {
		return srPolicyIdentifier{}, fmt.Sprintf("Association ID is %d, not %d (RFC 9862 §4.4)",
			assoc.AssocID, srPolicyAssociationID), false
	}

	if !assoc.AssocSrc.IsValid() || assoc.AssocSrc.IsUnspecified() {
		return srPolicyIdentifier{}, "Association Source does not carry a headend address (RFC 9862 §4.4)", false
	}

	// The Association Source is the headend (RFC 9862 §4.4). The
	// LSP-IDENTIFIERS Tunnel Sender Address is the only headend address the
	// PCC reports; it can be compared only within the same address family.
	if tunnelSender.IsValid() && tunnelSender.Is4() == assoc.AssocSrc.Is4() && tunnelSender != assoc.AssocSrc {
		return srPolicyIdentifier{}, fmt.Sprintf("Association Source %s is not the headend %s (RFC 9862 §4.4)",
			assoc.AssocSrc, tunnelSender), false
	}

	ext := assoc.ExtendedAssociationID()
	if ext == nil {
		return srPolicyIdentifier{}, "SR Policy Association without the Extended Association ID TLV (RFC 9862 §4.4)", false
	}

	if ext.Color == 0 {
		return srPolicyIdentifier{}, "SR Policy color is zero (RFC 9862 §4.4)", false
	}

	if !ext.Endpoint.IsValid() {
		return srPolicyIdentifier{}, "Extended Association ID TLV without an endpoint (RFC 9862 §4.4)", false
	}

	return srPolicyIdentifier{headend: assoc.AssocSrc, color: ext.Color, endpoint: ext.Endpoint}, "", true
}

// sameAssociationGroup reports whether a and b identify the same association
// group (RFC 8697 §6.1.4, RFC 9862 §4).
func sameAssociationGroup(a, b *pcep.AssociationObject) bool {
	if a.AssocType != b.AssocType || a.AssocID != b.AssocID || a.AssocSrc != b.AssocSrc {
		return false
	}

	extA, extB := a.ExtendedAssociationID(), b.ExtendedAssociationID()
	if extA == nil || extB == nil {
		return extA == extB
	}

	return *extA == *extB
}
