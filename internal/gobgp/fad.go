// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package gobgp

import (
	"errors"
	"fmt"
	"slices"

	"github.com/nttcom/pola/pkg/table"
)

// GoBGP's API omits unknown FAD sub-TLVs. Inspect the raw BGP-LS
// attribute to verify that the entire FAD is understood (RFC 9350 §5.3).
const (
	tlvTypeFAD = 1039 // RFC 9351 §3

	fadHeaderLen = 4 // Algorithm, Metric-Type, Calc-Type, Priority

	fadSubTLVExcludeAny  = 1040 // RFC 9351 §3.1
	fadSubTLVIncludeAny  = 1041 // RFC 9351 §3.2
	fadSubTLVIncludeAll  = 1042 // RFC 9351 §3.3
	fadSubTLVFlags       = 1043 // RFC 9351 §3.4
	fadSubTLVExcludeSRLG = 1045 // RFC 9351 §3.5
	fadSubTLVUnsupported = 1046 // RFC 9351 §3.6

	// fadFlagM is the only accepted FAD flag and has no effect on computation
	// (RFC 9350 §6.4 and §7.4).
	fadFlagM byte = 0x80
)

// flexAlgoUnsupportedFromAttributes inspects FAD TLVs in a Node NLRI's
// serialized path attributes.
func flexAlgoUnsupportedFromAttributes(pattrs [][]byte) (map[table.Algorithm][]string, error) {
	for _, raw := range pattrs {
		tlvs, ok, err := lsAttributeValue(raw)
		if err != nil {
			return nil, err
		}

		if ok {
			return parseFADs(tlvs)
		}
	}

	return nil, errors.New("BGP-LS attribute is not available")
}

// multipleFADReason explains why multiple FAD TLVs for one algorithm are
// rejected: BGP-LS does not preserve the protocol-specific ordering needed
// to reconstruct the original definition (RFC 9350 §6, RFC 9351 §3).
func multipleFADReason(n int) string {
	return fmt.Sprintf("%d FAD TLVs for the algorithm; the definition cannot be reconstructed from BGP-LS", n)
}

func parseFADs(tlvs []byte) (map[table.Algorithm][]string, error) {
	out := map[table.Algorithm][]string{}
	counts := map[table.Algorithm]int{}

	err := splitTLVs(tlvs, func(tlvType uint16, value []byte) error {
		if tlvType != tlvTypeFAD {
			return nil
		}

		if len(value) < fadHeaderLen {
			return errors.New("FAD TLV is truncated")
		}

		algo := table.Algorithm(value[0])

		reasons, err := fadSubTLVReasons(value[fadHeaderLen:])
		if err != nil {
			return err
		}

		// Keep clean FADs so absence indicates that no definition was advertised.
		out[algo] = append(out[algo], reasons...)
		counts[algo]++

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse FAD: %w", err)
	}

	for algo, n := range counts {
		if n > 1 {
			out[algo] = append(out[algo], multipleFADReason(n))
		}
	}

	return out, nil
}

// fadSubTLVReasons reports why a FAD's sub-TLVs make it unusable.
func fadSubTLVReasons(subTLVs []byte) ([]string, error) {
	var (
		reasons []string
		seen    []uint16
	)

	err := splitTLVs(subTLVs, func(subType uint16, value []byte) error {
		switch subType {
		case fadSubTLVExcludeAny, fadSubTLVIncludeAny, fadSubTLVIncludeAll,
			fadSubTLVFlags, fadSubTLVExcludeSRLG, fadSubTLVUnsupported:
		default:
			reasons = append(reasons, fmt.Sprintf("unknown FAD sub-TLV %d", subType))
			return nil
		}

		// Reject duplicates; GoBGP may silently keep or merge them (RFC 9350 §6.1-§6.5).
		if slices.Contains(seen, subType) {
			reasons = append(reasons, fmt.Sprintf("FAD sub-TLV %d appears more than once", subType))
			return nil
		}

		seen = append(seen, subType)

		switch subType {
		case fadSubTLVUnsupported:
			reasons = append(reasons, unsupportedSubTLVReason(value))
		case fadSubTLVFlags:
			if hasUnsupportedFlagBits(value) {
				reasons = append(reasons, fmt.Sprintf("unsupported FAD flag bits in %#x", value))
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return reasons, nil
}

// unsupportedSubTLVReason describes the FAD Unsupported sub-TLV (RFC 9351 §3.6).
// The type width varies by protocol, so report the raw type list.
func unsupportedSubTLVReason(value []byte) string {
	if len(value) == 0 {
		return "FAD Unsupported sub-TLV present"
	}

	return fmt.Sprintf("FAD Unsupported sub-TLV present (protocol-id %d, types %#x)", value[0], value[1:])
}

// hasUnsupportedFlagBits reports whether any flag other than the M-flag is set.
// All advertised bits must be checked (RFC 9350 §6.4 and §7.4).
func hasUnsupportedFlagBits(flags []byte) bool {
	for i, b := range flags {
		if i == 0 {
			b &^= fadFlagM
		}

		if b != 0 {
			return true
		}
	}

	return false
}

// applyFlexAlgoUnsupported marks FADs as unsupported when their raw
// BGP-LS representation is missing, malformed, or unusable.
func applyFlexAlgoUnsupported(node *table.LsNode, pattrs [][]byte) {
	if len(node.FlexAlgoDefs) == 0 {
		return
	}

	reasons, err := flexAlgoUnsupportedFromAttributes(pattrs)

	for algo, def := range node.FlexAlgoDefs {
		switch {
		case err != nil:
			def.Unsupported = append(def.Unsupported, fmt.Sprintf("FAD content could not be verified: %v", err))
		default:
			r, found := reasons[algo]
			if !found {
				def.Unsupported = append(def.Unsupported,
					"FAD content could not be verified: not in the raw BGP-LS attribute")
			}

			// Preserve API reasons and add non-duplicate raw reasons.
			for _, reason := range r {
				if !slices.Contains(def.Unsupported, reason) {
					def.Unsupported = append(def.Unsupported, reason)
				}
			}
		}
	}
}
