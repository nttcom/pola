// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package gobgp

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/nttcom/pola/pkg/table"
)

// GoBGP does not decode the Application-Specific Link Attributes TLV;
// parse the TLV from the raw BGP-LS attribute.
const (
	pathAttrFlagExtendedLength = 0x10
	pathAttrTypeLS             = 29 // RFC 7752 §3.3

	tlvTypeASLA          = 1122 // RFC 9294 §2
	tlvTypeAdminGroup    = 1088 // RFC 7752 §3.3.2
	tlvTypeTEMetric      = 1092
	tlvTypeSRLG          = 1096
	tlvTypeLinkDelay     = 1114 // RFC 8571 §2.1
	tlvTypeMinMaxDelay   = 1115 // RFC 8571 §2.2
	tlvTypeExtAdminGroup = 1173 // RFC 9104 §3

	tlvHeaderLen  = 4
	aslaHeaderLen = 4

	linkDelayLen   = 4 // RFC 8571 §2.1
	minMaxDelayLen = 8 // RFC 8571 §2.2

	// delayAnomalousFlag is the A bit of the delay TLVs (RFC 8571 §2).
	delayAnomalousFlag = 0x80
)

// linkASLAFromAttributes extracts ASLA TLVs from a Link NLRI's serialized
// path attributes.
func linkASLAFromAttributes(pattrs [][]byte) ([]*table.ASLA, error) {
	for _, raw := range pattrs {
		tlvs, ok, err := lsAttributeValue(raw)
		if err != nil {
			return nil, err
		}

		if ok {
			return parseASLATLVs(tlvs)
		}
	}

	return nil, nil
}

// lsAttributeValue returns the TLVs of a serialized BGP-LS path attribute.
func lsAttributeValue(raw []byte) (value []byte, isLS bool, err error) {
	const baseLen = 3

	if len(raw) < baseLen {
		return nil, false, errors.New("path attribute is truncated")
	}

	if raw[1] != pathAttrTypeLS {
		return nil, false, nil
	}

	length, offset := int(raw[2]), baseLen

	if raw[0]&pathAttrFlagExtendedLength != 0 {
		if len(raw) < baseLen+1 {
			return nil, false, errors.New("BGP-LS attribute header is truncated")
		}

		length, offset = int(binary.BigEndian.Uint16(raw[2:4])), baseLen+1
	}

	if len(raw)-offset != length {
		return nil, false, fmt.Errorf("BGP-LS attribute length %d does not match its %d value octets", length, len(raw)-offset)
	}

	return raw[offset:], true, nil
}

// splitTLVs splits a sequence of BGP-LS TLVs (RFC 7752 §3.1).
func splitTLVs(b []byte, visit func(tlvType uint16, value []byte) error) error {
	for len(b) > 0 {
		if len(b) < tlvHeaderLen {
			return errors.New("TLV header is truncated")
		}

		tlvType, length := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < tlvHeaderLen+length {
			return fmt.Errorf("TLV %d is truncated", tlvType)
		}

		if err := visit(tlvType, b[tlvHeaderLen:tlvHeaderLen+length]); err != nil {
			return err
		}

		b = b[tlvHeaderLen+length:]
	}

	return nil
}

func parseASLATLVs(tlvs []byte) ([]*table.ASLA, error) {
	var aslas []*table.ASLA

	err := splitTLVs(tlvs, func(tlvType uint16, value []byte) error {
		if tlvType != tlvTypeASLA {
			return nil
		}

		asla, err := parseASLA(value)
		if err != nil {
			return err
		}

		// An oversized mask is ignored as a whole (RFC 8919 §4.2).
		if asla != nil {
			aslas = append(aslas, asla)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse BGP-LS attribute: %w", err)
	}

	return aslas, nil
}

// maxMaskLen is the longest application bit mask accepted by RFC 8919 §4.2.
const maxMaskLen = 8

func parseASLA(value []byte) (*table.ASLA, error) {
	if len(value) < aslaHeaderLen {
		return nil, errors.New("ASLA TLV is truncated")
	}

	sabmLen, udabmLen := int(value[0]), int(value[1])
	if sabmLen > maxMaskLen || udabmLen > maxMaskLen {
		return nil, nil //nolint:nilnil // ignoring the TLV is the specified behavior
	}

	if sabmLen%4 != 0 || udabmLen%4 != 0 {
		return nil, fmt.Errorf("ASLA mask lengths %d and %d are not multiples of 4", sabmLen, udabmLen)
	}

	if len(value) < aslaHeaderLen+sabmLen+udabmLen {
		return nil, errors.New("ASLA application bit masks are truncated")
	}

	rest := value[aslaHeaderLen:]
	asla := &table.ASLA{Applications: table.ApplicationMask{
		Standard:    append([]byte(nil), rest[:sabmLen]...),
		UserDefined: append([]byte(nil), rest[sabmLen:sabmLen+udabmLen]...),
	}}

	dec := attributeDecoder{attrs: &asla.Attributes}

	err := splitTLVs(rest[sabmLen+udabmLen:], dec.decode)
	if err != nil {
		return nil, fmt.Errorf("ASLA sub-TLV: %w", err)
	}

	return asla, nil
}

// attributeDecoder decodes one ASLA's link attributes, skipping unused
// sub-TLVs. The first occurrence wins (RFC 8919 §4.2).
type attributeDecoder struct {
	attrs *table.LinkAttributes
}

func (d *attributeDecoder) decode(tlvType uint16, v []byte) error {
	switch tlvType {
	case tlvTypeAdminGroup:
		return d.adminGroup(v)
	case tlvTypeExtAdminGroup:
		return d.extendedAdminGroup(v)
	case tlvTypeSRLG:
		words, err := uint32s(v, "SRLG")
		if err != nil {
			return err
		}

		if d.attrs.SRLGs == nil {
			d.attrs.SRLGs = words
		}
	case tlvTypeTEMetric:
		value, err := exactUint32(v, "TE default metric")
		if err != nil {
			return err
		}

		setOnce(&d.attrs.TEMetric, value)
	case tlvTypeLinkDelay:
		return d.delay(&d.attrs.Delay, v, linkDelayLen, "unidirectional link delay")
	case tlvTypeMinMaxDelay:
		return d.delay(&d.attrs.MinDelay, v, minMaxDelayLen, "min/max unidirectional link delay")
	}

	return nil
}

func (d *attributeDecoder) adminGroup(v []byte) error {
	value, err := exactUint32(v, "administrative group")
	if err != nil {
		return err
	}

	if d.attrs.Affinity == nil {
		d.attrs.Affinity = table.Affinity{value}
	}

	return nil
}

func (d *attributeDecoder) extendedAdminGroup(v []byte) error {
	words, err := uint32s(v, "extended administrative group")
	if err != nil {
		return err
	}

	if len(words) == 0 {
		return errors.New("extended administrative group is empty")
	}

	if !d.attrs.AffinityExtended {
		d.attrs.Affinity, d.attrs.AffinityExtended = table.Affinity(words), true
	}

	return nil
}

// delay decodes a delay TLV, ignoring anomalous values (A bit).
func (d *attributeDecoder) delay(dst **uint32, v []byte, wantLen int, what string) error {
	if len(v) != wantLen {
		return fmt.Errorf("%s has length %d", what, len(v))
	}

	if v[0]&delayAnomalousFlag == 0 {
		setOnce(dst, delay24(v[1:4]))
	}

	return nil
}

func exactUint32(v []byte, what string) (uint32, error) {
	if len(v) != 4 { //nolint:mnd // a 32-bit value
		return 0, fmt.Errorf("%s has length %d", what, len(v))
	}

	return binary.BigEndian.Uint32(v), nil
}

func uint32s(v []byte, what string) ([]uint32, error) {
	if len(v)%4 != 0 {
		return nil, fmt.Errorf("%s length %d is not a multiple of 4", what, len(v))
	}

	words := make([]uint32, 0, len(v)/4)
	for i := 0; i < len(v); i += 4 {
		words = append(words, binary.BigEndian.Uint32(v[i:]))
	}

	return words, nil
}

func delay24(b []byte) uint32 {
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}

func setOnce(dst **uint32, v uint32) {
	if *dst == nil {
		*dst = &v
	}
}
