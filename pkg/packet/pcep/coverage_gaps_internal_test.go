// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package pcep

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/table"
)

func TestCapabilityMarkerMethods(t *testing.T) {
	t.Parallel()

	caps := []CapabilityInterface{
		&VendorInformation{},
		&StatefulPCECapability{},
		&LSPDBVersion{},
		&SRPCECapability{},
		&SRv6PCECapability{},
		&MultipathCapability{},
		&PathSetupTypeCapability{},
		&AssocTypeList{},
		&SRPolicyCapability{},
		&UnknownTLV{},
	}

	for _, c := range caps {
		assert.NotPanics(t, c.isCapability)
	}
}

func TestPCErrMessage_DecodeFromBytes_IgnoresUnsupportedObjectClass(t *testing.T) {
	t.Parallel()

	errObj := &ErrorObject{ObjectType: ObjectTypeErrorError, ErrorType: 1, ErrorValue: 1}
	errBytes, err := errObj.Serialize()
	require.NoError(t, err)

	// A CLOSE object is not a PCErr member; RFC 5440 §6.7 says to ignore it.
	unsupported := NewCommonObjectHeader(ObjectClassClose, ObjectTypeCloseClose, 8).Serialize()
	unsupported = AppendByteSlices(unsupported, []uint8{0, 0, 0, 1})

	var m PCErrMessage
	require.NoError(t, m.DecodeFromBytes(AppendByteSlices(unsupported, errBytes)))
	assert.Len(t, m.Errors, 1)
}

func srv6BadSIDPolicy() table.SRPolicy {
	return table.SRPolicy{
		Name:        "bad",
		Headend:     netip.MustParseAddr("2001:db8::1"),
		Endpoint:    netip.MustParseAddr("2001:db8::2"),
		SegmentList: []table.Segment{table.SegmentSRv6{}}, // invalid (zero) SID
	}
}

func TestNewPCInitiateMessage_EroError(t *testing.T) {
	t.Parallel()

	_, err := NewPCInitiateMessage(1, srv6BadSIDPolicy())
	assert.Error(t, err)
}

func TestNewPCUpdMessage_EroError(t *testing.T) {
	t.Parallel()

	_, err := NewPCUpdMessage(1, srv6BadSIDPolicy())
	assert.Error(t, err)
}

func TestPCInitiateMessage_Serialize_VendorInformationError(t *testing.T) {
	t.Parallel()

	m := &PCInitiateMessage{
		SrpObject:               &SrpObject{},
		LSPObject:               &LSPObject{},
		VendorInformationObject: &VendorInformationObject{TLVs: []TLVInterface{&UnknownTLV{Value: make([]byte, 65536)}}},
	}
	_, err := m.Serialize()
	assert.Error(t, err)
}

func TestPCUpdMessage_Serialize_MessageLengthOverflow(t *testing.T) {
	t.Parallel()

	// 8190 * 8 + 4 = 65524 bytes of ERO fits in one object but not in a message.
	subobjects := make([]EroSubobject, 8190)
	for i := range subobjects {
		subobjects[i] = &SREroSubobject{
			SubobjectType: SubobjectTypeEROSR,
			NAIType:       NAITypeSRAbsent,
			FFlag:         true,
			Segment:       table.NewSegmentSRMPLS(16001),
		}
	}

	m := &PCUpdMessage{
		SrpObject: &SrpObject{},
		LSPObject: &LSPObject{},
		EroObject: &EroObject{ObjectType: ObjectTypeEROExplicitRoute, EroSubobjects: subobjects},
	}
	_, err := m.Serialize()
	assert.ErrorContains(t, err, "exceeds")
}
