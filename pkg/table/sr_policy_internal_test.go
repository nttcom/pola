// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package table

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsNodeSIDBehavior(t *testing.T) {
	t.Parallel()

	tests := []struct {
		behavior uint16
		want     bool
	}{
		{0x0000, false}, // reserved
		{BehaviorEND, true},
		{0x0003, true}, // End with USP
		{BehaviorENDPSPUSP, true},
		{0x0005, false}, // End.X
		{0x0012, false}, // End.DT6
		{0x001B, false},
		{BehaviorENDUSDFirst, true},
		{BehaviorENDUSDLast, true},
		{0x0020, false},
		{BehaviorUNFirst, true},
		{BehaviorUNLast, true},
		{BehaviorUNLast + 1, false},
		{BehaviorOpaque, false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("0x%04X", tt.behavior), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isNodeSIDBehavior(tt.behavior))
		})
	}
}
