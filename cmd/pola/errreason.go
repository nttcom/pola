// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

// Command pola is the CLI client for the pola PCE.
package main

const (
	reasonTEDDisabled              = "TED_DISABLED"
	reasonTEDNotSynced             = "TED_NOT_SYNCED"
	reasonDestinationUnreach       = "DESTINATION_UNREACHABLE"
	reasonMetricNotCarried         = "METRIC_NOT_CARRIED"
	reasonPCEPSessionNotSynced     = "PCEP_SESSION_NOT_SYNCED"
	reasonPCEPSessionNotFound      = "PCEP_SESSION_NOT_FOUND"
	reasonSIDValidationFailed      = "SID_VALIDATION_FAILED"
	reasonFlexAlgoDefNotFound      = "FLEX_ALGO_DEFINITION_NOT_FOUND"
	reasonFlexAlgoUnsupported      = "FLEX_ALGO_UNSUPPORTED"
	reasonFlexAlgoNotParticipating = "FLEX_ALGO_NOT_PARTICIPATING"
)
