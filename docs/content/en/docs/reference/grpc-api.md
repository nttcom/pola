---
title: gRPC API
linkTitle: gRPC API
weight: 30
description: The PCEService gRPC API served by polad, its semantics, and its errors.
---

`polad` serves `api.pola.v1.PCEService` on `global.grpcServer`.
See [`api/pola/v1/pola.proto`]({{< repo-url "api/pola/v1/pola.proto" >}}) for message and field definitions, [pkg.go.dev](https://pkg.go.dev/github.com/nttcom/pola/api/pola/v1) for the generated Go code, and the [Go client example]({{< repo-url "examples/grpc/go" "tree" >}}) in the repository.

The API uses plaintext gRPC with no authentication. Expose it only on loopback or a trusted network.

## RPCs

| RPC | Description |
| --- | ----------- |
| `CreateSRPolicy` | Send PCUpd to a matching LSP if one exists; otherwise create the SR Policy with PCInitiate. |
| `DeleteSRPolicy` | Delete a matching LSP with a PCInitiate carrying the R flag. Requires `peer_addr`, `color`, `endpoint`, and `policy_name`. |
| `GetSessionList` | List PCEP sessions with state, timers, and capabilities. Message counters are included when `include_stats` is set. |
| `GetSRPolicyList` | List the LSPs reported by each session. |
| `GetTED` | Return the TED. `enabled` is false when the TED is disabled. When enabled, the node list is empty until initial synchronization completes. |
| `DeleteSession` | Send Close to a PCEP session and remove it. |

The fields of `CreateSRPolicyRequest` correspond to the [policy file]({{< ref "/docs/user/sr-policies#policy-file" >}}) of the CLI, plus `no_sid_validate`.

## Semantics

- `CreateSRPolicy` and `DeleteSRPolicy` return once the PCEP message is sent, not when the PCC acts on it. A later PCErr from the PCC is not reported to the caller; `polad` logs it at `debug` level. Poll `GetSRPolicyList` to confirm the result.
- Both require the session to be `up` with LSP-DB synchronization finished.
- An LSP matches by session, color, and endpoint. `policy_name` is not compared; it is used only as the symbolic name in the PCEP message. If multiple LSPs match, the selection is unspecified.
- `CreateSRPolicy` resolves and validates the request against the current TED before looking up the session, so TED errors are reported before `PCEP_SESSION_NOT_FOUND`.
- `preference` `0` means `100`.
- `asn` is required with the router-ID form or a dynamic path, and must match the TED's AS number for a dynamic path. `endpoint_family` is valid only with the router-ID form.
- `usidMode` in `polad.yaml` applies to SRv6 segments in explicit segment lists; see [SRv6]({{< ref "/docs/user/srv6#full-sid-and-usid" >}}).
- LSP state is held in memory and is not persisted across `polad` restarts.
- For v1 compatibility, SID-absent SR-MPLS segments use `sid` `"0"`. Requests with `sid_absent` and no `data_plane` are treated as SR-MPLS. This compatibility behavior will be removed in v2, which requires an empty `sid` and an explicit `data_plane`.

## Errors

Failures are gRPC status errors with an `ErrorInfo` detail whose domain is `pola` and whose reason is one of:

| gRPC code | Reasons |
| --------- | ------- |
| `InvalidArgument` | `INVALID_REQUEST` |
| `FailedPrecondition` | `TED_DISABLED`, `TED_NOT_SYNCED`, `TED_DATA_INCOMPLETE`, `DESTINATION_UNREACHABLE`, `METRIC_NOT_CARRIED`, `PCEP_SESSION_NOT_SYNCED`, `SID_VALIDATION_FAILED` |
| `NotFound` | `PCEP_SESSION_NOT_FOUND`, `SR_POLICY_NOT_FOUND` |
| `Internal` | `PCEP_REQUEST_FAILED`, `PATH_COMPUTATION_FAILED` |

[Troubleshooting]({{< ref "/docs/user/troubleshooting#errors-from-pola-sr-policy-add-and-delete" >}}) lists typical causes for each reason.

To change the API, see [Changing the gRPC API]({{< ref "/docs/developer/testing#changing-the-grpc-api" >}}).
