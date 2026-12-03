---
title: TED and CSPF
linkTitle: TED and CSPF
weight: 40
description: TED model, BGP-LS ingestion, path computation, and TED readiness.
---

User-facing behavior is described in [Traffic Engineering Database]({{< ref "/docs/user/traffic-engineering-database" >}}) and [Dynamic Paths]({{< ref "/docs/user/dynamic-paths" >}}).

## TED model

`table.LsTED` (`pkg/table/ted.go`) stores `LsNode` values keyed by IGP router ID.
Each node contains prefixes and Prefix-SIDs, the SRGB, links, SRv6 SIDs, SR-Algorithm information, and advertised FADs.

- A dual-stack node is represented by a single node.
- A link is keyed by its local and remote router IDs, the endpoint identifier for each side, and sorted multi-topology IDs. An endpoint identifier is the interface ID when present; otherwise, it is the IPv4 address, falling back to the IPv6 address.
- A link NLRI carrying both IPv4 and IPv6 addresses becomes one `LsLink`. Separate NLRIs for the same link become separate links unless their keys match. When keys match, the later NLRI replaces the earlier one; their attributes are not merged.
- Link endpoints carry IPv4 and IPv6 addresses independently. Without multi-topology IDs, CSPF uses links with an address in the plane's family; unnumbered links are usable in either family.
- With multi-topology IDs, IPv4 requires MT-ID 0 and an IPv4 address. IPv6 accepts MT-ID 2 without an address check, or MT-ID 0 with an IPv6 address unless an MT-ID 2 link to the same neighbor exists.
- Path computation runs on an *underlay plane* (`pkg/table/plane.go`), defined by an address family, a data plane, and an IGP algorithm. IPv4/SR-MPLS, IPv6/SR-MPLS, and IPv6/SRv6 are valid; IPv4/SRv6 is not. Algorithm 0 is the default SPF algorithm; 128-255 select a Flexible Algorithm (RFC 9350); 1-127 are rejected.
- `LsTED.FlexAlgoDefinition(algo)` elects the winning FAD for an algorithm across the TED (RFC 9350 §5.1). See [Flexible Algorithm]({{< ref "/docs/user/dynamic-paths#flexible-algorithm-flex-algo" >}}) for the election rule.

## Ingestion from GoBGP

`internal/gobgp` connects to GoBGP over plaintext gRPC.

1. Initial sync: `ListPath` retrieves the global BGP-LS table and converts it into `TEDElem` values (nodes, links, prefixes, and SRv6 SIDs).
2. An unfiltered Adj-RIB-In watch acts only as a trigger. Events are debounced for 5 seconds after the last event, then followed by a full `ListPath`.
3. If the watch stream breaks, the client retries every 10 seconds and refetches the table after the watch is re-established. Retries during initial watch setup do not trigger a refetch.

`Server.syncTEDLoop` (`pkg/server/server.go`) builds a new `LsTED` from each snapshot and replaces the server's pointer.
An existing `LsTED` is never mutated.

- Elements belonging to an AS other than `ted.asn` are dropped. A link is dropped if either endpoint belongs to another AS.
- A BGP-LS destination (one NLRI) must contain exactly one path, regardless of the NLRI type. Otherwise, conversion fails.
- A conversion error aborts the entire snapshot, leaving the previous TED unchanged.
- NLRIs without a BGP-LS attribute are skipped.
- The following BGP-LS information is not stored in the TED:
  - MSD and bandwidth.
  - ASLA-advertised attributes (not decoded by GoBGP).
  - The FAD Unsupported sub-TLV and FAPM (per-prefix metrics).
  - The SRv6 Locator TLV.

## CSPF

`cspf.Compute` (`pkg/cspf/cspf.go`) is the single entry point.
A request specifies the source and destination router IDs, plane, metric, and optional loose waypoints; the function runs Dijkstra and returns one node SID per hop.

- Node SID selection:
  - SR-MPLS: the first Prefix-SID for the plane's algorithm and address family.
  - SRv6: the first SRv6 SID for the plane's algorithm (exact match).
  - "First" follows the order in which GoBGP returns the elements.
- For algorithm 0, computation fails if any usable link leaving a settled node lacks the requested metric, or if its neighbor has no node SID. These checks apply even when the link or neighbor is not on the resulting path. A TE, delay, or `min-delay` value of `0` is treated as missing.
- Equal-cost paths may be resolved nondeterministically: the next node is selected by iterating a Go map, and a predecessor is replaced only when a strictly lower cost is found.

### Flex-Algo extension

Flex-Algo (RFC 9350) reuses the same Dijkstra implementation with a computation profile that determines the metric, node eligibility, and link eligibility from the request's plane and, for Flex-Algo, the winning FAD.

- **Metric**: algorithm 0 uses the request's metric; Flex-Algo uses the metric selected by the FAD's Metric-Type (IGP, minimum delay, or TE). A Flex-Algo request must not specify a metric.
- **Node eligibility**: algorithm 0 does not prune nodes. For a Flex-Algo, a node must participate in the algorithm (advertise it in the SR-Algorithm TLV for SR-MPLS, or advertise an SRv6 SID for the algorithm) and have a node SID for it. Ineligible transit nodes are pruned; an ineligible source or destination fails with `FLEX_ALGO_NOT_PARTICIPATING`.
- **Link eligibility**: algorithm 0 uses the normal plane-specific link checks. Flex-Algo additionally applies the FAD's Exclude-Any, Include-Any, Include-All administrative-group constraints and Exclude-SRLG constraint.

Supported Metric-Types and the `FLEX_ALGO_*` errors are described in [Flexible Algorithm]({{< ref "/docs/user/dynamic-paths#flexible-algorithm-flex-algo" >}}).

## TED readiness and recomputation

- With TED enabled, `NewPCE` initializes an empty `LsTED` that is not ready; with TED disabled, the TED is nil.
- Each `tedElemsChan` message contains a complete snapshot. `applyTEDSnapshot` replaces the TED, marks it ready, and reports whether this is the first snapshot. An empty first snapshot also marks it ready.
- Each `Session` uses a `tedSource` (`Server.tedState`) that returns the TED and readiness under one lock. Each computation reads both once. `Session.ted` is used only when no source is set.
- `handleSRPolicyWithPLSPID` handles a report in this order:
  - LSP removal, a nil TED, or an explicit path: skip path computation. Remove the policy for an LSP removal; otherwise, register the report unchanged.
  - TED not ready: register the report and defer it in `pendingRecompute`. For each PLSP-ID, `pendingRecompute` keeps one report: the one with the greatest `LSPObject.LSPID` (distinct from the PLSP-ID), or the latest report when those LSP-IDs are equal.
  - Otherwise: compute the path and send PCUpd. Once the PCUpd is successfully sent, register the report with the computed path. If sending fails, register the report unchanged.
- After the first snapshot, `syncTEDLoop` calls `recomputeSessions`. Each session runs `recomputePending` in its own goroutine, so a slow peer does not block recomputation for other sessions. Deferred reports are reprocessed by `handleSRPolicyWithPLSPID` in PLSP-ID order.
- `reportMu` serializes PCRpt handling with `recomputePending`, so each report is either computed against a ready TED or deferred for recomputation, whichever takes the lock first.
- `DeleteSRPolicy` drops the deferred report for that PLSP-ID.
- gRPC handlers read the current TED through `s.pce.TED()` without waiting for TED readiness.

Later snapshots do not trigger recomputation; see the limitation in [Dynamic Paths]({{< ref "/docs/user/dynamic-paths#recomputation-on-reports" >}}).
