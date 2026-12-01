---
title: TED and CSPF
linkTitle: TED and CSPF
weight: 40
description: TED model, BGP-LS ingestion, path computation, and TED readiness.
---

User-facing behavior is described in [Traffic Engineering Database]({{< ref "/docs/user/traffic-engineering-database" >}}) and [Dynamic Paths]({{< ref "/docs/user/dynamic-paths" >}}).

## TED model

`table.LsTED` (`pkg/table/ted.go`) holds nodes keyed by IGP router ID (a string). Each `LsNode` contains prefixes and their Prefix-SIDs, the SRGB, links, and SRv6 SIDs.

- A dual-stack node is one node.
- A link is keyed by the local and remote router IDs, an endpoint identifier for each side, and the sorted multi-topology IDs. The endpoint identifier is the interface ID when present; otherwise, it is the IPv4 address, or the IPv6 address if no IPv4 address is available.

  A link NLRI carrying both IPv4 and IPv6 addresses becomes one `LsLink`. Separate IPv4 and IPv6 NLRIs for the same link produce two links unless their keys match. If the keys match—for example, because both NLRIs have the same interface IDs and multi-topology IDs—the later NLRI replaces the earlier one; their attributes are not merged.
- Link endpoints carry IPv4 and IPv6 addresses independently. Without multi-topology IDs, CSPF uses links with an address in the plane's family; unnumbered links (no IPv4 or IPv6 endpoint address) are usable in either family.
- With multi-topology IDs (`UsableForFamily`, `LinkUsableForFamily`), IPv4 requires MT-ID 0 and an IPv4 address. IPv6 accepts MT-ID 2 without an address check, or MT-ID 0 with an IPv6 address unless an MT-ID 2 link to the same neighbor exists.
- Path computation runs on an *underlay plane* (`pkg/table/plane.go`): an address family plus a data plane. IPv4/SR-MPLS, IPv6/SR-MPLS, and IPv6/SRv6 are valid; IPv4/SRv6 is not.

## Ingestion from GoBGP

`internal/gobgp` connects to GoBGP over plaintext gRPC.

1. Initial sync: `ListPath` retrieves the global BGP-LS table, which is converted into `TEDElem` values (node, link, prefix, and SRv6 SID).
2. A watch on the Adj-RIB-In, not filtered by address family, acts only as a trigger. Events are debounced (5 seconds after the last event) and followed by a full `ListPath`.
3. If the watch stream breaks, the client retries establishing the watch every 10 seconds and refetches the table once it is re-established. Retries of the initial watch setup do not trigger a refetch.

`Server.syncTEDLoop` (`pkg/server/server.go`) builds a new `LsTED` from each snapshot and replaces the server's pointer. An existing `LsTED` is never mutated.

- Elements whose AS differs from `ted.asn` are dropped, as are links with an end in another AS.
- A single conversion error aborts the whole snapshot, and the previous TED stays in place. A BGP-LS destination (one NLRI) that does not contain exactly one path is a conversion error, whatever the NLRI type.
- NLRIs without a BGP-LS attribute are skipped.
- The following BGP-LS attributes are not stored in the TED: MSD, bandwidth, administrative group, SRLG, and the SRv6 Locator TLV.

## CSPF

`pkg/cspf` runs Dijkstra over one plane and one metric type, with optional loose waypoints (`WithLooseSourceRouting`), and returns one node SID per hop.

- SR-MPLS node SID: the first Prefix-SID for the plane's address family. Only algorithm-0 Prefix-SIDs are retained at ingestion, with at most one per prefix.
- SRv6 node SID: the node's first SRv6 SID, regardless of behavior or algorithm.
- "First" follows the order in which GoBGP returned the elements.
- The computation fails if any usable link leaving a settled node lacks the requested metric. It also fails if any node reached through a usable link from a settled node has no node SID, even if that node is not on the resulting path. A TE metric or delay of 0 is treated as missing.
- The next node is selected by iterating a Go map. Since a predecessor is replaced only when a strictly lower cost is found, equal-cost ties are resolved nondeterministically.

## TED readiness and recomputation

- With TED enabled, `NewPCE` initializes an empty, non-nil `LsTED` that is not ready. With TED disabled, the TED is nil.
- Each message on `tedElemsChan` contains a complete snapshot. `applyTEDSnapshot` applies the snapshot, sets `tedReady`, and reports whether it is the first snapshot. An empty first snapshot marks the TED as ready.
- Each `Session` gets a `tedSource` (`Server.tedState`) that returns the TED and readiness together under one lock. Each path computation reads them once. `Session.ted` is used only when no source is set.
- `handleSRPolicyWithPLSPID` handles a report in this order:
  - LSP removal, a nil TED, or an explicit path: skip path computation. Remove the policy for an LSP removal; otherwise, register the report unchanged.
  - TED not ready: register the report and defer it in `pendingRecompute`. For each PLSP-ID, `pendingRecompute` keeps one report: the one with the greatest `LSPObject.LSPID` (distinct from the PLSP-ID), or the latest report when those LSP-IDs are equal.
  - Otherwise: compute the path and send PCUpd. Once the PCUpd is successfully sent, register the report with the computed path. If sending fails, register the report unchanged.
- After the first snapshot, `syncTEDLoop` calls `recomputeSessions`. Each session runs `recomputePending` in its own goroutine, so a slow peer does not block recomputation for other sessions. Deferred reports are reprocessed by `handleSRPolicyWithPLSPID` in PLSP-ID order.
- `reportMu` serializes PCRpt handling with `recomputePending`, so each report is either computed against a ready TED or deferred for recomputation, whichever takes the lock first.
- `DeleteSRPolicy` drops the deferred report for that PLSP-ID.
- gRPC handlers read the current TED through `s.pce.TED()` without waiting for TED readiness.

Later snapshots do not trigger recomputation; see the limitation in [Dynamic Paths]({{< ref "/docs/user/dynamic-paths#recomputation-on-reports" >}}).
