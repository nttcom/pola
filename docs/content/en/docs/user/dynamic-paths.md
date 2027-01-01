---
title: Dynamic Paths
linkTitle: Dynamic Paths
weight: 80
description: Compute segment lists with CSPF over the TED and understand when paths are recomputed.
---

`polad` computes a dynamic candidate path from the [TED]({{< ref "/docs/user/traffic-engineering-database" >}}).

## Prerequisites

- The TED is enabled (`global.ted.enable: true`) and contains the topology (`pola ted` lists nodes).
- `asn` in the policy file equals `global.ted.asn`.
- The headend must advertise a node SID for the selected plane (an SR-MPLS Prefix-SID with an SRGB, or an SRv6 SID). Requirements for other nodes depend on the algorithm; see [How the path is computed](#how-the-path-is-computed) and [Flexible Algorithm (Flex-Algo)](#flexible-algorithm-flex-algo).

## Example

```yaml
asn: 65000
srPolicy:
  pcepSessionAddr: 192.0.2.1
  headendRouterID: 0000.0aff.0001
  endpointRouterID: 0000.0aff.0004
  name: policy-name
  color: 100
  candidatePath:
    dynamic:
      metric: igp
```

```bash
pola sr-policy add -f policy.yaml
```

The endpoint can also be given as addresses (`headend`, `endpoint`); both are looked up in the TED.

## Fields

| Field | Values | Required | Description |
| ----- | ------ | -------- | ----------- |
| `metric` | `igp`, `te`, `delay`, `min-delay`, `hopcount` | Yes (SPF only) | Must be omitted for a Flex-Algo. |
| `algorithm` | `0` (default), `128`–`255` | No | `128`–`255` select a Flexible Algorithm (RFC 9350). Other values are rejected. |
| `dataPlane` | `sr-mpls`, `srv6` | No | See [Plane selection](#plane-selection). |
| `underlayFamily` | `ipv4`, `ipv6` | No | See [Plane selection](#plane-selection). |
| `waypoints` | List of `routerID`, optional `sid` | No | Nodes to visit, in order. See [Waypoints](#waypoints). |

### Plane selection

`dataPlane`, `underlayFamily`, and `algorithm` together select the plane.
SRv6 requires `underlayFamily: ipv6`.

If `dataPlane` or `underlayFamily` is omitted, Pola uses the only compatible plane for which the headend advertises SIDs.
If multiple planes are possible (for example, dual-stack SR-MPLS), the request fails with `TED_DATA_INCOMPLETE`; set both fields explicitly.

## Waypoints

```yaml
    dynamic:
      metric: igp
      waypoints:
        - routerID: 0000.0aff.0002
        - routerID: 0000.0aff.0003
          sid: "2001:db8:3:e000::"
```

The path concatenates the shortest paths from the headend through each waypoint, in order, to the endpoint.
Each waypoint uses its node SID unless `sid` is set.
An explicit `sid` is an MPLS label (SR-MPLS) or an IPv6 address (SRv6).

- An advertised SID must be compatible with the requested plane; otherwise the request fails with `INVALID_REQUEST`.
- An unadvertised SID is used as given, without validation.
- SR-MPLS: The node SID is retained before the explicit label.
  - Adj-SID: The address family must match the plane, and the link and neighbor must belong to the algorithm's topology. The path continues from the neighbor.
  - Adj-SID set: All members must satisfy the Adj-SID rules and reach the same neighbor; otherwise, `INVALID_REQUEST`.
  - SRGB label: Resolved to a Prefix-SID index. The advertisement must match the algorithm and address family, and its owner must participate in the algorithm. The path continues from the owner. Multiple owners cause `TED_DATA_INCOMPLETE`.
- SRv6: The explicit SID replaces the node SID.
  - Advertised SID: Its algorithm must match the request. For End.X, the link and neighbor must belong to the algorithm's topology. End.X advertisements take precedence over node-level advertisements of the same SID.
  - End.X set: All members must satisfy the End.X rules and reach the same neighbor; otherwise, `INVALID_REQUEST`. Advertisements for different algorithms result in `TED_DATA_INCOMPLETE`.
  - Unadvertised SID: Used as an opaque endpoint without SID structure.
  - NAI: Identifies the End.X adjacency or, otherwise, the waypoint's IPv6 loopback.
  - Path continuation: Starts from the adjacency's neighbor for End.X, or from the waypoint for other SIDs.

## How the path is computed

By default, CSPF runs Dijkstra's algorithm over the links of the selected plane, minimizing the chosen metric.
It produces one node SID for each node after the headend:

- SR-MPLS: the node's Prefix-SID for the requested algorithm and address family. The node's own Prefix-SID is preferred over an IS-IS anycast SID and over SIDs re-advertised from another area or level.
- SRv6: the node's End or uN SID for the requested algorithm, falling back to the first SID for that algorithm. The NAI is the node's IPv6 loopback, if it has one.

Other rules:

- CSPF does not use Adj-SIDs, SID-list compression, or uSID packing, so segment lists grow with path length.  A segment list longer than the PCC-advertised MSD causes `PCEP_REQUEST_FAILED`.
- If several equal-cost paths exist, any one may be chosen, and repeated computations may differ.
- For `te`, `delay`, and `min-delay`, a link examined during the search that lacks the metric fails with `METRIC_NOT_CARRIED`, even if it is not on the result. A zero value for these metrics counts as not advertised.
- Default SPF: a link examined during the search whose far-end node lacks a node SID for the plane fails with `TED_DATA_INCOMPLETE`, even if that node is not on the result.

### Limitations

- Bandwidth and disjointness constraints, and MSD-aware computation, are not supported.
- Affinity and SRLG constraints are supported only through Flex-Algo definitions (FADs).

## Flexible Algorithm (Flex-Algo)

Setting `algorithm` to `128`–`255` computes the path over a Flexible Algorithm (RFC 9350) instead of the default SPF algorithm:

- `metric` must be omitted. The metric comes from the elected FAD.
- If no FAD is advertised for the requested algorithm, the request fails with `FLEX_ALGO_DEFINITION_NOT_FOUND`. This check precedes the headend SID checks for both SR-MPLS and SRv6.
- A node is eligible only if it advertises the algorithm in the SR-Algorithm TLV and has a node SID for it in the selected plane. A SID alone does not imply participation. Ineligible transit nodes are pruned.
  - A headend or endpoint that does not advertise the algorithm fails with `FLEX_ALGO_NOT_PARTICIPATING`.
  - One that advertises it but lacks the node SID fails with `TED_DATA_INCOMPLETE`.
- Links are filtered by the FAD's Exclude-Any, Include-Any, Include-All, and Exclude-SRLG constraints. Links without the metric the FAD requires are pruned.
- If the elected FAD is unsupported, the request fails with `FLEX_ALGO_UNSUPPORTED`, and the error message lists the reasons. A FAD is unsupported if it:
  - has unknown or repeated sub-TLVs, or the FAD Unsupported sub-TLV (RFC 9351 §3.6);
  - sets unsupported Flags bits, or has content Pola cannot fully validate;
  - uses an unsupported Metric-Type or Calculation-Type (see [Metric types](#metric-types)).
- A node that advertises multiple FAD TLVs for the same algorithm makes that algorithm unsupported for that node. Its other algorithms are unaffected.
- The M-flag (bit 0 of the FAD Flags) is accepted but ignored. Pola assumes Prefix-SIDs are intra-area, so with the M-flag set and inter-area or external Flex-Algo prefixes, Pola's path may differ from the routers'.

### FAD election

The winning FAD follows RFC 9350 §5.3:

- All advertised FADs are considered, whether or not their advertiser participates in the algorithm.
- The highest Priority wins. Ties go to the highest router ID: OSPF router IDs compare as IPv4 addresses, and IS-IS system IDs by value.
- RFC 9350 scopes election to an area. Pola's TED has no area or level partition, so the election covers all FADs in the TED.
- Only the elected FAD is checked for support. Pola does not fall back to a lower-priority FAD.

### Link attributes

Flex-Algo uses only ASLAs (RFC 9294) whose Standard Application Bit Mask has the Flex-Algo bit set (RFC 9350 §12).
The IGP metric is the exception: it comes from the top-level attribute.

- ASLAs with empty application masks are ignored if any ASLA sets the Flex-Algo bit, even when the latter lacks an attribute (RFC 8919 §4.2).
- If attributes conflict, Pola keeps the first value in the order of the ASLA TLVs in the BGP-LS attribute.
- A delay or min-delay with the A-bit set is treated as not advertised.
- A missing affinity fails an Include rule and passes an Exclude rule.
- A link whose ASLA cannot be decoded is pruned and reported as `aslaMalformed` in the TED.

## Metric types

- Default SPF: `igp`, `te`, and `delay` use the top-level link attributes. `min-delay` uses the minimum unidirectional link delay (RFC 8570). `hopcount` counts each link as one.
- Flex-Algo: the FAD's Metric-Type selects the metric. Type 0 (IGP) uses the top-level IGP metric. Type 1 (minimum delay) and Type 2 (TE) use ASLA values. Only Calculation-Type 0 (SPF) is supported.

## Recomputation on reports

`polad` handles each unsolicited PCRpt, meaning one that neither answers a Pola request nor belongs to the initial state synchronization.
This includes reports of LSP state changes and of LSPs configured locally on the PCC.

If the LSP was removed, Pola deletes it without recomputation or PCUpd.

For other reports, Pola registers the report as received, without recomputation or PCUpd, if any of the following applies:

- The LSP is not delegated to Pola (D flag cleared), so Pola cannot send a PCUpd (RFC 8231 §5.8.3).
- A PCInitiate with the same symbolic name is awaiting a PCC response, so recomputation would override the pending request.
- The TED is disabled.
- The LSP has an explicit path that Pola created in the current session.

Otherwise, `polad` computes a path and sends a PCUpd with the result. Rules for the computation:

- Metric: the policy's metric if Pola created the policy. Otherwise, the first METRIC object in the report (IGP, TE, or hop count). If there is no METRIC object or its type is unsupported, TE is used, or IGP for legacy Juniper PCCs. For a Flex-Algo plane, no report metric is used; the FAD's metric applies, so a later FAD change takes effect on the next recomputation.
- Plane: the policy's plane, including its algorithm, if Pola created the policy. Otherwise, the LSP's address family with SR-MPLS for IPv4 and algorithm 0. For IPv6, the data plane comes from the PCC's path setup types, and the request fails if the PCC supports both SR-MPLS and SRv6.
- Computation failure: the error is logged and the report is dropped, so `pola sr-policy list` does not show the new state for that LSP.
- PCUpd failure (for example, the segment list exceeds the PCC's MSD): the error is logged and the report is registered as the PCC sent it.
- Each computation uses the latest TED, including topology changes received after the session was established.

### Reports before the first TED synchronization

With the TED enabled, `polad` waits for the initial GoBGP synchronization before computing, because the TED starts empty.

- Reports that arrive earlier are registered as the PCC sent them, with no PCUpd.
- When the synchronization completes, `polad` computes one deferred report per LSP (the one with the highest LSP-ID, latest among ties) and sends the PCUpd. The deferred computation is skipped if the LSP has been removed or given an explicit path in the meantime.
- This behavior does not depend on whether the PCEP session or the TED synchronization finishes first.
- If the initial read from GoBGP fails, the reports stay deferred until a later read succeeds.

{{% alert title="Known limitation: no recomputation on TED changes" color="warning" %}}
`polad` recomputes a path only when the PCC sends a report, and once after the initial TED synchronization for deferred reports.
A later topology change, including a new or changed FAD, affects existing LSPs only when the PCC next reports them.
{{% /alert %}}

{{% alert title="Explicit paths after a restart" color="warning" %}}
After `polad` restarts, it no longer knows which LSPs had explicit paths.
With the TED enabled, the next unsolicited report for such an LSP triggers a CSPF computation and a PCUpd that replaces the explicit segment list.
{{% /alert %}}
