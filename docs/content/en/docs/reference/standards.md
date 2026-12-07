---
title: Standards and Feature Support
linkTitle: Standards and Feature Support
weight: 40
description: The specifications Pola implements, and what it does not support.
---

## Implemented specifications

Unsupported features are listed in [Not supported](#not-supported).

| Area | Specification | Features |
| ---- | ------------- | -------- |
| PCEP | RFC 5440 | Session establishment, Keepalive, PCErr, and Close. |
| Stateful PCE | RFC 8231, RFC 8281 | State synchronization, PCRpt, PCUpd, and PCE-initiated LSPs. |
| Path setup types | RFC 8408 | PATH-SETUP-TYPE-CAPABILITY and PATH-SETUP-TYPE TLVs. |
| SR-MPLS | RFC 8664 | SR-ERO and SR-PCE-CAPABILITY, including MSD. |
| SRv6 | RFC 9603 | SRv6-ERO and SRv6-PCE-CAPABILITY, including SID structure. |
| SR Policy | RFC 9256 | Policy identity (headend, color, endpoint) and candidate path preference. |
| Associations | RFC 8697 | ASSOCIATION object and ASSOC-TYPE-LIST TLV. |
| SR Policy Association | RFC 9862 | SR Policy Association and its TLVs, SRPOLICY-CAPABILITY, and validation of received associations. See [SR Policy Association validation](#sr-policy-association-validation). |
| Color | RFC 9863 | Color capability and receiving the COLOR TLV. See [COLOR TLV](#color-tlv). |
| Vendor information | RFC 7470 | VENDOR-INFORMATION object with Cisco-specific color and preference. |
| BGP-LS | RFC 9552, RFC 9085, RFC 9514 | TED ingestion through GoBGP, including SR-MPLS and SRv6 extensions. |
| Flexible Algorithm | RFC 9350, RFC 9351 | Path computation over a Flexible Algorithm: FAD ingestion and election, node participation, and ASLA-based affinity/SRLG link constraints. See [Flexible Algorithm (Flex-Algo)]({{< ref "/docs/user/dynamic-paths#flexible-algorithm-flex-algo" >}}). |
| Link delay | RFC 8570 | Min Unidirectional Link Delay as a path computation metric (`min-delay`), including as a Flex-Algo Metric-Type. |
| Administrative groups | RFC 3630, RFC 5305, RFC 9104 | Legacy and extended administrative groups, exposed in the TED. |
| Application-specific link attributes | RFC 9294, RFC 8919, RFC 8920 | ASLA affinity, SRLG, TE metric, delay, and min-delay. Flex-Algo selection rules are described in [Flexible Algorithm (Flex-Algo)]({{< ref "/docs/user/dynamic-paths#link-attributes" >}}). |
| SRv6 behaviors | RFC 8986, RFC 9800 | Endpoint behavior codes, including NEXT-CSID (uN, uA). |

### Additional details

- Pola advertises MULTIPATH-CAP (draft-ietf-pce-multipath) with a maximum of one path.
- The session and message counters shown by `pola session detail` follow the definitions in the PCEP YANG modules (RFC 9826).
- The acceptable Keepalive range corresponds to the minimum and maximum Keepalive parameters in those modules and in the PCEP MIB (RFC 7420).
- The PCEP library also decodes additional code points so that `pola session detail` can show peer-advertised capabilities. This does not imply feature support.

## What Pola sends

| Message | Contents |
| ------- | -------- |
| Open | STATEFUL-PCE-CAPABILITY (U, I, and color flags), PATH-SETUP-TYPE-CAPABILITY (SR-MPLS and SRv6) with its SR-PCE-CAPABILITY and SRv6-PCE-CAPABILITY sub-TLVs, ASSOC-TYPE-LIST (SR Policy Association), SRPOLICY-CAPABILITY, and MULTIPATH-CAP. |
| PCInitiate (create) | SRP; LSP with SYMBOLIC-PATH-NAME; ENDPOINTS; SR-ERO or SRv6-ERO; and the color and preference encoding described in [Legacy Cisco and Juniper PCCs](#legacy-cisco-and-juniper-pccs). |
| PCInitiate (delete) | SRP with the R flag; LSP with SYMBOLIC-PATH-NAME. |
| PCUpd | SRP; LSP with the D flag and SYMBOLIC-PATH-NAME; and ERO. |

Pola uses the SR Policy Association when both peers advertise the SR Policy Association type in ASSOC-TYPE-LIST and both advertise SRPOLICY-CAPABILITY (RFC 9862 Sections 4 and 5.1).
For interoperability with Junos 25.2R1.9, Pola also sends it when both peers advertise the association type but the PCC omits SRPOLICY-CAPABILITY, unless the PCC advertises a legacy Cisco or Juniper association type.
RFC 9862 Section 5.1 does not permit this fallback, and a PCC that enforces it may close the session.

When using the RFC 9862 encoding, Pola also sends the Cisco-specific VENDOR-INFORMATION object.
Otherwise, it uses the vendor-specific encoding described in [Legacy Cisco and Juniper PCCs](#legacy-cisco-and-juniper-pccs).

Pola does not send BANDWIDTH, METRIC, LSPA, SRPOLICY-POL-NAME, or SRPOLICY-CPATH-NAME.

### COLOR TLV

Pola advertises both color and SR Policy Association capabilities and sets up only SR Paths, so it does not send the COLOR TLV (RFC 9863 Section 2).

Pola still advertises color capability. It reads the COLOR TLV in PCRpt only if the PCC advertised color capability and Pola does not use the legacy Cisco encoding for the PCC.
If a PCRpt carries an SR Policy Association, the COLOR TLV is ignored and the color comes from the association (RFC 9863 Section 2).
For vendor associations, Pola uses the association color when present and falls back to the COLOR TLV otherwise.
RFC 9863 Section 3.2 permits a COLOR TLV value of `0`. If no color is reported, the color is unset.

Impact on PCCs:

- Legacy Cisco and legacy Juniper PCCs receive color through their vendor-specific encodings.
- A PCC that does not list the SR Policy Association type in ASSOC-TYPE-LIST receives no color through a standard PCEP mechanism.

## SR Policy Association validation

Pola validates PCRpt messages, including those sent during state synchronization.
The SRPOLICY-CAPABILITY check also applies to the end-of-synchronization marker (PLSP-ID 0) and removal reports (R flag) that carry an SR Policy Association.
For these reports, the other checks are skipped, and a removal report releases only the identifiers held for that LSP.
For other reports, the checks below apply to the reported LSP. The multiple-association check applies to any such report that carries an SR Policy Association.

When a check fails, Pola sends the PCErr below and does not process that report.
The session stays up unless the table specifies Close.

| Condition | PCErr |
| --------- | ----- |
| An SR Policy Association is received when either peer has not advertised SRPOLICY-CAPABILITY (RFC 9862 Section 5.1), except for the interoperability fallback described above. | (10, 44), then Close |
| A PCC-originated SR Policy LSP has no SR Policy Association on a session where Pola uses the RFC 9862 encoding (RFC 9862 Section 4). | (6, 22) |
| The report carries SR Policy Associations for more than one association group (RFC 9862 Section 4). Repeated objects for the same group are accepted. | (26, 7) |
| The Association ID is not 1; the Association Source is unspecified or does not match the headend; or the Extended Association ID TLV is missing, has color 0, or has no valid endpoint (RFC 9862 Section 4.4). | (26, 20) |
| SRPOLICY-CPATH-ID TLV is missing (RFC 9862 Section 4.5). | (6, 21) |
| The LSP's headend, color, or endpoint changes during the session (RFC 9862 Section 4.1). | (26, 20) |
| The LSP's Candidate Path Identifier changes during the session, or another LSP of the same SR Policy already uses it (RFC 9862 Section 4.2). | (26, 21) |

An LSP is treated as an SR Policy LSP when its PATH-SETUP-TYPE is SR-MPLS or SRv6, or, if the TLV is absent, when its ERO contains SR-ERO or SRv6-ERO subobjects.

The headend is the Tunnel Sender Address of the LSP-IDENTIFIERS TLV (RFC 8231 Section 7.3.1).
If the Association Source uses a different address family, or the LSP-IDENTIFIERS TLV is absent, Pola cannot compare the Association Source with the headend.
In these cases, Pola accepts any specified Association Source.

RFC 9862 Section 4.1 requires an originator to use the same SR Policy Identifier across its PCEP sessions.
Pola can check this only within each session because it cannot see a PCC's sessions with other PCEs.
For LSPs initiated by Pola, the identifier is derived from the headend, color, and endpoint and is therefore consistent across sessions.

## Legacy Cisco and Juniper PCCs

When Pola does not use the RFC 9862 encoding, it uses the vendor-specific encoding for the PCC's association type.
The SR Policy Association validation above does not apply to vendor association types.
No RFC defines how these encodings handle a color of `0`. Pola reports such a color as `0`; it neither ignores nor rejects it. This is Pola's handling of vendor-specific encodings, not an exception to RFC 9256, which defines the SR Policy color as non-zero.

| PCC association type | Encoding Pola sends | Color and preference Pola reads |
| ----------------------- | ------------------- | ------------------------------- |
| Legacy Juniper (Association Type 0xffe1) | Juniper ASSOCIATION type 0xffe1 (IPv4 endpoints only). | ASSOCIATION type 0xffe1. |
| Legacy Cisco (Association Type 0x14) | Cisco-specific VENDOR-INFORMATION object. | VENDOR-INFORMATION object. |
| Neither legacy type | Cisco-specific VENDOR-INFORMATION object. | SR Policy Association, or a vendor ASSOCIATION object, if present; otherwise the COLOR TLV (see [COLOR TLV](#color-tlv)). VENDOR-INFORMATION is not read. |

When Pola uses the RFC 9862 encoding, it uses it for every SR Policy LSP, even if the PCC also advertises a vendor association type (RFC 9862 Section 4).
A PCC-originated SR Policy LSP reported only with a vendor association type is then rejected with PCErr (6, 22).

## Not supported

### PCEP

- Stateless path computation. PCReq is answered with PCErr (2, 0).
- PCNtf (counted but ignored), PCMonReq, and PCMonRep.
- StartTLS, TLS, and TCP-AO. TCP-MD5 (RFC 5440 section 10.2) is supported on Linux; see [Configuration]({{< ref "/docs/reference/polad/configuration#tcp-md5" >}}).
- Pola-initiated connections to PCCs.
- Delegation handling: the D flag in PCRpt is ignored, and Pola sets D in every PCInitiate and PCUpd.
- LSP-DB versioning, delta and triggered synchronization, P2MP, and multipath with more than one path.

### Path computation

- Bandwidth and disjointness constraints.
- Affinity and SRLG constraints are not configurable per request. For Flex-Algo, they are taken from the FAD.
- IGP Algorithms 1-127 (including Strict SPF) and Flex-Algo Calculation-Types other than SPF; a FAD using an unsupported Calculation-Type fails the request with `FLEX_ALGO_UNSUPPORTED`.
- Flex-Algo FAPM; FADs containing unknown or repeated sub-TLVs, the FAD Unsupported sub-TLV, or unsupported FAD Flags bits; and multiple FAD TLVs for one algorithm from the same node. The M-flag is accepted but has no effect. See [Flexible Algorithm (Flex-Algo)]({{< ref "/docs/user/dynamic-paths#flexible-algorithm-flex-algo" >}}).
- Recomputing existing paths when the TED changes, including a changed or newly advertised FAD; see [Known limitation: no recomputation on TED changes]({{< ref "/docs/user/dynamic-paths#recomputation-on-reports" >}}).
- MSD-aware computation, Adj-SIDs, SID-list minimization, and uSID packing.
- Deterministic selection among equal-cost paths.
- RFC 9933 PCEP extensions, including SR-Algorithm signaling (the SR-Algorithm TLV and ERO/RRO Algorithm fields) and the extended METRIC object. Pola does not implement these extensions.

### TED

- TED sources other than GoBGP; TLS or authentication to GoBGP.
- Multiple AS numbers.
- MSD, bandwidth, the SRv6 Locator TLV, and FAPM (RFC 9351, TLV 1044).
- ASLA sub-TLVs other than affinity, SRLG, TE metric, delay, and min-delay.

### API and operations

- TLS and authentication for the gRPC API.
- Persistent LSP state.
