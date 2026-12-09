---
title: Interoperability
linkTitle: Interoperability
weight: 110
description: PCC interoperability, vendor-specific encodings, and known issues.
---

## PCC implementations

| Data plane | Implementations | Where |
| ---------- | --------------- | ----- |
| SR-MPLS | Cisco IOS-XR, Juniper Junos, FRRouting | explicit-path-sr-mpls lab and scenario tests |
| SRv6 full SID | Juniper Junos | explicit-path-srv6-l3vpn lab |
| SRv6 uSID | Juniper Junos (headend); Cisco IOS-XR (PCC and transit) | uSID labs and scenario tests |
| SRv6 uSID | Huawei VRP | Previously verified; not tested with current releases; no lab in the repository |

The [labs]({{< ref "/docs/user/examples" >}}) and scenario tests use IOS-XR 24.4.1 (XRd), Junos 25.2R1.9 (vJunos), and FRRouting 8.4.1.
The labs run the latest released `polad` image; the scenario tests run binaries built from the source tree.

## Vendor-specific encodings

Pola sends the SR Policy Association (RFC 9862) when the PCC advertises the required capability in its Open message.
As a compatibility exception, it also sends the association to PCCs that list the SR Policy Association type in `ASSOC-TYPE-LIST` but omit `SRPOLICY-CAPABILITY`, as Junos 25.2R1.9 does.

Otherwise, Pola uses a vendor-specific encoding selected by the association types in the PCC's `ASSOC-TYPE-LIST`: a Juniper `ASSOCIATION` object for association type `0xffe1`, and a Cisco `VENDOR-INFORMATION` object for all other PCCs.

See [What Pola sends]({{< ref "/docs/reference/standards#what-pola-sends" >}}) for the exact rules.

The Juniper encoding supports IPv4 endpoints only: Pola refuses to initiate a policy with an IPv6 endpoint on such a PCC (`PCEP_REQUEST_FAILED`).
There is no Huawei-specific encoding.

`pola session detail` shows the capabilities each PCC advertised.

## Known issues

Observed in the scenario tests with the dual-stack SR-MPLS topology:

- IOS-XR 24.4.1 rejects PCE-initiated SR-MPLS policies with IPv6 endpoints (`pcinitiate: bad sock info`).
- IOS-XR 24.4.1 rejects PCE-initiated SR-MPLS policies with IPv4 endpoints when their SIDs are IPv6 Prefix-SIDs (`Path-Type mismatch detected`).
- Junos 25.2R1.9 rejects PCE-initiated SR-MPLS policies with IPv6 endpoints because their SR Policy Association uses IPv6 (`IPv6 SRPAG received for non SRv6 LSP`).

Both implementations reject SR-MPLS policies with IPv6 endpoints. Junos accepts IPv4 endpoints over an IPv6 underlay; IOS-XR does not.

Observed in the Flex-Algo scenario tests (tested versions and topology only):

- IOS-XR 24.4.1 reports a PCE-initiated LSP with SRP-ID 0 before responding to PCInitiate and includes the NUL terminator in the SYMBOLIC-PATH-NAME length. Pola correlates the early report by name and strips the terminator.
- IOS-XR 24.4.1 silently ignores PCE-initiated SRv6 policies; therefore, the SRv6 Flex-Algo scenario uses Junos as its only headend.
- Multi-uSID forwarding through the tested IOS-XR transit routers does not complete end-to-end. The scenario verifies forwarding per locator, not end-to-end uSID-list forwarding.
- IOS-XR and Junos advertise Flex-Algo affinity, TE metric, and min-delay through ASLA. The scenarios configure no legacy attributes and verify this in the TED.
