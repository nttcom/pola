# Flex-Algo Scenario Tests

Scenario tests for Flexible Algorithm (RFC 9350) path computation with Pola,
GoBGP, and Containerlab.

| Lab | Test class | Data plane |
| --- | --- | --- |
| [`sr-mpls/`](./sr-mpls) | `TestFlexAlgoSRMPLS` | SR-MPLS |
| [`srv6-usid/`](./srv6-usid) | `TestFlexAlgoSRv6uSID` | SRv6 uSID |

Both labs share a topology: `pe01`, `p01` and `p02` run IOS-XR; `pe02` runs Junos.
They advertise the same link attributes **only as ASLA** (RFC 9294):

| Link | IGP | TE | Delay | Affinity |
| --- | --- | --- | --- | --- |
| pe01-p01 | 10 | 10 | 1000 | BLUE |
| pe01-p02 | 100 | 10 | 10 | none |
| pe02-p01 | 120 | 10 | 10 | BLUE |
| pe02-p02 | 10 | 100 | 1000 | BLUE |
| p01-p02 | 10 | 10 | 10 | RED, BLUE |

The IOS-XR routers advertise FADs for algorithms 128 (IGP, exclude RED),
129 (TE, include BLUE) and 130 (minimum delay). Junos participates without
advertising FADs. Each algorithm selects a different path from `pe02` to `pe01`.

## What is checked

Each layer is checked independently.

1. **TED**: FADs, SR-Algorithms, per-algorithm Prefix-SIDs or uSID locators,
   and per-link ASLA attributes. No top-level admin group is advertised, so a
   fallback to legacy parsing fails the test.
2. **PCE**: algorithm, data plane and segment list in `pola sr-policy list`.
3. **PCC**: the segment list installed by Junos.
4. **FIB**: the next-hop interface for the first label (SR-MPLS) or for the
   `pe01` locator of the algorithm (SRv6).
5. **Forwarding**: Junos MPLS OAM traceroute along the installed policy
   (SR-MPLS), or traceroute to the algorithm's `pe01` locator (SRv6).

Algorithm 199 has no FAD and must fail with `FLEX_ALGO_DEFINITION_NOT_FOUND`
without creating state on Pola or the router.

`TestFlexAlgoSRMPLS.test_xrd_headend_keeps_requested_intent` tests PCC state
handling: IOS-XR reports the PCInitiate LSP with SRP-ID 0 before the solicited
reply. The requested algorithm must survive that report and subsequent reports.

## Limits

- SRv6 forwarding is verified per locator. A packet to a carrier that spans
  several uSIDs does not complete through the IOS-XR transit routers, so
  end-to-end uSID forwarding is not asserted.
- IOS-XR 24.4.1 ignores PCE-initiated SRv6 policies, so the SRv6 lab has only a
  Junos headend and no IOS-XR PCC regression.
- Include-All, SRLG, FAD priority election, and TED-change recomputation are
  covered by unit tests only.

Run with `make test-scenario PYTEST_ARGS="-s scenario/flex-algo"`.
