# Flex-Algo SR-MPLS

Example topology powered by [Containerlab](https://containerlab.dev/). Dynamic paths over
Flexible Algorithms 128, 129 and 130 (SR-MPLS). The topology and link attributes are shared
with the [scenario tests](../../../test/scenario/flex-algo/README.md).

## Requirements

* container host (Linux)
* Cisco XRd image (`ios-xr/xrd-control-plane:24.4.1`)
* Juniper vJunos-router image (`vrnetlab/juniper_vjunos-router:25.2R1.9`)
* Pola helper image (`ghcr.io/nttcom/pola:latest-debug`) with Flex-Algo ASLA support
* Host utility image (`wbitt/network-multitool:latest`)
* Statically linked GoBGP binaries in `bin/` (`gobgpd`, `gobgp`, v4.0.0 or later)

See [Prerequisites](../README.md#prerequisites) for how to install Containerlab and
prepare these images.

## Usage

### Start the Lab

Copy the GoBGP binaries to `bin`:

```bash
git clone https://github.com/nttcom/pola
cd pola/examples/containerlab/flex-algo-sr-mpls
make -C ../../.. fetch-gobgp
cp ../../../test/bin/gobgpd bin/gobgpd
cp ../../../test/bin/gobgp bin/gobgp
```

Deploy the Containerlab network:

```bash
sudo containerlab deploy
```

Wait for vJunos-router to start, then enter the Pola container:

```bash
docker exec -it clab-flex-algo-sr-mpls-pola bash

root@pola:/pola# pola ted -p 50052
root@pola:/pola# pola session -p 50052
```

`pola ted` shows each link's `ASLA` entries with the Flex-Algo application bit.

### Apply SR Policies

`sr-policies/` contains policies for both directions between `pe01` and `pe02`.

```bash
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-igp.yaml -p 50052
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo128.yaml -p 50052
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo129.yaml -p 50052
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo130.yaml -p 50052
```

| Policy | Algorithm | Segment list (`pola sr-policy list -p 50052`) |
| --- | --- | --- |
| `pe02-igp` | 0 (IGP) | 16004, 16003, 16001 |
| `pe02-algo128` | 128 | 17004, 17001 |
| `pe02-algo129` | 129 | 18003, 18001 |
| `pe02-algo130` | 130 | 19003, 19004, 19001 |

`sr-policies/pe01-*.yaml` request the same algorithms from the IOS-XR router `pe01` (PCC) to
`pe02`, for example `pola sr-policy add -f sr-policies/pe01-algo128.yaml -p 50052`.

Algorithm 199 has no FAD, so Pola rejects the policy:

```bash
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo199.yaml -p 50052
```

### Check the LSP on pe02

On `pe02` (user `admin`, password `admin@123`):

```bash
$ ssh clab-flex-algo-sr-mpls-pe02 -l admin

admin@pe02> show spring-traffic-engineering lsp name pe02-algo129 detail
E = Entropy-label Capability

Name: pe02-algo129
  Tunnel-source: Path computation element protocol(PCEP)
  Tunnel Forward Type: SRMPLS
  To: 10.255.0.1-129<c>
  State: Up
    Path Status: NA
    Outgoing interface: NA
    Delegation compute constraints info:
      Actual-Bandwidth from PCUpdate: 0
      Bandwidth-Requested from PCUpdate: 0
      Setup-Priority: 0
      Reservation-Priority: 0
    Auto-translate status: Disabled Auto-translate result: N/A
    BFD status: N/A BFD name: N/A
    BFD remote-discriminator: N/A
    Segment ID : 128
    ERO Valid: true
      SR-ERO hop count: 2
        Hop 1 (Strict):
          NAI: None
          SID type: 20-bit label, Value: 18003
        Hop 2 (Strict):
          NAI: None
          SID type: 20-bit label, Value: 18001


Total displayed LSPs: 1 (Up: 1, Down: 0, Initializing: 0)

admin@pe02> show spring-traffic-engineering lsp name pe02-algo130 detail
E = Entropy-label Capability

Name: pe02-algo130
  Tunnel-source: Path computation element protocol(PCEP)
  Tunnel Forward Type: SRMPLS
  To: 10.255.0.1-130<c>
  State: Up
    Path Status: NA
    Outgoing interface: NA
    Delegation compute constraints info:
      Actual-Bandwidth from PCUpdate: 0
      Bandwidth-Requested from PCUpdate: 0
      Setup-Priority: 0
      Reservation-Priority: 0
    Auto-translate status: Disabled Auto-translate result: N/A
    BFD status: N/A BFD name: N/A
    BFD remote-discriminator: N/A
    Segment ID : 128
    ERO Valid: true
      SR-ERO hop count: 3
        Hop 1 (Strict):
          NAI: None
          SID type: 20-bit label, Value: 19003
        Hop 2 (Strict):
          NAI: None
          SID type: 20-bit label, Value: 19004
        Hop 3 (Strict):
          NAI: None
          SID type: 20-bit label, Value: 19001


Total displayed LSPs: 1 (Up: 1, Down: 0, Initializing: 0)

admin@pe02> traceroute mpls segment-routing spring-te source-routing-path pe02-algo129
  Probe options: retries 3, exp 7

  ttl    Label  Protocol    Address          Previous Hop     Probe Status
    1    18001  Static      10.0.3.1         (null)           Success
  FEC-Stack-Sent: SPRING-TE
  ttl    Label  Protocol    Address          Previous Hop     Probe Status
    2        3  Unknown     10.0.1.1         10.0.3.1         Egress
  FEC-Stack-Sent: SPRING-TE

admin@pe02> traceroute mpls segment-routing spring-te source-routing-path pe02-algo130
  Probe options: retries 3, exp 7

  ttl    Label  Protocol    Address          Previous Hop     Probe Status
    1    19004  Static      10.0.3.1         (null)           Success
  FEC-Stack-Sent: SPRING-TE
  ttl    Label  Protocol    Address          Previous Hop     Probe Status
    1        3  Unknown     10.0.5.2         10.0.3.1         Success
  FEC-Stack-Sent: SPRING-TE
  ttl    Label  Protocol    Address          Previous Hop     Probe Status
    2        3  Unknown     10.0.2.1         10.0.5.2         Non-compliant
  FEC-Stack-Sent: SPRING-TE
  ttl    Label  Protocol    Address          Previous Hop     Probe Status
    3                       10.0.2.1         10.0.2.1         Egress
  FEC-Stack-Sent: SPRING-TE

  Path 1 via ge-0/0/0.0 destination 127.0.0.64
```

### Cleanup

```bash
sudo containerlab destroy
```
