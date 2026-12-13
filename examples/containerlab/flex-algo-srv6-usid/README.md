# Flex-Algo SRv6 uSID

Example topology powered by [Containerlab](https://containerlab.dev/). Dynamic paths over
Flexible Algorithms 128, 129 and 130 (SRv6 uSID). The topology and link attributes are shared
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
cd pola/examples/containerlab/flex-algo-srv6-usid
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
docker exec -it clab-flex-algo-srv6-usid-pola bash

root@pola:/pola# pola ted -p 50052
root@pola:/pola# pola session -p 50052
```

`pola ted` shows each link's `ASLA` entries with the Flex-Algo application bit.

### Apply SR Policies

`sr-policies/` contains policies from `pe02` to `pe01`.

```bash
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-igp.yaml -p 50052
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo128.yaml -p 50052
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo129.yaml -p 50052
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo130.yaml -p 50052
```

| Policy | Algorithm | uSID carriers (`pola sr-policy list -p 50052`) |
| --- | --- | --- |
| `pe02-igp` | 0 (IGP) | `fcbb:bb00:1004::`, `fcbb:bb00:1003::`, `fcbb:bb00:1001::` |
| `pe02-algo128` | 128 | `fcbb:bb01:1004::`, `fcbb:bb01:1001::` |
| `pe02-algo129` | 129 | `fcbb:bb02:1003::`, `fcbb:bb02:1001::` |
| `pe02-algo130` | 130 | `fcbb:bb03:1003::`, `fcbb:bb03:1004::`, `fcbb:bb03:1001::` |

Each algorithm has its own uSID block (`fcbb:bb01::/32` to `fcbb:bb03::/32`), including algorithm 130 on Junos.

Algorithm 199 has no FAD, so Pola rejects the policy:

```bash
root@pola:/pola# pola sr-policy add -f sr-policies/pe02-algo199.yaml -p 50052
```

### Check the LSP on pe02

On `pe02` (user `admin`, password `admin@123`), check the installed LSP and forwarding to the
algorithm's locator:

```bash
$ ssh clab-flex-algo-srv6-usid-pe02 -l admin

admin@pe02> show spring-traffic-engineering lsp name pe02-algo129 detail
E = Entropy-label Capability

Name: pe02-algo129
  Tunnel-source: Path computation element protocol(PCEP)
  Tunnel Forward Type: SRV6
  To: fd00:ffff::1-129<c6>
  From: fd00:ffff::2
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
          NAI: IPv6 Node ID, Node address: fcbb:bb02:1003::
          SID type: Micro SRv6 SID, Value: fcbb:bb02:1003::
          SSTLV: BL: 32, NL: 16, FL: 0, AL: 80
          Endpoint Behavior: End with NEXT-CSID, PSP & USD
        Hop 2 (Strict):
          NAI: IPv6 Node ID, Node address: fcbb:bb02:1001::
          SID type: Micro SRv6 SID, Value: fcbb:bb02:1001::
          SSTLV: BL: 32, NL: 16, FL: 0, AL: 80
          Endpoint Behavior: End with NEXT-CSID, PSP & USD


Total displayed LSPs: 1 (Up: 1, Down: 0, Initializing: 0)

admin@pe02> show spring-traffic-engineering lsp name pe02-algo130 detail
E = Entropy-label Capability

Name: pe02-algo130
  Tunnel-source: Path computation element protocol(PCEP)
  Tunnel Forward Type: SRV6
  To: fd00:ffff::1-130<c6>
  From: fd00:ffff::2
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
          NAI: IPv6 Node ID, Node address: fcbb:bb03:1003::
          SID type: Micro SRv6 SID, Value: fcbb:bb03:1003::
          SSTLV: BL: 32, NL: 16, FL: 0, AL: 80
          Endpoint Behavior: End with NEXT-CSID, PSP & USD
        Hop 2 (Strict):
          NAI: IPv6 Node ID, Node address: fcbb:bb03:1004::
          SID type: Micro SRv6 SID, Value: fcbb:bb03:1004::
          SSTLV: BL: 32, NL: 16, FL: 0, AL: 80
          Endpoint Behavior: End with NEXT-CSID, PSP & USD
        Hop 3 (Strict):
          NAI: IPv6 Node ID, Node address: fcbb:bb03:1001::
          SID type: Micro SRv6 SID, Value: fcbb:bb03:1001::
          SSTLV: BL: 32, NL: 16, FL: 0, AL: 80
          Endpoint Behavior: End with NEXT-CSID, PSP & USD


Total displayed LSPs: 1 (Up: 1, Down: 0, Initializing: 0)

admin@pe02> traceroute fcbb:bb02:1001:: no-resolve
traceroute6 to fcbb:bb02:1001:: (fcbb:bb02:1001::) from fd00:ffff::2, 64 hops max, 12 byte packets
 1  fd00:ffff::3  3.301 ms  2.101 ms  1.891 ms
 2  fd00:ffff::1  3.867 ms  2.917 ms  2.817 ms

admin@pe02> traceroute fcbb:bb03:1001:: no-resolve
traceroute6 to fcbb:bb03:1001:: (fcbb:bb03:1001::) from fd00:ffff::2, 64 hops max, 12 byte packets
 1  fd00:ffff::3  4.021 ms  2.656 ms  2.468 ms
 2  fd00:ffff::4  3.332 ms  2.358 ms  2.267 ms
 3  fd00:ffff::1  5.198 ms  4.017 ms  3.469 ms
```

### Cleanup

```bash
sudo containerlab destroy
```
