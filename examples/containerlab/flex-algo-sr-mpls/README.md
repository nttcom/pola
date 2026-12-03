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
admin@pe02> show spring-traffic-engineering lsp name pe02-algo130 detail
admin@pe02> traceroute mpls segment-routing spring-te source-routing-path pe02-algo130
```

### Cleanup

```bash
sudo containerlab destroy
```
