---
title: Configuration
linkTitle: Configuration
weight: 10
description: Every polad.yaml key, default, and validation rule.
---

`polad` reads this file at startup.
See [polad]({{< ref "/docs/reference/polad" >}}) for command-line options.

## Example

```yaml
global:
  pcep:
    address: "192.0.2.254"
    port: 4189
  grpcServer:
    address: "127.0.0.1"
    port: 50052
  log:
    path: "/var/log/pola"
    name: "polad.log"
    level: "info"
  ted:
    enable: true
    source: "gobgp"
    asn: 65000
  gobgp:
    grpcClient:
      address: "127.0.0.1"
      port: 50051
  usidMode: false
```

GoBGP listens on port 50051 by default, and `pola` connects to that port by default.
This example puts `polad`'s gRPC server on 50052 instead, so run `pola -p 50052`.

## Keys

All keys are under `global`. Unknown keys are rejected.

| Key | Required | Default | Description |
| --- | -------- | ------- | ----------- |
| `pcep.address` | yes | | PCEP listen address. A literal IPv4 or IPv6 address; hostnames are not resolved. |
| `pcep.port` | yes | | PCEP listen port, 1-65535. The standard port is 4189. |
| `pcep.keepalive` | no | `30` | Keepalive in seconds (0-254) advertised in Pola's Open. See [Timers](#timers). |
| `pcep.deadTimer` | no | 4 × `keepalive`, capped at 255 | DeadTimer in seconds (0-255) advertised in Pola's Open. See [Timers](#timers). |
| `pcep.minKeepalive` | no | no lower bound | Lowest Keepalive accepted from a peer (0-255). |
| `pcep.maxKeepalive` | no | no upper bound | Highest Keepalive accepted from a peer (0-255). |
| `pcep.minDeadTimer` | no | no lower bound | Lowest DeadTimer accepted from a peer (0-255). |
| `pcep.maxDeadTimer` | no | no upper bound | Highest DeadTimer accepted from a peer (0-255). |
| `pcep.allowNegotiation` | no | `true` | Propose acceptable timers to a peer instead of rejecting its Open. |
| `pcep.tcpMD5` | no | none | Per-peer TCP-MD5 keys. Linux only. See [TCP-MD5](#tcp-md5). |
| `pcep.tcpMD5[].address` | per entry | | Peer IP literal or CIDR prefix. See [TCP-MD5](#tcp-md5). |
| `pcep.tcpMD5[].key` | per entry | | Shared secret. See [TCP-MD5](#tcp-md5). |
| `grpcServer.address` | yes | | gRPC API listen address. A literal IPv4 or IPv6 address; hostnames are not resolved. |
| `grpcServer.port` | yes | | gRPC API listen port, 1-65535. |
| `log.path` | yes | | Log directory, created with mode 0750 if missing. A trailing `/` is not required. |
| `log.name` | yes | | Log file name. Opened for appending; its mode is set to 0600, even for an existing file. |
| `log.level` | no | `info` | `debug`, `info`, `warn`, or `error` (lowercase). |
| `ted` | no | disabled | TED section. Omitting it disables the TED. |
| `ted.enable` | no | `false` | Build a TED from BGP-LS. |
| `ted.source` | when enabled | | TED source. Only `gobgp` is supported. |
| `ted.asn` | when enabled | | AS number of the topology; non-zero. |
| `gobgp.grpcClient.address` | when `source` is `gobgp` | | GoBGP gRPC API address. |
| `gobgp.grpcClient.port` | when `source` is `gobgp` | | GoBGP gRPC API port, 1-65535. |
| `usidMode` | no | `false` | Treat SRv6 SIDs in explicit segment lists as uSID. See [SRv6]({{< ref "/docs/user/srv6#full-sid-and-usid" >}}). |

All port values can be written as numbers or strings.

The TED is described in [Traffic Engineering Database]({{< ref "/docs/user/traffic-engineering-database" >}}).

## Timers

`keepalive` and `deadTimer` are the values Pola advertises in its Open.
These rules apply whether or not `allowNegotiation` is set:

- If `keepalive` is 0, `deadTimer` must be 0.
- Otherwise `deadTimer` must be greater than `keepalive`. Since `deadTimer` cannot exceed 255, `keepalive: 255` is rejected.

The bounds `minKeepalive`, `maxKeepalive`, `minDeadTimer`, and `maxDeadTimer` must also satisfy, at startup:

- `minKeepalive` is not greater than `maxKeepalive`, and `minDeadTimer` is not greater than `maxDeadTimer`.
- They permit at least one valid timer pair: `minKeepalive` is 0, or `maxDeadTimer` is greater than `minKeepalive`. For example, `minKeepalive: 255` is an error. This guarantees that Pola can always build a PCErr 1/4 proposal that passes its own checks.

How peer timers are accepted and negotiated, and how often Pola sends Keepalives, is described in [PCEP Sessions]({{< ref "/docs/user/pcep-sessions" >}}).

## TCP-MD5

`pcep.tcpMD5` protects the PCEP connection with TCP-MD5 signatures (RFC 5440 section 10.2).
It is supported on Linux only; on other platforms `polad` refuses to start if it is set.

```yaml
global:
  pcep:
    address: "192.0.2.254"
    port: 4189
    tcpMD5:
      - address: "192.0.2.1"
        key: "example-secret-1"
      - address: "198.51.100.0/24"
        key: "example-secret-2"
```

- `key` is 1-80 bytes (the Linux `TCP_MD5SIG_MAXKEYLEN`).
- Prefixes must be unique after normalization and match the address family of `pcep.address`. For example, `192.0.2.1/24` and `192.0.2.7/24` normalize to the same prefix. IPv4-mapped IPv6 addresses and zones are rejected.
- Configure the same key on the PCC. A PCC with a wrong or missing key covered by an entry never completes the TCP handshake, and the kernel drops its segments without any log entry.
- Keys are never written to logs, error messages, or the gRPC API.

## Validation

`polad` checks the file at startup and exits on the first stage that fails.

### Read errors

If the file cannot be opened or parsed, the error begins with `failed to read config file:`.
Examples: a missing file, invalid YAML, or an unknown key.

### Validation errors

Violations of these rules are reported together in one error beginning with `invalid config file:`.
Timer rules apply after defaults are filled in.

- Every key marked `yes` under Required is present; string values are non-empty.
- `log.level` is `debug`, `info`, `warn`, or `error`.
- If `ted.enable` is `true`, `ted.source` is `gobgp`, `ted.asn` is non-zero, and `gobgp.grpcClient.address` and `port` are set. Otherwise, these keys are not checked.
- The timer rules in [Timers](#timers) hold.
- The `tcpMD5` rules in [TCP-MD5](#tcp-md5) hold.

### Startup errors

A listen address that is not a literal IP address causes an error when its listener starts.

### JSON Schema

[polad_config.json]({{< static-url "schemas/server/polad_config.json" >}}) provides editor completion and catches most single-key errors.
The schema enforces types, ranges, and the Keepalive 0 / DeadTimer 0 relationship in [Timers](#timers).
`polad` checks the remaining cross-field constraints at startup, including the defaulted DeadTimer, peer timer bounds, and TCP-MD5 addresses.

## Security

- The gRPC API has no TLS and no authentication: anyone who can reach it can create and delete SR Policies. Bind it to loopback or a trusted management network.
- The PCEP listener has no TLS or TCP-AO. Without `tcpMD5`, it accepts any PCC that connects; restrict access with network controls.
- TCP-MD5 applies only to addresses covered by an entry. The Linux kernel accepts other addresses as plain, unsigned TCP, so `tcpMD5` alone does not reject unlisted PCCs. Cover every expected PCC with an entry (a prefix works), and block other sources with a firewall.
- TCP-MD5 is weak by modern standards and the key is stored in plaintext in `polad.yaml`; keep the file readable only by the `polad` user.
- The connection to GoBGP is plaintext gRPC.
