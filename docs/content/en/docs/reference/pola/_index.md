---
title: pola
linkTitle: pola
weight: 10
description: Global flags, commands, exit status, and shell completion of the pola command.
---

`pola` is the command-line client for `polad`'s [gRPC API]({{< ref "/docs/reference/grpc-api" >}}).
See [Installation]({{< ref "/docs/user/installation" >}}) for installation instructions.

```bash
pola [global flags] <command> [arguments]
pola --version
```

## Global flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--host` | `127.0.0.1` | `polad` gRPC address. |
| `-p`, `--port` | `50051` | `polad` gRPC port. |
| `-j`, `--json` | `false` | Print JSON instead of text. |
| `--version` | | Print `pola <version>` and exit. Recognized only as the first argument. Release binaries and container images print the release version; binaries built with `go install` or `make build` print `dev`. |

The connection uses plaintext gRPC. `pola` has no configuration file or Pola-specific environment variables.
If `polad` uses a gRPC port other than `50051` (for example, because GoBGP uses that port), pass `-p`.

The gRPC library honors the standard proxy environment variables `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`, and `no_proxy`.
If `HTTPS_PROXY` or `https_proxy` is set, `pola` connects through the proxy (HTTP CONNECT) unless `--host` is a loopback address or is listed in `NO_PROXY` or `no_proxy`.
Add the `polad` address to `NO_PROXY` or `no_proxy` to connect directly.
The gRPC library also reads `GRPC_GO_LOG_SEVERITY_LEVEL`, `GRPC_GO_LOG_VERBOSITY_LEVEL`, and `GRPC_GO_LOG_FORMATTER` for its own logging.

JSON output is a single line. Pipe it through `jq` to format it like the examples.

## Commands

| Command | Description |
| ------- | ----------- |
| [`pola session [peer-address] [detail]`]({{< ref "/docs/reference/pola/session#show-sessions" >}}) | Show PCEP sessions. |
| [`pola session delete <peer-address>`]({{< ref "/docs/reference/pola/session#close-a-session" >}}) | Close a PCEP session. Alias: `del`. |
| [`pola sr-policy list [--peer <address>]`]({{< ref "/docs/reference/pola/sr-policy#list" >}}) | List SR Policies per session. |
| [`pola sr-policy add -f <file> [--no-sid-validate]`]({{< ref "/docs/reference/pola/sr-policy#add" >}}) | Create or update an SR Policy. |
| [`pola sr-policy delete -f <file>`]({{< ref "/docs/reference/pola/sr-policy#delete" >}}) | Delete an SR Policy. |
| [`pola ted`]({{< ref "/docs/reference/pola/ted" >}}) | Show the TED. |
| [`pola completion <shell>`](#shell-completion) | Generate a shell completion script. |

`pola <command> --help` shows the flags of each command. `pola` without arguments prints the help.

## Exit status

`pola` exits with 0 on success and 1 on any error, including an unknown command or flag and a failed connection to `polad`.
Errors are printed to standard error as `Error: <message>`.
Most commands then print their usage to standard output, but some, such as `pola session delete`, do not.
An unknown command instead prints `Run 'pola --help' for usage.`

## Shell completion

```bash
pola completion bash|zsh|fish|powershell
```

This command prints a completion script.

```bash
# Bash (Linux)
pola completion bash > /etc/bash_completion.d/pola
# Zsh
pola completion zsh > "${fpath[1]}/_pola"
# Fish
pola completion fish > ~/.config/fish/completions/pola.fish
```

Start a new shell afterwards. `pola completion <shell> --help` shows the instructions for other platforms.
