# Canter CLI

The public, provider-neutral CLI for [Canter](https://canter.dev). It connects a
durable agent installation, persists its rotating credentials explicitly, and
reconstructs workspace state in a fresh conversation.

## Install a released binary

Download a versioned archive and its `SHA256SUMS` from a published
[GitHub Release](https://github.com/canter0/canter-cli/releases). If no binary
release is listed, use `go install` below. Pick the archive for your machine:

| Platform | Archive |
| --- | --- |
| macOS Apple Silicon | `canter_<version>_darwin_arm64.tar.gz` |
| macOS Intel | `canter_<version>_darwin_amd64.tar.gz` |
| Linux x86-64 | `canter_<version>_linux_amd64.tar.gz` |
| Linux ARM64 | `canter_<version>_linux_arm64.tar.gz` |
| Windows x86-64 | `canter_<version>_windows_amd64.zip` |
| Windows ARM64 | `canter_<version>_windows_arm64.zip` |

On macOS and Linux, `uname -s` and `uname -m` identify the archive:
`Darwin`/`arm64` is `darwin_arm64`, `Darwin`/`x86_64` is `darwin_amd64`,
`Linux`/`x86_64` is `linux_amd64`, and `Linux`/`aarch64` is `linux_arm64`. On
Windows, `$env:PROCESSOR_ARCHITECTURE` reports `AMD64` or `ARM64`.

Verify the archive against the release's `SHA256SUMS` before unpacking:

```sh
# macOS
archive=canter_0.2.1_darwin_arm64.tar.gz
grep " $archive\$" SHA256SUMS | shasum -a 256 -c -

# Linux
archive=canter_0.2.1_linux_amd64.tar.gz
grep " $archive\$" SHA256SUMS | sha256sum -c -
```

```powershell
# Windows PowerShell: compare the digest with the matching SHA256SUMS line
Get-FileHash .\canter_0.2.1_windows_amd64.zip -Algorithm SHA256
```

Extract the archive — it contains only the executable and license notices —
and move `canter` (or `canter.exe`) into a user-owned directory on `PATH`:

```sh
tar -xzf "$archive"
mkdir -p "$HOME/.local/bin"
install -m 0755 canter "$HOME/.local/bin/canter"  # add it to PATH if needed
```

```powershell
Expand-Archive .\canter_0.2.1_windows_amd64.zip -DestinationPath .\canter-cli
# Move canter-cli\canter.exe into a directory on your user PATH.
```

The binary needs no Go, Node, or npm. Confirm it runs:

```sh
canter --version
canter discover
```

## Install with Go

`go install` remains an equally supported install path:

```sh
go install github.com/canter0/canter-cli/cmd/canter@latest
```

## Credentials

There are two credential kinds, and they are not interchangeable:

- **Agent installations** — `canter connect --env-file PATH` starts a
  browser-approved device authorization and persists a rotating
  `CANTER_AGENT_ACCESS_TOKEN`/`CANTER_AGENT_REFRESH_TOKEN` pair in the
  env file. This is the credential coding agents use for `whoami`,
  `bootstrap`, `refresh`, `mcp`, and `sandbox list` workspace inference.
- **Personal API key** — a key you create in the browser at canter.dev,
  supplied as `CANTER_API_KEY` (ambient or in the env file). `canter auth
  whoami` verifies it and prints your account identity. Inspection commands
  fall back to an agent token only where the service allows it.

## Agent examples

```sh
canter discover
canter connect --env-file .canter/agent.env --name 'Codex on my Mac'
canter bootstrap --env-file .canter/agent.env
canter mcp --env-file .canter/agent.env
canter refresh --env-file .canter/agent.env
```

Credential files are written atomically with mode `0600`. Refresh holds a
local lock across read, server rotation, and persistence so concurrent
conversations sharing one explicit file do not replay a rotated token.

## Read-only inspection

The `auth`, `sandbox`, and `ci` groups only read through the agent boundary:

```sh
canter auth whoami                          # account identity for a personal key
canter sandbox list --workspace wrk_...     # workspace sandbox listing
canter ci status --workspace wrk_...        # CI overview
canter ci inspect --workspace wrk_... --job job_...   # one job's detail document
```

They cannot mutate anything: no sandbox execution, CI mutation, or deploy is
offered.

The CLI cannot authorize its own Changes and contains no HostVDS, R2, raw VM,
or provider credential interface. Agents use the MCP capabilities discovered
at `/.well-known/canter` for System inspection, typed Change drafting,
standing policy evaluation, and focused human approval requests.

## Maintainer releases

No binary release has been published yet and there are no hosted installer
scripts. The intended flow, gated to maintainers:

1. Before the first tag, require an active `v*` tag ruleset restricting
   creating, updating, and deleting release tags to maintainers. A
   maintainer then creates a stable `vX.Y.Z` tag on a reviewed `main`
   commit — never reusing or moving an existing tag.
2. CI builds and smoke-tests the six native archives on their own
   platforms, then — only for a tag push — creates a **draft** release,
   uploads the six archives plus `SHA256SUMS`, and verifies the uploaded
   asset names and bytes against the tested candidates.
3. Before making the draft public, the maintainer confirms the draft asset
   verification step passed. After publishing, the maintainer anonymously
   redownloads all six archives plus `SHA256SUMS`, compares the hashes
   against the approved build bytes, smoke-tests a public archive against a
   loopback fixture, and verifies
   `go install github.com/canter0/canter-cli/cmd/canter@<tag>`.
