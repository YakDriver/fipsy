# fipsy

fipsy gathers evidence about how a Go program uses cryptography and compares it with a FIPS 140-3 policy: the validated versions of the Go Cryptographic Module and the rules in their Security Policies.

## What it does

- Checks a build's settings, such as `GOFIPS140` and the `fips140` setting in `DefaultGODEBUG`, against the module's data. See [Build checks](evidence.md#build-checks).
- Lists every use of cryptography in the scanned packages' source and gives each use a class: `approved`, `not-allowed`, `outside-module`, `unknown`, or `unassessed`. See [Uses and classes](uses.md).
- Scans dependencies with the same rules. A dependency's use fails a scan only when an entry point reaches it or code fipsy can't follow may. See [Dependencies and reachability](reachability.md).
- Reads a built binary's build info and the cryptography linked into it. See [fipsy binary](commands.md#fipsy-binary).
- Runs tests under `GODEBUG=fips140=only` and maps their failures to the uses. See [fipsy run](commands.md#fipsy-run).
- Cites a primary source for every rule and every approved service: a Security Policy table or section, Go source at a release tag, or a NIST publication.
- Records waivers, the decisions a program's owner makes about uses, with a category, a reason, and an owner. See [Waivers](waivers.md).

## What it doesn't do

- fipsy never certifies, validates, or proves that a program runs in FIPS 140-3 mode. Modules are validated. Only a program's owner can claim that the program uses a validated module correctly.
- It doesn't run the program. `fipsy run` runs tests, which execute only what they test. A runtime `GODEBUG` can turn FIPS 140-3 mode off, and fipsy can't see it.
- It doesn't check the requirements a Security Policy puts on the calling application, such as how many messages one AES-GCM key encrypts.
- `fipsy scan` doesn't use the network: modules and the Go toolchain must already be local. `fipsy-vet` runs the go command with your environment, which can fetch modules. See [The go command](commands.md#the-go-command).

[Limits](limits.md) lists every limit.

## Install

fipsy builds with Go 1.27.5 or later.

```sh
go install github.com/YakDriver/fipsy/cmd/fipsy@latest
go install github.com/YakDriver/fipsy/cmd/fipsy-vet@latest
```

`fipsy scan` runs the local go command, and resolves `GOFIPS140` in that toolchain's `lib/fips140`. Install the Go version that builds your release.

## Quick start

Scan the module in the current directory for the build you ship:

```sh
go mod download
fipsy scan --format text --gofips140 v1.26.0 --goos linux --goarch amd64 ./...
```

The scan exits 0 when clean, 1 when it fails, and 2 on an error. See [Exit codes](commands.md#exit-codes).

Explain a finding's rule, by the ID the report gives:

```sh
fipsy explain md5
```

Waive a use that isn't for security with a comment on its line, or a [waiver block](waivers.md#waiver-blocks) in `fipsy.hcl`:

```go
sum := md5.Sum(body) //fipsy:waive non-security Content-MD5 header that the API requires
```

In CI, run `fipsy-vet` for fast diagnostics per package, and `fipsy scan` for the full check. `fipsy scan --format sarif` writes results for GitHub code scanning:

```sh
fipsy-vet ./...
fipsy scan --format sarif ./... > fipsy.sarif
```

See [SARIF](reports.md#sarif) for a GitHub Actions job.

## Documentation

- [Commands](commands.md): `fipsy scan`, `binary`, `run`, `rules`, `explain`, `version`, and `fipsy-vet`, with flags and exit codes.
- [Configuration](configuration.md): `fipsy.hcl`.
- [Evidence](evidence.md): the kinds of evidence, the build checks, and reach states.
- [Uses and classes](uses.md): what counts as a use, how it's classed, and the argument checks.
- [Dependencies and reachability](reachability.md): entry points, FIPS 140-3 mode guards, and paths.
- [Waivers](waivers.md): comments, waiver blocks, expiry, and waiver problems.
- [Reports](reports.md): JSON, text, Markdown, and SARIF.
- [Limits](limits.md): what fipsy can't show.
- [How the rules are tested](testing.md): fixtures, the differential test, and corpus measurements.
- Reference, generated from fipsy's policy data:
  - [Rules](reference/rules.md): build checks, rules, run checks, and waiver problems.
  - [Approved services](reference/approved-services.md): the approved services of each module, with their checks.
  - [Modules](reference/modules.md): module versions, certificates, sunset dates, platforms, and when the data was last checked.
- Design rationale: [design](design/initial.md) and [research](design/research.md).
