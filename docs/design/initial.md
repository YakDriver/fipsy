# fipsy design

Status: initial sketch. Nothing is built yet. Decisions made since the first draft are under [Decisions](#decisions). [research.md](research.md) has the sources and measurements this design relies on.

## Problem

Since Go 1.24, building against the validated Go Cryptographic Module takes one setting: `GOFIPS140=v1.26.0 go build`. Everything after that is still manual:

1. Confirm the build used a validated module version and runs in FIPS mode. `GOFIPS140=certified` on Go 1.27.5 selects v1.0.0, not the newer certified v1.26.0, and a runtime `GODEBUG=fips140=off` turns FIPS mode off.
2. Find every cryptographic operation, in the program and in its dependencies. terraform-provider-aws has 2,217 non-standard packages from 388 modules.
3. Decide for each one whether it's inside the module, used with allowed parameters, or outside the module.
4. For each use outside the module, decide whether it's a security function. MD5 for an S3 checksum isn't. OpenPGP encryption of an IAM secret is.
5. Record those decisions so the next release doesn't repeat them, and show the evidence to whoever reviews the system.

Today that means gosec on first-party code, a test run under `GODEBUG=fips140=only`, and a spreadsheet. gosec doesn't see dependencies or the module's parameter rules. `only` sees only the paths tests exercise, and it panics on checksums as readily as on passwords.

## Goal

fipsy gathers the evidence for steps 1 to 3, records the decisions from steps 4 and 5, and reports both. A person decides. A good report reads like this (illustrative, not measured yet):

> terraform-provider-aws, linux/amd64 binary built with Go 1.27.5 and `GOFIPS140=v1.26.0-cd900eea` (CMVP #5581, Active, sunset 2031-11-12). `DefaultGODEBUG=fips140=on`. Linux on x86-64 is a vendor-affirmed environment.
>
> Outside the module, not waived: `iam.encryptValue` → `pgpkeys.EncryptShares` → `openpgp.Encrypt` in `github.com/ProtonMail/go-crypto` v1.5.2. Reachable and linked. Used by `aws_iam_access_key`, `aws_iam_user_login_profile`, and `aws_lightsail_key_pair`.
>
> Outside the module, waived as `non-security`: 11 MD5 and SHA-1 call sites in the AWS SDK checksum and SQS packages, `smithy-go`, and `google/uuid`.
>
> Unknown: 2 HMAC call sites whose key length isn't a constant.
>
> No calls to `fips140.WithoutEnforcement`.

Non-goals:

- Certifying or validating anything, or saying a program is compliant.
- Deciding whether a use is a security function. fipsy can show known patterns as suggestions, labeled as inferences.
- Rewriting code. It can name the approved replacement in a finding.
- Other languages. Other Go module backends (OpenSSL-based toolchains) only if a real use needs them.

## How it works

```
 build settings ──┐
 binary symbols ──┤
 call graph ──────┼──> inventory ──> classify ──> waivers ──> report
 only-mode run ───┘     (uses)        (rules)      (decisions)  (JSON, text, SARIF)
```

### Evidence

Each kind answers a different question. A finding lists every kind that supports it.

| Kind | Source | Answers |
|---|---|---|
| `declared` | `debug/buildinfo`, `go.mod` `godebug` lines, `//go:debug` directives | Which module version, FIPS mode default, platform, cgo, `GOEXPERIMENT` |
| `linked` | The binary's symbol table | Is this function in the shipped build for this platform and tag set? |
| `referenced` | A package's syntax and types (the `go/analysis` analyzer) | Does this package's source call this function or use it as a value? |
| `reachable` | Whole-program SSA call graph | Can `main` reach this call, by which path, with which arguments? |
| `observed` | `go test -json` under `GODEBUG=fips140=only` | Did a run perform a non-approved operation, and where? |
| `waived` | Waiver file or inline comment | Did someone decide about this use, and why? |

`declared` and `linked` come from one artifact and are exact for it. `referenced` is exact for the source but says nothing about whether `main` reaches the reference. `reachable` overapproximates: dynamic dispatch, function values, and reflection add edges that may never run. `observed` underapproximates. The report keeps them apart, so a reader can see that a use is linked and reachable but never observed, for example.

### Inventory

A use is one call site of a cryptographic function, in first-party code or a dependency. It records:

- the function, by its full name (`crypto/md5.Sum`, `(*crypto/rsa.PrivateKey).Sign`);
- the call site, package, and module version;
- the direction: encrypt or decrypt, sign or verify, generate or import;
- each argument that decides a rule, resolved to a constant, a known function (`sha256.New`), or `unknown`;
- the shortest call path from an entry point;
- the evidence kinds that support it.

Entry points are the program's `main` packages. Test code is out of scope by default, because compliance is about the product and tests don't ship. `_test.go` files, test-only packages, and `testdata` aren't scanned, and a use reachable only from tests isn't a finding. `include_tests = true` adds them. `run` still uses tests, but only to exercise product code: a non-approved operation counts only when it happens in a non-test frame.

### Classification

| Class | Meaning |
|---|---|
| `approved` | An approved service of the selected module, with every deciding argument known and allowed. |
| `not-allowed` | A module algorithm used in a way the Security Policy forbids, such as GCM with caller nonces or a 1024-bit RSA key. |
| `outside-module` | An algorithm or implementation the module doesn't provide: MD5, SHA-1, DES, RC4, DSA, X25519, ChaCha20-Poly1305, third-party and cgo crypto. |
| `unknown` | A deciding value isn't known statically. The finding names it. |
| `unassessed` | A cryptography use that no rule flags and that fipsy has no basis to classify as approved. It isn't a finding: it lists what fipsy didn't judge. |

Every reference in scanned source to a function or method of `crypto`, a package below it, or a package of `golang.org/x/crypto` is a use with a class, and so is a reference to third-party cryptography that a rule covers. A call through an interface is a use only when a rule flags it, such as `cipher.Block.Encrypt` for ECB. Otherwise the call that made the value chose the algorithm, and that call is the use. `approved` needs a positive basis: the function is in the approved-services table for the target's module, citing the Security Policy's Approved Algorithms and Approved Services tables, and every argument check that covers it resolved and passed. A use without one is `unassessed`, never `approved` by default. A service that depends on state the whole program can change, such as `crypto/rand.Reader` or the hash `crypto.RegisterHash` registered last, isn't in the table, because a dependency fipsy doesn't scan can change it.

`crypto/tls` is a special case. In FIPS mode the module drops non-approved versions, suites, and curves without an error. A `tls.Config` that lists non-approved options is `approved` with a note that they have no effect. A config that leaves nothing approved is `not-allowed`, because its handshakes will fail.

### Rules

Rules are a Go table compiled into the binary, one entry per check, each with the module versions it covers and its source. A Go table rather than an expression language in a config file: the checks need type information (is this argument `sha1.New`?), and a small language would be machinery with one user.

The first sources:

- Security Policy #5581 Table 8 (not-allowed uses) and §2.7 (PBKDF2, GCM, ML-KEM, ML-DSA rules);
- the approved algorithm list on certificate #5581;
- `crypto/internal/fips140only/fips140only_test.go` and `crypto/tls/defaults_fips140.go` at `go1.27.5`;
- the matching documents for v1.0.0 (#5247).

**Rules are checked against `only`.** Each rule has fixtures. A differential test builds every fixture with `GOFIPS140`, runs it under `GODEBUG=fips140=only`, and compares the runtime result with the static class. They must agree, except for documented differences where the Security Policy is stricter than `only` (PBKDF2 iteration count) or `only` is stricter than FIPS scope (non-security MD5). The test catches rule drift when a new Go release changes `only`.

### Dependencies

Dependencies get the same rules as first-party code, through the whole-program call graph:

- **Fold FIPS branches.** Code such as `x/crypto/ssh` and the AWS SDK branches on `fips140.Enabled()`. When the target build runs in FIPS mode, the analysis treats it as `true` and drops the other branch. Without this, the scan would report the ChaCha20 and RC4 ciphers that `x/crypto/ssh` already removes in FIPS mode.
- **Forward through wrappers.** `x/crypto/hkdf`, `pbkdf2`, `sha3`, `ed25519`, and `curve25519` call the stdlib. The use is classified at the stdlib call, and the path shows the wrapper.
- **Find other implementations.** Packages outside the stdlib with types that implement `cipher.Block`, `cipher.AEAD`, `cipher.Stream`, or `hash.Hash` are candidates for their own crypto. Known crypto modules (`ProtonMail/go-crypto`, `cloudflare/circl`) are `outside-module` directly. Others are `unknown` until classified, because CRC32 and xxhash also implement `hash.Hash`.
- **Find cgo crypto.** `CGO_ENABLED`, `GOEXPERIMENT`, and linked C symbols such as OpenSSL's `EVP_` functions.
- **Report by module.** Findings group by `module@version` with a call path from the program, as govulncheck reports vulnerabilities, so the owner can see which of their calls brings each use in.

Common dependency uses recur across programs: AWS SDK checksums, UUID v3 and v5, WebSocket handshakes. fipsy can ship known uses as data keyed by module, version range, and function, each with a suggested category and a link to the dependency's source line. They appear as suggestions. A suggestion never waives a finding by itself.

### Waivers

A waiver records a decision. It lives in a config file or, for first-party code, in a comment at the call site.

```hcl
waiver "aws-checksums" {
  package  = "github.com/aws/aws-sdk-go-v2/service/internal/checksum"
  uses     = ["crypto/md5.New", "crypto/sha1.New"]
  category = "non-security"
  reason   = "Integrity checksums that the S3 API requires. No security is claimed."
  owner    = "@YakDriver"
  expires  = "2027-06-30"
}
```

```go
sum := md5.Sum(body) //fipsy:waive non-security Content-MD5 header required by the API
```

- Categories: `non-security` (checksum, cache key, identifier), `protocol` (an RFC requires the algorithm and it protects nothing, such as the WebSocket handshake), `legacy` (decrypting or verifying existing data), and `accepted-risk`.
- An inline waiver after code applies to the uses on its line. One on its own line applies to the uses on the next line.
- `fipsy-vet` gives a waived use no diagnostic, so `go vet` can pass. `fipsy scan` reports it as waived, and it doesn't fail the scan.
- A waiver can match a package, a function, or a call site. It can't turn a finding into `approved`. Waived findings keep their class and are reported as waived.
- Calls to `fips140.WithoutEnforcement` are waivers written in code. Each needs a matching waiver, or it's a finding.
- Waivers that match nothing, or have expired, are findings.

### Report

JSON by default, with a schema version. `--format text` for people. `--format markdown` for an audit summary: the result, scope, criteria, results, exceptions, limitations, and how to reproduce it, from the same data as the JSON. SARIF for GitHub code scanning. The exit code is 0 when no unwaived finding has a class in `fail_on`, 1 when one does, and 2 on error. `fail_on` defaults to `not-allowed`, `outside-module`, and `unknown`, so an unknown fails until someone resolves or waives it. Build-setting problems (no `GOFIPS140`, FIPS mode off by default, an unlisted platform) always fail.

Every finding carries its rule ID, its source citation, and its evidence kinds. Build settings come first in the report, because a wrong module version or a disabled FIPS mode makes every other finding moot.

Every report records its inputs (patterns, effective policy, and the SHA-256 of each config or waiver file read, or of the binary), its scope (what the checks covered and didn't, each with a reason), and its criteria (the build checks and rules for the target's module, with sources). A reader can then judge a result without knowing fipsy.

Above the build settings, every report names the fipsy that wrote it, from fipsy's own build info: its version, its Go version, the date its policy data was last checked, and any VCS revision, time, and modified flag. A saved report can be traced to a fipsy and rerun with it, and a report from a dirty local build says so.

## Interface

| Command | Purpose |
|---|---|
| `fipsy scan [packages]` | Build settings, inventory, classification, and waivers for source |
| `fipsy binary <file>` | Build settings and linked uses for a built program |
| `fipsy run -- go test ./...` | Run tests under `GODEBUG=fips140=only` and map failures to uses |
| `fipsy rules` | List rules with their module versions and sources |
| `fipsy explain <rule>` | Show one rule, its source, and an approved replacement |
| `fipsy-vet [packages]` | The first-party analyzer, standalone or as `go vet -vettool` |

### Configuration

A `fipsy.hcl` file at the module root holds the target build, the policy, and waivers. Flags override single settings (`--fail-on`, `--include-tests`). Every setting has a default, so a scan runs with no file.

```hcl
target {
  packages  = ["."]
  goos      = "linux"
  goarch    = "amd64"
  tags      = []
  gofips140 = "v1.26.0"
}

policy {
  module        = "v1.26.0"
  fail_on       = ["not-allowed", "outside-module", "unknown"]
  include_tests = false
}

waiver_files = ["fipsy-waivers.hcl"]

waiver "aws-checksums" {
  # as in Waivers
}
```

Waivers can grow long, so they can also live in separate files (`waiver_files`).

- The file is `fipsy.hcl` in the directory of `go.work`, or of `go.mod` outside a workspace. Outside a module, the defaults apply.
- `packages` are go command patterns. A relative directory pattern, such as `./cmd/...`, is relative to the file's directory. Patterns on the command line replace them.
- `--gofips140`, `--goos`, `--goarch`, `--tags`, `--fail-on`, and `--include-tests` override the file. Without either, `go env` decides the target.
- `module` is the module version the target has to select. A target that selects another, or none, fails with `module-required`. Unset, any module the build settings accept will do.
- `fail_on = []` fails on no class of use. Build-setting fails still fail.
- `tags`, when set, even to `[]`, replace any `-tags` in GOFLAGS. Unset, GOFLAGS' tags apply, and the report shows them.
- A waiver needs a category, a reason, and an owner, and it matches by `package`, `uses`, or both.
- Waiver files hold only `waiver` blocks and have to be inside the config file's directory. Waiver names are unique across files.
- Unknown attributes and blocks, wrong types, and invalid values are errors with a file and line.

### Analyzer

The first-party rules are also a `go/analysis` analyzer, for fast feedback in CI and editors. It runs per package, so it can't report reachability from `main` or call paths. `scan` stays the full check and the record of findings.

Proposed packaging, in this order:

1. **A `multichecker` binary, `cmd/fipsy-vet`.** `multichecker.Main` runs standalone (`fipsy-vet ./...`) and also speaks the `go vet -vettool` protocol: in x/tools v0.53.0 it hands off to `unitchecker` when given a `.cfg` file. Nothing else to install or build. It reads the same `fipsy.hcl`, honors `//fipsy:waive`, and reports waived findings as waived. Under `go vet`, analysis facts flow up from dependencies through the build cache, so a later version could carry summaries such as "this dependency function calls MD5" up to first-party call sites. terraform-provider-aws's `providerlint` uses the same `multichecker` packaging.
2. **A golangci-lint module plugin**, when a user needs it. It's a thin adapter over the same analyzer. A module plugin requires `golangci-lint custom` to build a separate golangci-lint binary pinned to one golangci-lint version, and the analyzer's settings would come from `.golangci.yml` rather than `fipsy.hcl`. golangci-lint's `//nolint` comments and exclusion rules also hide findings without counting them, which breaks the visible-waiver invariant. `scan` ignores `//nolint`, so the report stays complete either way.

## Implementation choices

| Area | Choice |
|---|---|
| Language | Go. A single binary, and the analysis libraries the Go team uses. |
| Loading | `golang.org/x/tools/go/packages` with the target's `GOOS`, `GOARCH`, tags, and `GOFIPS140`. |
| Call graph | SSA with VTA from `golang.org/x/tools`, as govulncheck uses. |
| Binaries | `debug/buildinfo` and the symbol and pcln tables. |
| Rules | A compiled-in Go table with citations. |
| Config and waivers | HCL (`fipsy.hcl`), like the other YakDriver tools. |
| Policy data | Certificate status, sunset dates, and environments, shipped with a "last checked" date. No network calls. |

## Milestones

1. **Build settings and binaries.** Read build info and report the module version, the alias trap, `DefaultGODEBUG`, platform against the environment list, cgo, and `GOEXPERIMENT`. List linked crypto functions. This is cheap and exact. Measure it on a terraform-provider-aws binary.
2. **Rules and the first-party analyzer.** The rule table from the sources above, fixtures, the differential test against `only`, and `fipsy-vet`.
3. **Dependencies.** The whole-program call graph with FIPS branch folding, call paths, and detection of other implementations. Measure time and finding counts on terraform-provider-aws.
4. **Waivers and reports.** HCL and inline waivers, stale and expired checks, and JSON, text, and SARIF output.
5. **Runtime evidence.** `run`, mapping `only` stacks to inventory uses, and coverage of which uses tests reached.
6. **Other scans**, below, when a real use needs one.

## Other scans

Each reuses the inventory and adds a policy or a small input scanner. None adds a second pipeline.

- **Post-quantum readiness.** Mark quantum-vulnerable public-key uses (RSA, ECDSA, EdDSA, ECDH) with the NIST IR 8547 dates. Export the inventory as a CycloneDX CBOM.
- **Algorithm transitions.** Dated SP 800-131A rules: SHA-1 ends 2030-12-31, and Rev. 3 rules once it's final.
- **Deployment settings.** `GODEBUG=fips140=off` in Dockerfiles, Kubernetes manifests, or systemd units. Measured: it turns FIPS mode off in a `GOFIPS140` binary.
- **Key material in the tree.** PEM keys and certificates with weak RSA sizes or SHA-1 signatures.
- **Other module backends.** OpenSSL-based Go toolchains have their own Security Policies, and a policy per backend would cover them.

## Open questions

- **Known dependency uses.** How do we ship them so they read as suggestions, and who keeps them current?
- **Analyzer packaging.** Confirm the proposal under [Analyzer](#analyzer), and check whether golangci-lint carries analysis facts from dependencies the way `go vet` does.
- **Service indicator.** The Security Policy's approved-mode signal is internal to the stdlib. Go has asked for feedback on a policy enforcement framework ([blog][goblog]). Could fipsy's waiver model inform that, or could a public indicator replace the runtime layer?
- **Environment list.** The Security Policy lists 26 or more tested environments and broad vendor-affirmed ones. How much of that can a binary check?

## Decisions

- **2026-12-10: Name.** The tool and repository are `fipsy`, renamed from `fipsy1403`. "FIPS compliance" colloquially means FIPS 140, and the shorter name also covers the other scans, which aren't specific to 140-3. The only other "Fipsy" found is an FPGA breakout board.
- **2026-12-10: Unknown fails by default.** `unknown` is in the default `fail_on`, configurable in `fipsy.hcl` or with `--fail-on`.
- **2026-12-10: Test code is out of scope by default.** FIPS 140-3 applies to the shipped product. `include_tests` opts in.
- **2026-12-10: HCL configuration.** `fipsy.hcl` holds the target, policy, and waivers. No setting is required.
- **2026-12-14: Unassessed uses.** Reports list every cryptography use, including those no rule flags, as `unassessed`, so a clean result shows what fipsy didn't check. `unassessed` isn't in the default `fail_on`, and a strict policy can add it.
- **2026-12-14: Approved uses.** `approved` comes from a cited table of approved services per module and an explicit pass from every argument check, never from the absence of a finding. `approved` can't be in `fail_on`.
- **2026-12-14: Waiver blocks.** A block matches by import path, full function name, or both. A comment wins over a block, and the first matching block wins over later ones. An expired block is a finding at each use it matches and waives nothing. Only `fipsy scan`, which sees every scanned package, reports unused blocks, and a block for a dependency is unused until fipsy scans dependencies. The day expiry is checked against is an input, `--date`, so a report can be repeated.

[goblog]: https://go.dev/blog/fips140
