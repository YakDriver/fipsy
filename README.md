# fipsy

_Everybody raise the bar, gettin' fipsy!_

fipsy gathers evidence about how a Go program uses cryptography and compares it with a FIPS 140-3 (_One, here comes the four to the oh dash three_) policy: the Go Cryptographic Module's validated versions and the rules in their Security Policies. It reports uses outside the module, module algorithms used in ways the Security Policy doesn't allow, and uses it can't decide. It never certifies or validates anything: modules are validated, and only a program's owner can claim the program uses one correctly.

**Documentation: [yakdriver.github.io/fipsy](https://yakdriver.github.io/fipsy/)**, with every command, setting, rule, approved service, and limit. [The design](docs/design/initial.md) records why fipsy works as it does.

## Commands

| Command | What it checks |
|---|---|
| `fipsy scan [packages]` | Build settings, and uses in the packages' source. |
| `fipsy binary <file>` | A built program's build settings, and the cryptography linked into it. |
| `fipsy run [packages] -- go test -json ./...` | What `fipsy scan` checks, and which uses fail when the tests run under `GODEBUG=fips140=only`. `--from` reads a saved run. |
| `fipsy-vet [packages]` | Uses in the packages' source, as a `go/analysis` tool for `go vet` and CI. |
| `fipsy rules [--module v]` | Lists the build checks and rules, with their module versions and sources. |
| `fipsy version` | Prints fipsy's version, the Go it was built with, and when its policy data was last checked. |
| `fipsy explain <rule>` | Explains one rule: what it covers, its argument checks and their thresholds, what else keeps a use from being approved, what to change, and how to waive a use. |

`fipsy scan`, `fipsy run`, and `fipsy binary` print JSON by default, text with `--format text`, or an audit summary with `--format markdown`. `fipsy scan --format sarif` writes SARIF for GitHub code scanning. They exit 0 when clean, 1 for findings, and 2 on error. `fipsy binary` exits 1 only for a failing build check: linked functions never fail it. A waiver problem always fails `fipsy scan`, whatever `fail_on` says. [Exit codes](docs/commands.md#exit-codes) has the details. `fipsy explain` prints text by default, or JSON with `--format json`, and an unknown rule ID is an error that lists close matches.

The audit summary is for readers outside engineering. It gives the result and why, the scope, the criteria with their citations, the findings and the approved and unassessed uses, the waivers, the limitations of each kind of evidence, and a command that repeats the scan. It's written from the same data as the JSON, so the two always agree.

Each report starts with the fipsy that wrote it: its version, the Go it was built with, when its policy data was last checked, and, for a build from a checkout, the commit and whether the tree was modified. `fipsy version` prints the same.

Each report also records what it checked, so it can be read and rerun without knowing fipsy:

- **Inputs:** the package patterns, `fail_on`, `include_tests`, `entry_points`, the required module, the go environment's `GOFLAGS`, and the SHA-256 of `fipsy.hcl` and its waiver files. `fipsy binary` records the file's SHA-256, read from the same open file as everything else it reports.
- **Scope:** what the checks covered and what they didn't, each with a reason, such as test files and a runtime `GODEBUG`. `fipsy scan` lists the packages and modules it scanned, and the dependency packages and modules.
- **Criteria:** the build checks and rules that apply to the target's module, with their sources. Text reports list them by ID.
- **Uses:** `fipsy scan` lists every reference in the scanned source to a function of `crypto`, the packages below it, and `golang.org/x/crypto`, and to third-party cryptography that a rule covers, with a count for each class. A use that no rule flags is `approved` when it's an approved service of the target's module in its Security Policy, such as SHA-256 or HMAC with a long enough key, and `unassessed` otherwise. With the module unknown, nothing is `approved`. `fipsy rules` lists the approved services with their citations. Approved uses never fail the scan, unassessed ones only when `fail_on` includes them, and text reports count both by function.

_Tell 'em, "Patch 'nother round, we'll scan plenty more!"_

The JSON has a `schema` version, which changes when a field is removed or its meaning changes.

```sh
go install github.com/YakDriver/fipsy/cmd/fipsy@latest
go install github.com/YakDriver/fipsy/cmd/fipsy-vet@latest
```

## Configuration

`fipsy.hcl`, in the directory of `go.work` or else `go.mod`, sets the target build, the policy, and waivers. Every setting has a default, so no file is needed. Flags such as `--fail-on`, `--include-tests`, and `--entry-points` override it.

```hcl
target {
  gofips140 = "v1.26.0"
}

policy {
  fail_on       = ["not-allowed", "outside-module", "unknown"]
  include_tests = false
  entry_points  = "auto"
}
```

A dependency's use counts only when an entry point reaches it. `entry_points = "auto"` takes them from the module's structure: `main` and the packages it links for each main package that matches the patterns, and the exported API for each other matching package that other modules can import, which is one with no `internal` element in its path. A module with both gets both, and a library with no main package can be scanned. `main`, `exported`, and `both` choose instead. A use, in the scanned packages or a dependency, that runs only when a `crypto/fips140.Enabled()` guard is false is guarded and doesn't fail, since a program in FIPS 140-3 mode skips it. From the exported API, a guard isn't folded, because the importer chooses whether to run in FIPS 140-3 mode.

## Waivers

A waiver records a decision about a use. It doesn't change the use's class, but a waived use doesn't fail `fipsy scan` and gets no `fipsy-vet` diagnostic. `fipsy scan` reports it as waived, with the category and reason.

```go
sum := md5.Sum(body) //fipsy:waive non-security Content-MD5 header that the API requires

//fipsy:waive protocol RFC 6455 WebSocket handshake
h := sha1.Sum(key)
```

- A waiver after code applies to its line. A waiver on its own line applies to the next line. It waives every use on that line, whatever the rule.
- A dependency's `//fipsy:waive` comments don't apply: a waiver records the program owner's decision. They do apply in the owner's code that the patterns don't match: the main module's other packages, workspace modules, and submodules that a directory replaces. Waiver blocks apply to dependencies.
- The category is `non-security`, `protocol`, `legacy`, `accepted-risk`, or `verified`, and a reason is required. `verified` records that the owner checked a use fipsy couldn't decide is an approved service, with the evidence in the reason, and can't waive a `not-allowed` or `outside-module` use.
- A waiver with another category, with no reason, or that matches no use is a finding.

A waiver block in `fipsy.hcl`, or in a file that `waiver_files` names, waives uses by package, by function, or both, and names an owner:

```hcl
waiver "cache-keys" {
  package  = "example.com/app/internal/cache" # an import path
  uses     = ["crypto/sha1.Sum"]              # full function names
  category = "non-security"
  reason   = "Cache keys. No security is claimed."
  owner    = "@app-team"
  expires  = "2027-06-30"                     # the last day it applies
}
```

- A comment at the call site wins over a block. When several blocks match a use, the first waives it.
- An expired block waives nothing, and each use it matches is a `waiver-expired` finding. `fipsy scan --date` sets the day it checks against, and the report records it.
- `fipsy scan` reports a block that matches no use in the scanned packages or their dependencies as `waiver-unused`. `fipsy-vet` sees one package at a time, so it doesn't report unused blocks.

## fipsy-vet in CI

_Someone scan this on the double, sort of risky._

`fipsy-vet` runs the same source rules as `fipsy scan`, one package at a time, standalone or under `go vet`. `fipsy scan` stays the full check: it knows the program's build settings and which packages each program links.

```sh
fipsy-vet ./...                                 # exits 3 for diagnostics
go vet -vettool="$(command -v fipsy-vet)" ./... # exits 1 for diagnostics
```

- `fipsy-vet` reads `fipsy.hcl`, or the file that `-fipsy.config` names, for `fail_on`, `include_tests`, and `module`. Only uses whose class is in `fail_on` get a diagnostic.
- Module versions come from the nearest `go.mod`, which decides, for example, whether a `golang.org/x/crypto` function forwards to the standard library.
- A random source other than `crypto/rand.Reader` is `unknown`, because `cryptocustomrand` is set per program. `fipsy scan` resolves it.
- ML-DSA is `unknown` unless `fipsy.hcl` names the module, with `target.gofips140` or `policy.module`: v1.26.0 approves it, and with v1.0.0 or v1.0.1 `crypto/mldsa` always fails. `target.gofips140` is resolved as the go command resolves it, in the toolchain's `lib/fips140`, so `certified` selects what it does for that Go version. `policy.module` names the module only when `target.gofips140` is unset. If both are set, they have to agree, and `latest` or `off` agrees with no module.
- Most of the cost is the build. Either way, the go command first compiles the dependencies into the build cache, so the first run after a dependency changes takes about as long as building the tests, and later runs take seconds. Standalone, fipsy-vet holds all the packages' types in memory at once. Under `go vet`, it also type-checks each dependency once, and go vet caches each run, so a rerun analyzes only what changed. Before Go 1.26, go vet doesn't cache a package with diagnostics. [Cost](docs/commands.md#cost) has measurements.
- No editor runs fipsy-vet directly: gopls runs only its built-in analyzers, and golangci-lint has no fipsy-vet plugin. Run `go vet -vettool=...` from the editor instead.
- `go vet` caches results by source, tool, and flags. fipsy-vet puts `fipsy.hcl` and its waiver files in its tool ID, so a change to them runs it again, but not the day or the contents of a `-fipsy.config` file. Pass `-fipsy.date=$(date +%F)` so a cached result doesn't outlive a waiver's expiry.

A GitHub Actions job:

```yaml
fips:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v7
    - uses: actions/setup-go@v7
      with:
        go-version-file: go.mod
    - run: go install github.com/YakDriver/fipsy/cmd/fipsy-vet@latest
    - run: fipsy-vet ./...
```

## Code scanning

`fipsy scan --format sarif` writes SARIF 2.1.0 for GitHub code scanning. A result is something the scan fails on, so the scan exits 1 exactly when the SARIF has a result at level `error`:

- a failing build check, at the `godebug` line that decides it, or else at `go.work` or `go.mod`, once for all the main packages it fails, and a build check's warning at level `warning`;
- an unwaived use whose class is in `fail_on` and that runs in the target. A dependency's use is in the module cache, which code scanning can't show, so its location is the last step of its call path in the repository, and the path's steps in the repository are a code flow;
- a waiver problem, at the waiver, and an expired waiver block once, at the block, with the uses it no longer waives.

A waived use isn't a result: code scanning doesn't read SARIF suppressions, so it would show the use as an open alert. The JSON and Markdown reports record waivers. Paths are relative to the root of the repository that holds the scanned directory, the nearest directory with a `.git` entry, as code scanning resolves them, so a scan can start in a subdirectory. Columns count Unicode code points. A result with no place in the repository at all, not even `go.mod`, is an error. `fipsy binary` doesn't write SARIF: a built program's findings have no place in the source.

```yaml
fips-code-scanning:
  runs-on: ubuntu-latest
  permissions:
    contents: read
    security-events: write
  steps:
    - uses: actions/checkout@v7
    - uses: actions/setup-go@v7
      with:
        go-version-file: go.mod
    - run: go install github.com/YakDriver/fipsy/cmd/fipsy@latest
    - run: go mod download
    - run: fipsy scan --format sarif ./... > fipsy.sarif
    - uses: github/codeql-action/upload-sarif@v4
      if: always()
      with:
        sarif_file: fipsy.sarif
        category: fipsy
```

fipsy runs the go command offline, so `go mod download` fetches the modules first. The scan step fails the job on findings, and `if: always()` uploads the results anyway. `upload-sarif` adds the fingerprints that code scanning uses to track an alert across commits.
