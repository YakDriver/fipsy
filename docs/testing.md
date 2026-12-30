# How the rules are tested

This page describes the evidence behind fipsy's rules: what the tests build and run, what they compare, and what they don't cover. Rule details are in [Rules](reference/rules.md) and [Approved services](reference/approved-services.md). Limits are collected in [Limits](limits.md).

Every test runs offline with the standard `go test`. CI runs `make test`, which is `go test -count=1 ./...`, on `ubuntu-latest` with the Go version in fipsy's `go.mod`.

## Fixtures

### Analyzer fixtures

The analyzer's fixtures are GOPATH-style packages under [`internal/analyzer/testdata/src`](https://github.com/YakDriver/fipsy/tree/main/internal/analyzer/testdata/src). The tests in `internal/analyzer/analyzer_test.go` and `calls_test.go` run them with x/tools' `analysistest`.

- Each expected diagnostic is a `// want` comment on its line, with a regular expression for the message, which includes the rule, the argument, and the class. A missing or extra diagnostic fails the test.
- Each fixture runs with the settings that `fipsy scan` works out for a program: the module version, `cryptocustomrand`, whether `crypto/rand.Reader` and each hash's registration are kept, the `golang.org/x/crypto` version, and whether a test binary links `testing/cryptotest`. Several fixtures run under more than one setting, such as module v1.0.0, v1.0.1, v1.26.0, and none.
- `golang.org/x/crypto`, ProtonMail's go-crypto, circl, and xxHash are stubs under `testdata/src`, with the real import paths and empty functions, so the tests need no downloads.

The fixtures cover:

- standard library and `golang.org/x/crypto` uses, x/crypto versions that forward to the standard library and versions that don't, and an old `x/crypto/sha3` that registers its hashes;
- test files in and out of scope, and a `//line` directive that names a test file;
- each module's approved services, including services that need `crypto/rand.Reader` or a hash's registration to be kept, `cryptocustomrand=1`, and `testing/cryptotest`;
- argument checks: cipher modes, GCM nonces, ECB, HMAC, HKDF, PBKDF2, RSA, ECDSA, Ed25519, ECDH, random sources, ML-DSA, and HPKE, with known and unknown values;
- types that implement hash and cipher interfaces, an exempt type, and implementations in the standard library or a package a rule covers;
- waiver comments and waiver blocks, including expiry and precedence.

Some tests check the fixtures as a set:

- `TestAnalyzer_coversRules` fails when no fixture triggers a rule. Only the linked-only rules are exempt: `tls-chacha20poly1305`, `tls-chacha20`, `tls-poly1305`, `x-poly1305-internal`, and `c-crypto`.
- `TestAnalyzer_approvedNeedsModule` scans the approved-services fixture with module v1.26.0 and with no module. With no module, every approved use has to be `unassessed`, and every other use has to be the same.
- `TestAnalyzer_blocks` checks that the first matching block waives a use, that a comment wins over a block, and that an expired block waives nothing and is a finding at each use it matches.

### Rule table

Tests in `internal/policy` and `cmd/fipsy` check the rule data itself:

- `TestRules`: every rule has a unique ID, a known class, a reason, an `https://` source, and known module versions. With the module unknown, a rule becomes itself, an `unknown` rule, or, for an approved service, `unassessed`. It never stays `approved`.
- `TestExplain` and `TestExplain_everyRule`: every rule has what `fipsy explain` prints, and every rule a check names exists.
- `TestReference` (in `cmd/fipsy`): the pages under `docs/reference` match the policy data. They're regenerated with `go test ./cmd/fipsy -run TestReference -update`.

### Reach fixtures

The reachability fixture is a small Go module, [`internal/reach/testdata/r`](https://github.com/YakDriver/fipsy/tree/main/internal/reach/testdata/r), with a `main` package, a `lib` package, an `ssh` package with `golang.org/x/crypto/ssh`'s algorithm tables, and a `pull` package that names a `lib` variable in a linkname. `internal/reach/reach_test.go` loads it with `go/packages` and checks the [reach state](evidence.md#reach-states) of named functions, including:

- functions called, not called, and reached only through a type's methods, a field's type, a slice's pointer type, a type argument, or reflection;
- function tables in package variables, read and unread, stores into elements and other packages' variables, reads that only test whether an element is there, calls in stored values, and each way a variable can share its storage;
- `ssh`'s tables, from a program that only parses a key and one that opens a connection;
- function literals, assembly that names a Go function, and `//go:linkname`, which makes a function unproven;
- a function with no summary, which is unproven, and test functions, which aren't roots unless tests are entry points;
- `crypto/fips140.Enabled()` guards, folded and not: `if` branches, statements after a taken branch that returns, `&&`, `||`, `else if`, `goto`, a shadowed `panic`, and a local variable set from the guard;
- the exported API as entry points, merged results, and the steps and positions of [paths](reachability.md#paths).

### CLI fixtures and golden reports

`cmd/fipsy/testdata` holds modules that the command tests scan or build:

- `markdown/pass` passes: approved and unassessed uses, a use a comment waives, and a use a waiver block waives.
- `markdown/fail` fails with a finding of each kind: an HMAC key fipsy can't resolve, an MD5 use that an expired block matches, a waived SHA-1 whose reason has Markdown and HTML in it, an unused comment, an unused block, and a dependency with a reachable, an unreachable, and a guarded use.
- `hello` and `md5` are programs for `fipsy binary` tests, and `scan` is a module for `fipsy scan` tests. `fipsy binary` tests build them in a subprocess with `GOFIPS140` set, so the test process's own settings don't change.

The golden reports are `markdown/pass.md`, `fail.md`, `pass.sarif`, and `fail.sarif`. `TestScan_markdownGolden` and `TestScan_sarifGolden` scan each fixture with `--gofips140 v1.26.0 --goos linux --goarch amd64 --date 2026-12-14` and compare the output byte for byte. Only fipsy's own version, and in Markdown the host's `CGO_ENABLED`, are replaced. The Markdown test scans each fixture twice and requires the same report. `TestScan_sarifResults` checks that the SARIF results are exactly what the scan fails on, and the SARIF test requires an `error` result exactly when the exit code is 1. `go test ./cmd/fipsy -run 'TestScan_(markdown|sarif)Golden' -update` rewrites the golden files, and the diff shows every change to a report.

Other `cmd/fipsy` tests build small modules in temporary directories, for cases such as workspaces, `-modfile`, `//go:debug` directives, cgo, offline loading, dependency paths, guards, and entry points.

## Differential test

`TestDifferential`, in [`internal/analyzer/differential_test.go`](https://github.com/YakDriver/fipsy/blob/main/internal/analyzer/differential_test.go), compares fipsy's classes with what Go's `GODEBUG=fips140=only` mode does at run time. `fips140=only` makes non-approved cryptography return an error or panic. It's an independent check that comes with Go, though it isn't the Security Policy, so the two differ in a few documented places.

### The program

[`internal/analyzer/testdata/src/differential/main.go`](https://github.com/YakDriver/fipsy/blob/main/internal/analyzer/testdata/src/differential/main.go) is one `package main` that imports only the standard library. Each case is a top-level function whose name is the case's. A case makes the use under test, and every other use in it is approved. Keys are made in the case, so the analyzer can trace them. The cases cover hashes, AES modes and GCM nonces, ECB, DES, RC4, DSA, X25519, HPKE, ML-KEM, ML-DSA, HMAC, HKDF, PBKDF2, RSA key generation, signatures, and encryption, ECDSA, Ed25519, ECDH, SHAKE, `(crypto.Hash).New`, and random sources other than `crypto/rand.Reader`.

The program prints `enforced` and the value of `crypto/fips140.Enforced()`, then one line per case: its name, `ok`, `error`, or `panic`, and the message.

### What the test builds and runs

For each module version, v1.26.0 and then v1.0.0, the test:

1. Builds the program with `go build`, with `GOFIPS140` set to the version, `GOTOOLCHAIN=local`, `GOPROXY=off`, and an empty `GOFLAGS`.
2. Runs the binary twice, with `GODEBUG=fips140=only,cryptocustomrand=0` and `GODEBUG=fips140=only,cryptocustomrand=1`. The first line has to be `enforced true`.
3. For each run, analyzes the same source with fipsy's analyzer, set to that module version and that `cryptocustomrand`. The program links only the standard library, so the analyzer is told that the program keeps `crypto/rand.Reader` and the standard library's registration of every approved hash.
4. Drops `unassessed` uses, which aren't findings, and assigns each other use to the case whose lines hold it. A use outside every case fails the test.

The test builds natively, on the machine that runs it. Module v1.0.1 isn't built: Go's `lib/fips140` doesn't ship it.

### What it compares

For each case, in each of the four runs:

- The case has to appear in the output.
- No use in a case can be `unknown`. A case has to resolve statically.
- A case that ends in an error or panic has to say why: the message must contain `FIPS 140-only mode`, or `unavailable in FIPS 140-3 Go Cryptographic Module` for an algorithm the module lacks, such as ML-DSA in v1.0.0. A failure for any other reason, such as a bad input, fails the test.
- A case that isn't a listed difference must be rejected exactly when fipsy reports a use that isn't approved. With `unknown` and `unassessed` out, those uses are `not-allowed` or `outside-module`.
- A listed difference must report exactly its listed rules and end exactly as listed, so it can't hide another rule or a change in `fips140=only`.

Some cases have extra requirements, because another use in the case could satisfy the comparison by itself:

| Module | Case | Requirement |
|---|---|---|
| v1.0.0 | `mldsaVerify` | a use reported on `crypto/mldsa.Verify` |
| v1.0.0 | `hpkeNewAEADAES` | a use reported on `crypto/hpke.NewAEAD` |
| v1.0.0, v1.26.0 | `hpkeNewAEADChaCha20Poly1305` | a use reported on `crypto/hpke.NewAEAD` |
| v1.0.0, v1.26.0 | `hpkeNewKEMX25519` | a use reported on `crypto/hpke.NewKEM` |
| both | `hashNew` | `(crypto.Hash).New` is approved |
| both | `rsaVerifyPSS` | `crypto/rsa.VerifyPSS` is approved |
| both | `ecdsaSignDeterministic` | `(*crypto/ecdsa.PrivateKey).Sign` is approved |

The two `cryptocustomrand` settings matter for cases that pass a random source other than `crypto/rand.Reader`. Whether Go reads that source or ignores it depends on the setting and the function, and fipsy has to agree with `fips140=only` under both.

### Documented differences

Each difference names a rule whose `Only` field explains it. `fipsy rules` prints that field as `only` in its JSON. The test fails if the rule has no `Only` text, or if the listed rules and result would agree, so that the entry is no longer a difference.

| Module | Case | fipsy reports | `fips140=only` | Reason |
|---|---|---|---|---|
| both | `gcmDecryptOnly` | no finding | rejects | The Security Policy allows AES-GCM with caller nonces for decryption. `fips140=only` rejects `cipher.NewGCM` even when the AEAD only decrypts ([gcm-nonce](reference/rules.md#gcm-nonce)). |
| both | `ecb` | [ecb](reference/rules.md#ecb) | runs | `fips140=only` allows `Encrypt` and `Decrypt` on an AES block. Only the Security Policy rejects ECB. |
| both | `ecdsaSignRandomSHA1` | [ecdsa-hash](reference/rules.md#ecdsa-hash) | runs | `fips140=only` checks the hash only for deterministic signatures, when the random source is nil. |
| v1.26.0 | `pbkdf2FewIterations` | [pbkdf2-iterations](reference/rules.md#pbkdf2-iterations) | runs | `fips140=only` accepts any iteration count. Security Policy 5581 requires at least 1,000. |
| v1.0.0 | `pbkdf2ShortKey` | no finding | rejects | Security Policy 5247 has no PBKDF2 key length rule, and `fips140=only` rejects keys under 14 bytes with every module version ([pbkdf2-key](reference/rules.md#pbkdf2-key)). |
| v1.0.0 | `hpkeOpenAES` | no finding | rejects | The Security Policy allows HPKE's AES-GCM for decryption. `fips140=only` rejects it with v1.0.x ([hpke-gcm-nonce](reference/rules.md#hpke-gcm-nonce)). |

### Which rules it covers

After all four runs, the test checks every rule in fipsy's table:

- A rule of class `approved`, `not-allowed`, or `outside-module` for a standard library package has to be reported in some case. That includes the standard library's approved services for both v1.26.0 and v1.0.0.
- A rule of class `unknown` must never be compared. fipsy can't decide it, so there's no class to compare.
- A rule for a `golang.org/x/crypto/` or `github.com/` package must never be compared. The program would need the real modules, and the tests stay offline with stubs.
- These rules are listed as not compared, and the test fails if a case exercises one:

| Rule | Reason |
|---|---|
| `tls-chacha20poly1305`, `tls-chacha20`, `tls-poly1305` | Linked only, inside `crypto/tls`. |
| `c-crypto` | Linked only, C symbols in a binary. |
| `unassessed` | Not a finding, so `fips140=only` may run or reject the use. |

So the differential test doesn't cover module v1.0.1, `unknown` rules, `unassessed` uses, linked-only rules, or rules for `golang.org/x/crypto` and third-party packages. The analyzer fixtures cover those rules' static behavior. Agreement with `fips140=only` is evidence about Go's enforcement, not about the Security Policy, which is why the differences are listed.

To run it:

```sh
go test ./internal/analyzer -run TestDifferential -v
```

It needs a Go toolchain whose `lib/fips140` has the v1.0.0 and v1.26.0 snapshots, such as Go 1.27.5.

## Corpus measurements

These are counts from one real program. They show what fipsy reports at scale and how long it takes. They aren't a claim that the results are correct.

### Inputs

| Input | Value |
|---|---|
| Program | [terraform-provider-aws](https://github.com/hashicorp/terraform-provider-aws) at commit `6a21c0b967c` |
| fipsy | v0.5.0 and later versions, which give the same counts |
| Command | `fipsy scan --format json --gofips140 v1.26.0 --goos linux --goarch amd64 ./...` |
| Go | 1.27.5 |
| Configuration | none: default `fail_on` (`not-allowed`, `outside-module`, `unknown`) and `entry_points = "auto"` |
| Target recorded | `GOFIPS140=v1.26.0-cd900eea`, linux/amd64, `CGO_ENABLED=0` |
| Machine | 16-core arm64 Mac |

### Results

| Class | Uses |
|---|---|
| `not-allowed` | 1 |
| `outside-module` | 83 |
| `unknown` | 34 |
| `unassessed` | 1,049 |
| `approved` | 60 |
| Total | 1,227 |

The 118 findings are the `not-allowed`, `outside-module`, and `unknown` uses. Of those, 39 are dependency uses that no entry point reaches and 28 are dependency uses behind a FIPS 140-3 mode guard. Neither kind fails the scan. The SARIF report for the same scan, with `--format sarif`, has 51 results, all at level `error`: the 118 findings less those 67.

A warm scan, with the go build cache already filled, takes about 35 to 40 seconds, with a peak resident set size of 6.3 to 6.8 GB, as `/usr/bin/time -l` reports it.

### Reproducing

```sh
git clone https://github.com/hashicorp/terraform-provider-aws
cd terraform-provider-aws
git checkout 6a21c0b967c
go mod download
go install github.com/YakDriver/fipsy/cmd/fipsy@v0.5.0

# The first run fills the build cache. Time the second.
fipsy scan --format json --gofips140 v1.26.0 --goos linux --goarch amd64 ./... > scan.json
/usr/bin/time -l fipsy scan --format json --gofips140 v1.26.0 --goos linux --goarch amd64 ./... > scan.json

jq '.summary' scan.json
jq '[.summary[].uses] | add' scan.json

fipsy scan --format sarif --gofips140 v1.26.0 --goos linux --goarch amd64 ./... > scan.sarif
jq '.runs[0].results | length' scan.sarif
```

Each scan exits 1, because the program has findings. `fipsy scan` runs the go command offline, so `go mod download` has to run first, and the local Go has to satisfy the program's `go.mod`. `summary` gives, for each class, the uses, and how many are waived, unreachable, and guarded. On Linux, `/usr/bin/time -v` reports the peak resident set size instead.
