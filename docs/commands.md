# Commands

fipsy has one command, `fipsy`, with subcommands, and a second command, `fipsy-vet`, that runs fipsy's source rules as a `go/analysis` tool.

```sh
go install github.com/YakDriver/fipsy/cmd/fipsy@latest
go install github.com/YakDriver/fipsy/cmd/fipsy-vet@latest
```

`fipsy` flags take one dash or two: `-format text` and `--format text` are the same. `fipsy <command> -h` prints the command's flags and exits 0.

| Command | Checks |
|---|---|
| `fipsy scan [flags] [packages]` | Build settings of the main packages, and uses in the source of the scanned packages and their dependencies. |
| `fipsy binary [flags] <file>` | Build settings recorded in a built program, and the cryptography linked into it. |
| `fipsy run [flags] [packages] -- command` | What `fipsy scan` checks, and which uses fail when the tests run under `GODEBUG=fips140=only`. |
| `fipsy rules [flags]` | Nothing. Lists the build checks and rules. |
| `fipsy explain [flags] <id>` | Nothing. Explains one rule, build check, waiver problem, or run check. |
| `fipsy version [flags]` | Nothing. Shows fipsy's version. |
| `fipsy help` | Nothing. Shows the usage. |
| `fipsy-vet [flags] <packages>` | Uses in the packages' own source, one package at a time. |

## fipsy scan

```sh
fipsy scan [flags] [packages]
```

`fipsy scan` checks the build settings of every main package that matches the patterns, and classifies every use of cryptography in the source of the matching packages and their dependencies. It's the full check. [Evidence](evidence.md) describes what the result shows, and [Dependencies and reachability](reachability.md) describes which dependency uses count.

**Packages.** The arguments are go command package patterns. Without any, the patterns are `target.packages` from [fipsy.hcl](configuration.md#target), and without those, `./...`. Patterns on the command line replace `target.packages`. fipsy passes the patterns to the go command after `--`, so a pattern can't act as a flag.

| Flag | Default | Meaning |
|---|---|---|
| `-C dir` | current directory | Change to `dir` before scanning. The go command runs there, fipsy.hcl is found from there, and report paths are relative to it. |
| `--format fmt` | `json` | Output format: `json`, `text`, `markdown`, or `sarif`. See [Reports](reports.md). |
| `--gofips140 value` | `target.gofips140`, else `go env GOFIPS140` | GOFIPS140 of the target build. It selects the module. A value is resolved in the toolchain's `$GOROOT/lib/fips140`, as the go command resolves it, so an alias such as `certified` selects what it does in that Go version. `off` is unset. A value the toolchain doesn't have is an error. Set to empty, it leaves the value to go env and overrides the file. |
| `--goos os` | `target.goos`, else `go env GOOS` | GOOS of the target build. Set to empty, it leaves the value to go env. |
| `--goarch arch` | `target.goarch`, else `go env GOARCH` | GOARCH of the target build. Set to empty, it leaves the value to go env. |
| `--tags tags` | `target.tags`, else `-tags` in GOFLAGS | Comma-separated build tags. Set, even to empty, it replaces `target.tags` and any `-tags` in GOFLAGS. Empty entries are dropped. A tag with a space or a quote is a usage error, as it is in `target.tags`, because the go command would read the list another way. |
| `--include-tests` | `policy.include_tests`, else false | Report uses in `_test.go` files of the scanned packages, and add each test binary as an [entry point](reachability.md#entry-points). Dependencies' tests are never read. |
| `--entry-points choice` | `policy.entry_points`, else `auto` | Where reachability starts: `auto`, `main`, `exported`, or `both`. See [Entry points](reachability.md#entry-points). |
| `--fail-on classes` | `policy.fail_on`, else `not-allowed,outside-module,unknown` | Comma-separated classes of use that fail the scan. An empty value means no class. Every listed class must be `not-allowed`, `outside-module`, `unknown`, or `unassessed`, listed once, so `approved` and a stray comma are errors. See [fail_on](uses.md#fail_on). |
| `--date day` | today | Day, `YYYY-MM-DD`, that waiver expiry is checked against. The report records it. See [Expiry](waivers.md#expiry). |

[Flags and the file](configuration.md#flags-and-the-file) lists which attribute each flag overrides.

**Formats.** `json` is the default. `text` is for a terminal, `markdown` is an audit summary, and `sarif` is SARIF 2.1.0 for GitHub code scanning. See [JSON](reports.md#json), [Text](reports.md#text), [Markdown](reports.md#markdown), and [SARIF](reports.md#sarif).

**Reads.**

- `go env` in the scanned directory: `GOVERSION`, `GOROOT`, `GOFIPS140`, `GOOS`, `GOARCH`, `CGO_ENABLED`, `GOEXPERIMENT`, `GOWORK`, `GOMOD`, `GOFLAGS`, and the architecture variables, such as `GOAMD64`.
- fipsy.hcl at the module or workspace root, and the waiver files it names. See [Location](configuration.md#location).
- `go list -deps -json` of the patterns, and with tests included, `go list -deps -test -json`.
- Source, with types, of the scanned packages and of every dependency outside the standard library.
- For each package outside the standard library: its Go files, assembly files, and the headers they include, and whether it has `.syso` objects. These decide whether a program keeps `crypto/rand.Reader` and the standard library's hash registrations. See [Program-wide state](uses.md#program-wide-state).
- `godebug` lines of `go.work` in workspace mode, or else of the main module's go.mod, and `//go:debug` directives in each main package's non-test files.

The go command runs offline, with the environment in [The go command](#the-go-command).

## fipsy binary

```sh
fipsy binary [flags] <file>
```

`fipsy binary` reads one built program. It applies the [build checks](evidence.md#build-checks) to the settings the go command recorded in the program's build info, and lists the packages whose linked functions implement cryptography outside the module.

**Arguments.** Exactly one file: an ELF, Mach-O, PE, or Wasm binary. A stripped binary works: Go function names come from the pclntab, which `-ldflags=-s` keeps.

| Flag | Default | Meaning |
|---|---|---|
| `--format fmt` | `json` | Output format: `json`, `text`, or `markdown`. `sarif` is a usage error, because a built program's findings have no place in source. |

**Reads.** The file only, through one open file, so its SHA-256, build info, and symbols all come from the same file.

- Build info. For Wasm, fipsy parses it itself, because `debug/buildinfo` can't read a Wasm module.
- pclntab, for Go function names. A pclntab fipsy can't read is an error, so an unreadable table never shows as nothing linked.
- C symbols: dynamic imports, and the symbol table when the binary has one. A Wasm module has none.

`fipsy binary` doesn't read fipsy.hcl, source, or waivers, and doesn't run the go command. It shows no arguments, such as key sizes, and has no `module-required` check. Linked functions are evidence that code is in the binary, not that it runs, and they never fail the command.

## fipsy run

```sh
fipsy run [flags] [packages] -- go test -json [test flags] [test packages]
fipsy run [flags] --from file [packages]
```

`fipsy run` scans as `fipsy scan` does, and adds what a run of tests under `GODEBUG=fips140=only` shows: which uses failed, which ran, and which didn't. In that mode, the standard library's cryptography returns an error or panics for what isn't approved. Go describes it as a best-effort mode for testing that may have false positives or false negatives ([The fips140 GODEBUG option](https://go.dev/doc/security/fips140#the-fips140-godebug-option)). The report is a scan report with [run fields](reports.md#run-report), and the [run checks](reference/rules.md#run-checks) compare the run with the classes.

**Arguments.** Package patterns, as for `fipsy scan`, then `--` and the command, which has to write `go test -json` output to standard output. Everything after the first `--` is the command's, so a pattern can't follow `--` as it can for `fipsy scan`. With `--from`, there's no command.

`fipsy run` takes every [`fipsy scan` flag](#fipsy-scan) but `--format sarif`, and these:

| Flag | Default | Meaning |
|---|---|---|
| `--from file` | none | Read a saved `go test -json` stream instead of running a command. |
| `--coverprofile file` | none | Read the coverage profile that the tests write, or wrote, with `-coverprofile`. Without it, a use is failed or unknown. |
| `--save file` | none | Save the command's standard output, the `go test -json` stream, to `file`, for `--from`. |

`--from`, `--coverprofile`, and `--save` are relative to where fipsy runs, not to `-C`. The report records `--from` and `--coverprofile` relative to the `-C` directory, as it does every other path, so its command repeats there.

**Running the command.** fipsy scans first, so a scan error stops it before the tests run. Then it runs the command in the `-C` directory with fipsy's environment, plus:

- `fips140=only` added at the end of `GODEBUG`, where the last setting wins;
- `GOFIPS140` set to the scan's, when `--gofips140` or `target.gofips140` sets it, so the tests use the module the scan checked;
- the scan's `-tags`, when `--tags` or `target.tags` sets them, added at the end of the effective `go env GOFLAGS`, where the last `-tags` wins. The value includes the go env file's, which the variable would otherwise replace.

A `-tags` or `-overlay` in the command's own arguments overrides `GOFLAGS`, and fipsy can't see it. The tests then build other source than the scan read, and a use at the same line can be a different call, so build the tests with the scan's settings.

The command's standard error passes through. A non-zero exit is expected, because tests fail under `fips140=only`. A command that doesn't start, or whose output has no `go test -json` events or a package with no result, is an error. So is a `--coverprofile` that the command didn't write, which would be from an earlier run. fipsy doesn't change the command's arguments or make it run offline. The tests have to run on the scan's target platform, because build constraints can give a line other arguments elsewhere, so a target other than `go env GOOS` and `GOARCH` is a usage error. To check another platform's run, save its stream there and read it with `--from`. The report records the platform.

**Saved streams.** A `go test -json` stream doesn't record its environment, so with `--from`, fipsy assumes it ran under `fips140=only`, and the report says that it didn't verify it. A run without `fips140=only` has no failures and looks clean. Lines that aren't JSON are skipped.

**What it attributes.** A failure is a line of test output with `FIPS 140-only mode` or `unavailable in FIPS 140-3 Go Cryptographic Module`, the markers of the standard library's messages. fipsy groups failures by package, kind, message, and place.

- A **panic** has a stack. Its call site is the first frame outside the standard library, past any `golang.org/x/crypto` function that [forwards](reachability.md#forwarding-in-golangorgxcrypto) to the standard library at the build's version, because the call of the wrapper is the use. When the uses at that frame's line that refer to the function in the frame inside it are all at one column, they failed: they get `observed` evidence. One call can be more than one rule's use, such as an HMAC with a short key and SHA-1. A stack has no column, so uses at two columns are candidates instead. A call site in a `_test.go` file, or in a package outside the scanned build, counts against no use, unless `--include-tests` puts test files in the scan.
- An **error** has no stack, so it matches no use. Its place is the test log line that printed it, if any. An error in a tested package outside the scanned build counts against no use.
- A failure that matches no use has **candidates**: the uses of the package that the message names, such as `crypto/sha1`, or of the package of the frame inside the call site, and the uses whose argument names that package's algorithm, such as `crypto.SHA1`. They're limited to the failing code's package and its dependencies, and for an error, to the tested package's test binary, from `go list -deps -test`, which links its tests' imports too, even outside the scanned build. A use in a test file is a candidate only for an error from its own package's tests. They leave out uses that the coverage shows didn't run. For an error, the tested package's test files are analyzed too, because a test can cause an error itself.
- A failure the Security Policy can allow, such as GCM decryption with the caller's nonces, is **expected** when a use of a function that can cause it is the match or a candidate: `cipher.NewGCM` and the other constructors that take the caller's nonces, but not `NewGCMWithRandomNonce`, or with module v1.0.x, HPKE's AES-GCM. With the module unknown, only a rejection that every module allows is expected. Its rules' `only` fields explain it. The same message comes from GCM encryption with the caller's nonces, which isn't allowed, so the message alone doesn't make it expected.

**Coverage.** With `--coverprofile`, a use is `reached` when a block that holds it ran, and `not-reached` when the blocks that hold it didn't. A test binary writes its coverage when it finishes, and prints a `coverage:` line. One that panics, exits early, as `log.Fatal` makes it, or doesn't build, writes none. When every binary finished, a zero count holds for any package in the profile. Otherwise, a use's blocks can't show it didn't run if they're in an unfinished binary's package, or in any package unless a finished binary with tests printed a `coverage:` line that shows the tests ran without `-coverpkg`. A package with no tests prints the same line either way. A use then counts as `unknown`, and so does a use outside every block, such as in a package-level variable's initializer. Dependencies' blocks are in the profile only with `-coverpkg`.

## fipsy rules

```sh
fipsy rules [flags]
```

`fipsy rules` lists the build checks, the source rules, and the linked rules, with their classes, module versions, and sources. It reads only fipsy's built-in policy data. [Rules](reference/rules.md) and [Approved services](reference/approved-services.md) have the same data as pages.

| Flag | Default | Meaning |
|---|---|---|
| `--module version` | every version | List the build checks and source rules for one module version: `v1.26.0`, `v1.0.1`, or `v1.0.0`. Another value is a usage error that lists the known versions. |
| `--format fmt` | `json` | Output format: `json` or `text`. |

Without `--module`, the source rules leave out `c-crypto`, which only applies to a binary's C symbols. With it, they leave out the rules that apply only when the module isn't known, such as `mldsa-module-unknown`. The linked rules are always listed. `module-required` isn't listed, because it exists only when fipsy.hcl sets `policy.module`.

## fipsy explain

```sh
fipsy explain [flags] <id>
```

`fipsy explain` explains one ID: a rule, a build check, `module-required`, or a waiver problem. For a rule, it shows what the rule covers, its argument checks and their thresholds, what else keeps a use from being approved, the fix, and, for a rule that isn't an approved service, a waiver comment and block to start from. It reads only fipsy's built-in policy data.

**Arguments.** Exactly one ID, as `fipsy rules` lists it. An unknown ID is a usage error that lists up to eight close matches: IDs that contain it, then IDs within two edits of it.

| Flag | Default | Meaning |
|---|---|---|
| `--format fmt` | `text` | Output format: `text` or `json`. |

## fipsy version

```sh
fipsy version [flags]
```

`fipsy version` shows the fipsy that's running: its version, the Go it was built with, when its policy data was last checked, and, for a build from a checkout, the commit, its time, and whether the tree was modified. Every report records the same. It reads the binary's own build info and takes no arguments.

| Flag | Default | Meaning |
|---|---|---|
| `--format fmt` | `json` | Output format: `json` or `text`. The JSON has no `schema` field. |

## fipsy help

`fipsy help`, `fipsy -h`, and `fipsy --help` print the usage to standard output. `fipsy` with no command, or with an unknown one, prints the usage to standard error and exits 2.

## fipsy-vet

```sh
fipsy-vet [flags] <packages>
go vet -vettool="$(command -v fipsy-vet)" [flags] <packages>
```

`fipsy-vet` runs fipsy's source rules as a `go/analysis` analyzer, for `go vet` and CI. It runs standalone, or under `go vet`, which runs it once for each package. It needs at least one package pattern. Without one, it prints its usage and exits 1. [Cost](#cost) says how long each way takes.

It reports a diagnostic for each unwaived use whose class is in `policy.fail_on`, and for each [waiver problem](waivers.md#waiver-problems) it can see: a comment that's invalid or matches no use, and each use that an expired waiver block matches. A waived use gets no diagnostic.

| Flag | Default | Meaning |
|---|---|---|
| `-fipsy.config file` | fipsy.hcl at the module or workspace root | fipsy.hcl to read. Standalone, a relative path is relative to the current directory. Under `go vet`, which runs fipsy-vet in each package's directory, a relative path is an error, so give an absolute one. |
| `-fipsy.date day` | today | Day, `YYYY-MM-DD`, that waiver expiry is checked against. Under `go vet`, pass it so a cached result doesn't outlive an expiry. |
| `-test` | true | Load test files. `_test.go` files are analyzed only when this is true and `policy.include_tests` is true. |
| `-json` | false | Write diagnostics and analysis errors as JSON to standard output. Changes the exit code: see [Exit codes](#exit-codes). |
| `-c n` | -1 | Show each diagnostic's line with `n` lines of context. |
| `-fipsy` | | Run only the fipsy analyzer. It's the only one, and it runs without the flag. |
| `-fix`, `-diff` | false | No effect: fipsy suggests no fixes. |
| `-V`, `-flags` | | Print the version, or the flags as JSON, for `go vet`. `-V=full` prints a build ID that includes the config ([go vet caching](#differences-from-fipsy-scan)). |
| `-cpuprofile`, `-memprofile`, `-trace`, `-debug` | | Profiling and debugging, from `golang.org/x/tools`. |
| `-all`, `-source`, `-tags`, `-v` | | No effect. They're deprecated in `golang.org/x/tools`. Set build tags with `GOFLAGS=-tags=...`, or `go vet -tags`. |

**Formats.** Text diagnostics on standard error, or JSON on standard output with `-json`. A use's diagnostic reads `file:line:column: function (class): reason`.

**Reads.**

- Packages, through `go/packages` standalone, or the files `go vet` hands it.
- fipsy.hcl for each Go module, from the root that [Location](configuration.md#location) gives, or the file `-fipsy.config` names. It uses `policy.fail_on`, `policy.include_tests`, `policy.module`, `target.gofips140`, and the waiver blocks, and ignores the rest.
- go.mod of the package's module, or the workspace's go.work and its modules' go.mod files, for the versions of the modules in the build. In a workspace, a module's version is the highest any workspace module requires, and go.work's replacements come before the modules'.
- `go env GOROOT`, when `target.gofips140` names a snapshot and `GOROOT` isn't set, to resolve the value in the toolchain's `lib/fips140`.
- `go list -m` with a `-f` template that prints `.GoMod`, when GOFLAGS mentions `-modfile`, to find the module file.

### Differences from fipsy scan

- **One package at a time.** fipsy-vet doesn't know the program a package is in.
- **No build checks.** It never reads DefaultGODEBUG, `//go:debug`, or the platform, and it has no `module-required` check.
- **Module.** The module comes from `target.gofips140`, or else `policy.module`, in fipsy.hcl. The `GOFIPS140` environment variable and `go env GOFIPS140` don't select it. With neither attribute set, the module is unknown, so nothing is approved. If both are set, they must select the same module, and `latest` or `off` selects none, so it conflicts with any `policy.module`. See [Unknown module](uses.md#unknown-module).
- **No reachability.** Every use in an analyzed package counts, as a scanned package's use does in fipsy scan. Dependencies are analyzed only when the patterns name them. A `crypto/fips140.Enabled()` guard isn't credited, even in the same function, because fipsy-vet can't tell which programs link the package or whether they run in FIPS 140-3 mode: so a use that fipsy scan reports as guarded is a diagnostic here. Waive it, or check it with fipsy scan.
- **No per-program facts.** fipsy-vet can't see whether a program sets `cryptocustomrand=1`, keeps `crypto/rand.Reader`, or keeps the standard library's hash registrations. Services that depend on these are never approved: RSA, ECDSA, Ed25519, and ECDH key generation, ECDSA signing, RSA-PSS, and hashing through `(crypto.Hash).New`. ML-DSA, which reads the module's DRBG directly, can be. A random source other than `crypto/rand.Reader` is `rand-unknown` where Go reads it only with `cryptocustomrand=1`, and `rand-custom` where Go always reads it. See [Program-wide state](uses.md#program-wide-state).
- **Unused waiver blocks aren't reported.** A package can't show that a block matches nothing in the build. Expired blocks are reported at each use they match.
- **Target settings are ignored.** `target.packages`, `target.goos`, `target.goarch`, `target.tags`, and `policy.entry_points` have no effect. The platform and tags are the go command's, from the environment.
- **Nothing is pinned.** The go command runs with your environment. See [The go command](#the-go-command).
- **go vet caching.** `go vet` caches a result by the package's source, the tool, and its flags. The tool is what `fipsy-vet -V=full` prints, which go vet runs once in its working directory. fipsy-vet's build ID there hashes the executable and the fipsy.hcl that applies in that directory, the workspace's in a workspace root, with its waiver files, or the error loading them. It hashes the fipsy.hcl of each workspace module and each module that a local directory replaces too, since go vet can analyze their packages, which can read their own modules' configs. So a change to fipsy.hcl or a waiver file runs fipsy-vet again. Two things aren't in the key:
  - the contents of a file `-fipsy.config` names, because go vet passes no other flag with `-V=full`. After changing it, run `go clean -cache`, or run fipsy-vet standalone;
  - the day. Pass `-fipsy.date=$(date +%F)` so a cached pass doesn't outlive a waiver's expiry.

### Cost

Most of fipsy-vet's cost is the build. Either way, the go command first compiles the packages' dependencies into the build cache, as `go build` does. With tests, which `-test` loads by default, a package that a test imports and that imports the package under test is compiled again for that test. So the first run after a dependency changes takes about as long as building the tests. In GitHub Actions, `actions/setup-go` saves and restores the build cache by default.

After that, the two ways differ:

- **Standalone**, fipsy-vet reads the dependencies' types from the compiler's export data, and type-checks only the packages the patterns match. It caches nothing itself, and it holds all the packages' types in memory together, so it needs more memory than under `go vet`.
- **Under `go vet`**, the go command also runs fipsy-vet once for each dependency. That run type-checks the dependency from source and writes its types for the packages that import it, because the `golang.org/x/tools` unitchecker that fipsy-vet uses under go vet (v0.54.0) reads them from those files, not from export data. go vet caches each run, so a rerun analyzes only the packages that changed and the packages that import them. From Go 1.26, go vet runs the tool with `-json`, so it caches a package's diagnostics too. Before Go 1.26, it analyzes a package with diagnostics again every time.

Measured on terraform-provider-aws (6a21c0b967c), analyzing `./internal/service/ec2`, `./internal/service/iam`, and `./internal/service/lambda` with tests, which load about 2,500 packages. All three have diagnostics, which Go 1.27.5 caches. fipsy v0.9.0 and Go 1.27.5 on a 16-core Apple M3 Max:

| Run | Wall | CPU | Memory |
|---|---|---|---|
| Standalone, empty build cache | 2 min 28 s | 1,794 s | 4.5 GB |
| `go vet`, empty build cache | 2 min 49 s | 2,079 s | 3.9 GB |
| `go vet`, build cached, no runs cached | 35 s | 361 s | 0.6 GB |
| Standalone, build cached | 3.6 s | 15 s | 3.2 GB |
| `go vet`, results cached | 2.4 s | 24 s | 0.3 GB |
| Standalone, build cached, `-test=false` | 2.2 s | 16 s | 0.9 GB |

CPU is user and system time. Memory is the largest process's resident set.

**Editors.** gopls runs only the analyzers built into it, and golangci-lint has no fipsy-vet plugin. So an editor shows fipsy-vet's diagnostics only by running `go vet -vettool=...`, such as from a task, which reports them by file and line.

## Exit codes

Every `fipsy` command exits 0 for `-h`. An error message goes to standard error, prefixed `fipsy:`.

### fipsy scan

| Code | When |
|---|---|
| 0 | None of the conditions for 1. |
| 1 | Any of these: a main package fails a [build check](reference/rules.md#build-checks) at level `fail`, including [`module-required`](reference/rules.md#module-required), or the target fails `module-required` in a scan with no main package, whatever `fail_on` says; an unwaived use has a class in `fail_on` and isn't a dependency's use that's [unreachable or guarded](evidence.md#reach-states) or that fails [through an implementation](reachability.md#uses-through-an-implementation); or there's any [waiver problem](reference/rules.md#waiver-problems), whatever `fail_on` says. |
| 2 | An error, reported on standard error. |

- A build check at level `warn` never fails the scan.
- With `fail_on = []`, build-check fails and waiver problems still fail the scan.
- A scanned package's use fails whether or not anything reaches it.
- A dependency's use fails when it's `reachable` or [`unproven`](reachability.md#unproven-uses). It doesn't fail when it's `unreachable` or `guarded`, or when the entry points reach it only through an implementation whose use fails, which fails for it.
- A use in the scanned packages doesn't fail when it's [`guarded`](reachability.md#fips-140-3-mode-guards).
- A use that an expired waiver block matches isn't waived by that block. It can fail, and the block is a `waiver-expired` problem.
- Errors include: a bad flag, `--date`, `--fail-on`, `--entry-points`, or format; a [config error](configuration.md#errors); a go command failure, such as a module that isn't local or an unsupported GOOS/GOARCH; a package that fails to load or type-check; an invalid `//go:debug`; a GOFIPS140 the toolchain doesn't have; an entry-point choice with no package to start from; and a SARIF report over 25,000 results or 10,000 code-flow steps.

### fipsy run

| Code | When |
|---|---|
| 0 | None of the conditions for 1. |
| 1 | Any condition for 1 for `fipsy scan`, above, or a failure fails a [run check](reference/rules.md#run-checks). |
| 2 | An error, as for `fipsy scan`, or: no command and no `--from`, both, `--save` without a command, a target platform other than the one the tests run on, a command that doesn't start, a `--coverprofile` it didn't write, a stream with no `go test -json` events or with a package that has no result, a profile that can't be read, or `--format sarif`. |

The tests' own exit code doesn't change fipsy's.

### fipsy binary

| Code | When |
|---|---|
| 0 | No build check fails. |
| 1 | A build check fails at level `fail`. |
| 2 | An error: not exactly one file, a file that can't be opened, a format other than ELF, Mach-O, PE, or Wasm, build info or a pclntab that can't be read, or a bad flag. |

Linked functions never change the exit code, whatever their class. Build-check warnings never fail.

### fipsy rules, explain, version, and help

| Code | When |
|---|---|
| 0 | The output was written. |
| 2 | A usage error: a bad flag or format, an unexpected argument, `rules --module` with an unknown version, `explain` without exactly one ID, or an unknown ID. `fipsy` with no command or an unknown command is also 2. |

### fipsy-vet

| Code | When |
|---|---|
| 0 | No diagnostics and no errors. With `-json`, also when there are diagnostics or analysis errors. |
| 1 | An error: a config error, a package that fails to load or type-check, a bad `-fipsy.date`, a `target.gofips140` that doesn't resolve or conflicts with `policy.module`, or no package patterns. With `-json`, a package that fails to load still exits 1, but a config error or bad date is written to the JSON and exits 0. |
| 3 | At least one diagnostic, and no errors. |

Under `go vet -vettool`, `go vet` exits 1 for diagnostics or errors, and 0 otherwise.

These codes come from `golang.org/x/tools` v0.54.0, which fipsy-vet uses for its command line.

## The go command

### What fipsy scan pins

`fipsy scan` sets these on every go command it runs, and on every `go/packages` load, replacing any values in the environment:

| Variable | Value | Why |
|---|---|---|
| `GOPROXY` | `off` | No module downloads. |
| `GONOPROXY` | `none` | `GONOPROXY` defaults to `GOPRIVATE`, and modules it matches are fetched directly even with `GOPROXY=off`. `none` matches no module. |
| `GOSUMDB` | `off` | No checksum database lookups. |
| `GOTOOLCHAIN` | `local` | No toolchain download or switch. The scan uses the `go` on `PATH`. |

A scan reads only what's already on the machine, so it doesn't fetch code and doesn't change with the network. Anything missing is an error, and the scan exits 2:

- **Download modules first.** Run `go mod download` before the scan, as CI does after checkout.
- **The local toolchain must be new enough.** If go.mod or go.work has a `go` or `toolchain` line the local `go` doesn't satisfy, the go command fails.

The report's note on offline scans names `GOPROXY`, `GONOPROXY`, and `GOTOOLCHAIN`, but not `GOSUMDB`, which is set too.

### Target settings

`GOFIPS140`, `GOOS`, and `GOARCH` come from `--gofips140`, `--goos`, and `--goarch`, or else from fipsy.hcl's `target` block. When either gives a non-empty value, fipsy sets it in the environment of every go command it runs. Otherwise the go environment decides.

These come only from the go environment, the process environment or the go env file that `go env -w` writes. No flag or attribute sets them:

- `CGO_ENABLED`
- `GOEXPERIMENT`
- the architecture variable for GOARCH: `GO386`, `GOAMD64`, `GOARM`, `GOARM64`, `GOMIPS`, `GOMIPS64`, `GOPPC64`, `GORISCV64`, or `GOWASM`

The report records them in `target`, and the [reproduce command](reports.md#reproducing-a-scan) sets them as environment variables.

### GOFLAGS

fipsy reads GOFLAGS with `go env GOFLAGS`, so a value in the go env file counts as well as one in the environment. The report records it, split into flags, as `inputs.GOFLAGS`. An absolute `-modfile` or `-overlay` path inside the scanned directory is recorded relative to it.

- **`-tags`.** A `-tags` flag in GOFLAGS sets the target's build tags, and the last one wins, as on a command line. `--tags` or `target.tags` replaces it.
- **`-modfile`.** The go command reads the module file it names, and so does fipsy for `godebug` lines, through `go list -m`. For `go/packages`, fipsy moves `-modfile` from GOFLAGS to the build flags, because the go command rejects it in GOFLAGS in the GOPATH-mode `go list` that `go/packages` runs.
- **Flags that withhold approvals.** With `-overlay`, `-asmflags`, `-toolexec`, `-linkshared`, or `-buildmode=plugin` or `shared`, in GOFLAGS or the build flags, the files on disk aren't the whole program. No program then counts as keeping `crypto/rand.Reader` or a hash registration, so services that depend on them aren't approved. See [Program-wide state](uses.md#program-wide-state).

### GOWORK

fipsy scan uses the workspace that `go env GOWORK` gives in the scanned directory. Set `GOWORK=off` to scan in module mode, or a path to choose a go.work file. The workspace decides:

- where fipsy.hcl is read from: the go.work directory, or else the go.mod directory. See [Location](configuration.md#location).
- which `godebug` lines apply: go.work's in workspace mode, or else the main module's go.mod. The go command ignores them in any other go.mod.

The report records the go.work file as `inputs.GOWORK`, or `off` in module mode.

### Errors that stop the scan

- **Load errors.** An error that `go list -deps` reports for any package or dependency, such as a module that isn't in the module cache, stops the scan. So does a package that `go/packages` can't load or type-check. A scan never reports on part of a build.
- **Invalid `//go:debug`.** In a main package's non-test files, a `//go:debug` directive before the package clause without `key=value`, with a space or comma in its key or value, with a key repeated in the package, or with a key the toolchain doesn't know, is an error at its file and line. `go build` rejects the same directives.

### fipsy-vet

fipsy-vet pins nothing. Standalone, `go/packages` runs the go command with your environment, so it can download modules, look up checksums, and switch toolchains as the go command normally does. The `go env GOROOT` and `go list -m` that fipsy-vet runs use the same environment. Under `go vet`, `go vet` loads the packages. To keep fipsy-vet offline, set `GOPROXY=off`, `GONOPROXY=none`, `GOSUMDB=off`, and `GOTOOLCHAIN=local` yourself.
