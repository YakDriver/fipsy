# Evidence

Every build check finding, use, and linked package in a report has an `evidence` list. It names where the result comes from, and so what the result can't show.

## Kinds

| Kind | Comes from | Shows | Doesn't show |
|---|---|---|---|
| `declared` | Build settings the go command records or computes: `GOFIPS140`, `DefaultGODEBUG`, `GOOS` and `GOARCH`, `CGO_ENABLED`, build tags, and `GOEXPERIMENT`. `fipsy scan` gets them from the go environment and from `go list`, which computes each main package's `DefaultGODEBUG` from the `go` line, `godebug` lines, and `//go:debug` directives. `fipsy binary` reads them from the binary's build info. | Which module the build selects, and whether FIPS 140-3 mode is on by default. | Any `GODEBUG` set when the program runs, which can turn FIPS 140-3 mode off. The operating system version and the hardware, which the Security Policy also lists. |
| `referenced` | Package syntax and types: a call of a cryptography function, a function value such as `f := hmac.New`, or a method of a type that implements a cryptography interface. | That the source of a scanned package or a dependency refers to the function, and with which arguments, where fipsy can resolve them. | Whether the program reaches the reference or calls it. |
| `reachable` | `fipsy scan`'s reachability: a path in the source from an entry point to a dependency's use, through calls, function references, package variables, and the methods of the types the code uses. | That such a path exists. | Whether the program takes the path. Reachability overapproximates: input or configuration can keep a path from running. A `crypto/fips140.Enabled()` guard is folded only as [FIPS 140-3 mode guards](reachability.md#fips-140-3-mode-guards) describes. |
| `linked` | Symbol table or pclntab of the binary, and its C symbols. | That a function implementing cryptography outside the module is in the shipped build for this platform and set of tags. | Whether the function runs, and how it's called. A binary has no arguments, such as key sizes or nonces. |
| `observed` | `fipsy run`: a panic under `GODEBUG=fips140=only` whose call site is the use ([fipsy run](commands.md#fipsy-run)). | That the run executed the use, and `fips140=only` rejected it. | Uses the tests don't execute, and uses that fail with an error, which has no stack. Code can swallow an error, a panic ends its test binary, and Go describes `fips140=only` as a best-effort mode that may have false positives or false negatives. |

Which results carry which kind:

- Build check findings carry `declared`, in `fipsy scan` and `fipsy binary`.
- Every use from `fipsy scan` that is a reference in source carries `referenced`. A dependency's implementation use, which stands for a package that a rule classifies in full ([Implementations](reachability.md#implementations)), points at the implementation's code rather than at a reference, so it carries only `reachable`, or no kind when it isn't reachable. A dependency's use whose [reach state](#reach-states) is `reachable` carries `reachable`. A use in the scanned packages never does, because fipsy doesn't check whether anything reaches it. Neither does an `unproven`, `guarded`, or `unreachable` use.
- Each `fipsy-vet` diagnostic is a `referenced` use. fipsy-vet has no reachability.
- In `fipsy run`, a use that a panic's call site is also carries `observed`. Its `observed` field holds what the run showed of it, whatever its evidence.
- `fipsy binary`'s `linked` entries carry `linked`. Only [outside-module](uses.md#classes) rules and [c-crypto](reference/rules.md#c-crypto) apply to linked functions, because every other class depends on how a function is called.

No report combines source and binary kinds. `fipsy scan` and `fipsy run` read source and `fipsy binary` reads a binary, so a use is never shown as both referenced and linked. A [waiver](waivers.md) isn't evidence: a use's `waived` field records it, and the use keeps its class and evidence. [Waiver problems](waivers.md#waiver-problems) have no `evidence` list. Only `fipsy run` runs anything, and it runs tests, not the program.

`observed` doesn't change a use's class or reach state, and a scan's `summary` doesn't count it. A use can be `unreachable` and failed, because tests call code that no entry point reaches. A run report counts the uses by class and result in `observed_summary`, and the [run checks](reference/rules.md#run-checks) report where the run and the classes disagree.

## Build checks

A build check reads the target's build settings and has a level: a `fail` means fipsy rejects the build under the selected policy, and a `warn` needs a decision but doesn't block. Most fails mean the program can't use the module in approved mode as built. [module-required](reference/rules.md#module-required) means only that the build selects another module than the policy requires.

How they run:

- `fipsy scan` runs every build check once for each main package that the patterns match. Each run uses that package's `DefaultGODEBUG` and the target's other settings, which all main packages share. The JSON report lists the results under each package in `packages`. Test binaries aren't checked.
- When no main package matches the patterns, `fipsy scan` runs no build checks. A library's importer builds the program and chooses its settings, and the report's scope says so.
- `fipsy binary` runs them once, on the binary's build info.
- `fipsy-vet` runs none.
- Checks that need a module run only when `GOFIPS140` names a module version fipsy knows ([modules](reference/modules.md)): `module-snapshot`, `module-status`, `module-not-newest`, `platform`, and `wasm-startup`. Those that cite the module's Security Policy, which are all of these except `module-not-newest`, are also left out of the report's criteria then, since there's no Security Policy to cite.
- `module-required` runs only in `fipsy scan`, and only when `policy.module` is set in `fipsy.hcl` ([configuration](configuration.md#policy)). Its source is the config file. `fipsy binary` doesn't read `fipsy.hcl`.
- Any `fail` makes `fipsy scan` or `fipsy binary` exit 1, whatever `fail_on` says, and no `warn` does ([exit codes](commands.md#exit-codes)). Waivers don't apply to build checks.
- Findings come in the order of the table below, so the same settings always give the same result.

| ID | Level | Reported when |
|---|---|---|
| [`gofips140-unset`](reference/rules.md#gofips140-unset) | fail | `GOFIPS140` is empty or `off`. |
| [`gofips140-latest`](reference/rules.md#gofips140-latest) | fail | `GOFIPS140` is `latest`, the in-tree module, which isn't validated. |
| [`gofips140-unknown`](reference/rules.md#gofips140-unknown) | fail | `GOFIPS140` is set but names no module version fipsy knows. A value names a version when it equals it or starts with it and a dash. |
| [`module-snapshot`](reference/rules.md#module-snapshot) | fail | `GOFIPS140` names a known module but isn't its validated snapshot. |
| [`module-status`](reference/rules.md#module-status) | fail | CMVP certificate of the module isn't Active. |
| [`module-not-newest`](reference/rules.md#module-not-newest) | warn | Not the newest module with an Active certificate, while the newest one lists the target's `GOOS/GOARCH`. For v1.0.0, the message adds that `GOFIPS140=certified` still selects v1.0.0 on Go 1.27. |
| [`fips-mode-off`](reference/rules.md#fips-mode-off) | fail | `DefaultGODEBUG` has no `fips140` setting, or one other than `on` or `only`. |
| [`fips-mode-only`](reference/rules.md#fips-mode-only) | warn | `DefaultGODEBUG` has `fips140=only`, which Go describes as a testing mode. |
| [`custom-rand`](reference/rules.md#custom-rand) | warn | `DefaultGODEBUG` has `cryptocustomrand=1`. |
| [`tls-ems-off`](reference/rules.md#tls-ems-off) | fail | `DefaultGODEBUG` has `fips140ems=0`, so TLS 1.2 can connect without Extended Master Secret in FIPS 140-3 mode, with a KDF that Table 6 doesn't list. |
| [`boringcrypto`](reference/rules.md#boringcrypto) | fail | `GOEXPERIMENT` includes `boringcrypto`. |
| [`platform`](reference/rules.md#platform) | fail | `GOOS` or `GOARCH` is empty, or `GOOS/GOARCH` isn't among the module's platforms in its Security Policy's Table 2. Only `GOOS` and `GOARCH` are compared, not operating system versions or hardware. |
| [`wasm-startup`](reference/rules.md#wasm-startup) | warn | `GOOS/GOARCH` is `js/wasm` and the module lists it, which only v1.0.1 does. |
| [`module-required`](reference/rules.md#module-required) | fail | `policy.module` is set, and `GOFIPS140` doesn't select that module. |

## Reach states

A dependency's use in `fipsy scan` has a `reach` field. Its state decides whether the use can fail the scan. [Dependencies and reachability](reachability.md) says how fipsy finds entry points and follows the code.

| State | Meaning | Fails a scan |
|---|---|---|
| `reachable` | Some entry point reaches the code that holds the use. The use also carries `reachable` evidence. | Yes |
| `unproven` | fipsy can't show that the use is unreachable. Only code it can't follow reaches it, such as a `//go:linkname` function or a cgo `//export` function, or fipsy has no source summary for the code that holds it ([unproven uses](reachability.md#unproven-uses)). | Yes |
| `guarded` | Only code that a `crypto/fips140.Enabled()` guard skips in FIPS 140-3 mode reaches the use ([FIPS 140-3 mode guards](reachability.md#fips-140-3-mode-guards)). | No |
| `unreachable` | No entry point reaches the use. | No |

"Fails a scan" applies only to an unwaived use whose class is in [`fail_on`](uses.md#fail_on). A use in the scanned packages counts whether or not anything reaches it, so it has no `reach` field, unless it's `guarded`. A use in code nothing reaches still counts, guard or not. `fipsy-vet` and `fipsy binary` have no reach states.

When several kinds of entry point reach a use in different states, the use takes the first of `reachable`, `unproven`, and `guarded` that applies. A use that is reachable from `main` and guarded from the tests is `reachable`. A reachable or guarded use lists in `entry_points` the kinds of entry point that reach it in that state.

A guarded use, and a reachable or unproven use whose class is a finding or is in `fail_on`, records a shortest path to it from an entry point, or for an unproven use from code fipsy can't follow ([paths](reachability.md#paths)). Uncertain reachability never changes a use's class. It only decides whether the use fails.
