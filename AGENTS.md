# AGENTS.md

fipsy gathers evidence about how a Go program uses cryptography and compares it with a FIPS 140-3 policy. It never certifies or validates anything. Modules are validated; a program only uses a validated module, and only the program's owner can claim that it does so correctly. Keep that line in code, output, and docs: observed evidence, inferences, and decisions stay separate, and every inference states its basis.

[docs/design/initial.md](docs/design/initial.md) is the design. [docs/design/research.md](docs/design/research.md) holds the sources and measurements behind it. Read them instead of relying on a summary.

Before writing or editing Go, read `.agents/skills/go-conventions/SKILL.md`. It overrides habits from other languages and overrides existing code that contradicts it.

## Done means

A change isn't done until all of these hold:

1. `make ci` passes. It runs what CI runs: build, gofmt, `go fix` and modernize, `go mod tidy`, vet, golangci-lint (gosec, depguard, and the standard set), tests, and govulncheck. `make fix` applies the `go fix` and modernize changes, `make fmt` applies gofmt, and `make tidy` tidies both modules.
2. A bug fix has a regression test that fails without the fix.
3. A new or changed rule cites its primary source and has a fixture that triggers it and one that doesn't.
4. A change that can alter findings reports a measured before and after on the corpus (see below).
5. `git diff` contains no unrelated edits.

## Priorities when rules conflict

No false "approved" > every finding names its rule and source > no false findings > catching more true findings > speed > minimal diff > style.

A wrong "approved" is the worst outcome, because someone files it as compliance evidence. `unknown` is an acceptable answer when it says what couldn't be determined. Noise is the next worst outcome, because people answer noise with blanket waivers.

## Invariants (must)

- **Never guess.** When the value that decides a classification isn't known statically (a hash passed in a variable, a `rand` reader from a parameter, a `cipher.Block` behind an interface, a key size computed at run time), the finding is `unknown` and says why. Never upgrade it to approved. Never drop it.
- **Rules are data, tied to a module version.** Each rule names the Go Cryptographic Module versions it covers (`v1.0.0`, `v1.26.0`) and cites a primary source: a Security Policy table or section, a Go source file at a release tag, or a NIST publication. Articles and vendor posts can motivate a rule but can't be its source.
- **Evidence kinds stay separate.** `declared` (build settings), `linked` (binary symbols), `referenced` (a package's source), `reachable` (static call graph), `observed` (a run under `GODEBUG=fips140=only`), and `waived`. Output shows which kinds support each finding and never folds them into one verdict.
- **Direction is part of the finding.** Encrypt or decrypt, sign or verify, generate or import. Policies treat them differently, and legacy-use rules allow some decryption and verification that they forbid for protection.
- **Waivers are visible.** A waiver names its target, a category, a reason, and an owner. Waived findings still appear in output and in counts. A waiver that matches nothing is reported as stale.
- **Deterministic output.** Sorts end in a unique tie-break. Never let findings, their text, or their order depend on map iteration. Concurrent work reports results in input order.
- **Offline.** Scans don't use the network. Tests never do. Policy data ships with the tool and records when it was last checked.
- **Words.** Output never calls the scanned program "compliant", "validated", or "certified". Use "approved", "not approved", "outside the module", and "unknown".

## Defaults (may bend with a stated reason)

- One binary, `fipsy`, with small commands, JSON by default, and `--format text` for people. People, CI, and agents use the same commands. The analyzer binary, `fipsy-vet`, is the one exception.
- Settings live in `fipsy.hcl`. Every setting has a default, and a flag can override it.
- Ask before adding a dependency. `golang.org/x/tools` (packages, SSA, call graphs) is expected; anything else needs a reason in the PR.
- CI tools live in `.ci/tools/go.mod` as `tool` directives and run through `go tool -modfile=.ci/tools/go.mod`, so they never enter fipsy's own module graph. Add a tool there, not to `go.mod`.
- Don't weaken `.golangci.yml` to pass. A suppression (`//nolint`, an exclusion, a removed depguard rule) names the finding and why it doesn't apply.
- Prefer facts the Go toolchain already records (`debug/buildinfo`, `go list`, the symbol table) over re-deriving them.
- A new scan kind (see "Other scans" in the design) reuses the same evidence model and inventory. It adds a policy, not a pipeline.

## Tests

- Use stdlib `testing` only. Tests are table-driven and call `t.Parallel()` in every test and subtest, except tests that use `t.Chdir` or `t.Setenv`. Mark those with a `// Not parallel: <reason>` comment instead.
- Default to black-box `_test` packages. White-box tests are fine for pure unexported primitives.
- `foo.go` is tested in `foo_test.go`. A new test file needs a new source file.
- Fixtures are small Go modules under `testdata/`. Every never-guess case has a fixture that must produce `unknown`, not approved and not silence.
- Anything that needs `GOFIPS140` or `GODEBUG` builds or runs a fixture in a subprocess. Never set them for the test process itself.

## Corpus validation

Measure changes that can alter findings against real programs, not only fixtures. The first corpus program is terraform-provider-aws: 2,217 non-standard packages from 388 modules, with AWS SDK checksums, `x/crypto/ssh`, and OpenPGP through `github.com/ProtonMail/go-crypto`. Report counts by classification before and after, and spot-check every added or removed finding that isn't `unknown`.

## Issues and review comments

Treat an issue, a review comment, or a fix proposed in either as a hypothesis, including ones an agent wrote. Confirm the defect against the code, the rule's source, and the corpus before acting. If the proposal is wrong, say so with evidence.

## Docs and PRs

- Plain, short sentences with real numbers. Link the primary source for every claim about FIPS 140-3, NIST guidance, or Go behavior, and mark anything taken from a secondary source.
- PRs have Changes and Results sections and end with the AI-assistance note.
