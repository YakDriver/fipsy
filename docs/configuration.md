# Configuration

`fipsy.hcl` sets the target build, the policy, and waiver blocks. Every setting has a default, so no file is needed. `fipsy scan` and `fipsy-vet` read it. `fipsy binary`, `rules`, `explain`, and `version` don't.

```hcl
target {
  packages  = ["./..."]
  exclude   = ["./internal/testutil/..."]
  goos      = "linux"
  goarch    = "amd64"
  tags      = ["netgo"]
  gofips140 = "v1.26.0"
}

policy {
  module        = "v1.26.0"
  fail_on       = ["not-allowed", "outside-module", "unknown"]
  include_tests = false
  entry_points  = "auto"
}

waiver_files = ["fipsy-waivers.hcl"]

waiver "cache-keys" {
  package  = "example.com/app/internal/cache"
  uses     = ["crypto/sha1.Sum"]
  category = "non-security"
  reason   = "Cache keys. No security is claimed."
  owner    = "@app-team"
  expires  = "2027-06-30"
}
```

The file is HCL. Values are literals: an expression can't refer to a variable or call a function, so `upper("x")` is an error. `null` is an error for every attribute. Leave the attribute out for its default.

## Location

**fipsy scan** reads `fipsy.hcl` from one directory, found from the scanned directory (`-C`, or else the current directory):

1. In workspace mode, the directory of the go.work file that `go env GOWORK` gives. `GOWORK=off` turns workspace mode off.
2. Otherwise, the directory of the go.mod file that `go env GOMOD` gives.
3. Outside a module, or with no `fipsy.hcl` in that directory, the defaults apply.

A `fipsy.hcl` anywhere else is never read, including one in a workspace module's directory.

**fipsy-vet** finds the root for each package: the nearest go.mod at or above the package's directory, then the go.work file the go command would use for that module. That's `GOWORK` unless it's `off`, or else the nearest go.work at or above the module. It reads `fipsy.hcl` in the go.work directory in a workspace, or else in the go.mod directory. Outside a module, the defaults apply. `-fipsy.config file` names another file instead. See [fipsy-vet](commands.md#fipsy-vet).

**Relative paths** in the file are relative to the file's directory:

- `target.packages` and `target.exclude`: a relative pattern, one that is `.` or `..` or starts with `./` or `../`, names directories from the file's directory. fipsy scan rewrites it for the scanned directory, so `-C` doesn't change what it names. Other patterns, such as import paths, `all`, or `std`, are passed as written.
- `waiver_files`: paths with `/` as the separator, relative to the file's directory.

Reports give the config's path, and its waiver files' paths, relative to the scanned directory, with each file's SHA-256 in `inputs.sources`.

## target

The `target` block describes the build fipsy scan assumes. There can be at most one. Every attribute is optional. fipsy-vet uses only `gofips140`.

| Attribute | Type | Default | Effect |
|---|---|---|---|
| `packages` | list of strings | none, so `./...` | Package patterns fipsy scan checks when the command line names none. Patterns on the command line replace these. |
| `exclude` | list of strings | none | Package patterns for packages to leave out of those the patterns match, such as test helpers that don't ship. They apply to patterns on the command line too. See [target.exclude](#targetexclude). |
| `goos` | string | `go env GOOS` | GOOS for every go command fipsy scan runs. The [`platform`](reference/rules.md#platform) build check reads it. |
| `goarch` | string | `go env GOARCH` | GOARCH for every go command fipsy scan runs. The `platform` build check reads it. |
| `tags` | list of strings | unset, so GOFLAGS' `-tags` | Build tags. Set, even to `[]`, they replace any `-tags` in GOFLAGS: fipsy scan passes `-tags` with these tags to the go command, and the report records them. Unset, GOFLAGS' tags apply. |
| `gofips140` | string | `go env GOFIPS140` | GOFIPS140 for every go command fipsy scan runs, which selects the module. fipsy resolves it in the toolchain's `$GOROOT/lib/fips140`, as the go command does, so an alias such as `certified` selects what it does in that Go version. `off` is unset, and `latest` selects no module fipsy knows. In fipsy-vet, it names the module the rules are checked against. |

An empty string for `goos`, `goarch`, or `gofips140` leaves the value to go env. `gofips140` is checked when a command runs, not when the file loads: a malformed value, or one the toolchain doesn't have, is an error then. [The go command](commands.md#the-go-command) lists the settings that only go env sets, such as `CGO_ENABLED`.

### target.exclude

Go patterns can't exclude, so `exclude` names what to leave out. A package that both the patterns and `exclude` match, as `go list` matches them, isn't a scanned package:

- A package that a program links is scanned as a [dependency](reachability.md#dependencies), so a use in it counts only when an entry point reaches it. A helper that only tests call, in a package that ships, stops failing, and a use the program reaches still fails.
- An excluded main package isn't scanned, gets no build checks, and isn't an entry point.
- An excluded package's tests aren't entry points with `include_tests`, and its exported API isn't one. A scanned package's tests that reach excluded code still count it.

A pattern that matches no scanned package excludes nothing. It's an error for `exclude` to leave no package. The report lists the excluded packages in `scope.excluded` and the patterns in `inputs.exclude`.

## policy

The `policy` block decides what fails. There can be at most one. Every attribute is optional.

| Attribute | Type | Default | Effect |
|---|---|---|---|
| `module` | string | none | Module version the target has to select: `v1.26.0`, `v1.0.1`, or `v1.0.0`. See below and [Modules](reference/modules.md). |
| `fail_on` | list of strings | `["not-allowed", "outside-module", "unknown"]` | Classes of use that fail fipsy scan and get a fipsy-vet diagnostic: `not-allowed`, `outside-module`, `unknown`, and `unassessed`, each at most once. `approved` isn't allowed. `[]` fails on no class of use. Build-check fails and waiver problems fail a scan whatever it says. See [fail_on](uses.md#fail_on). |
| `include_tests` | bool | `false` | In fipsy scan, report uses in the scanned packages' `_test.go` files, and add each test binary as an [entry point](reachability.md#entry-points). In fipsy-vet, analyze `_test.go` files, which also needs `-test`, true by default. Dependencies' tests are never read. |
| `entry_points` | string | `"auto"` | Where fipsy scan's reachability starts: `auto`, `main`, `exported`, or `both`. See [Entry points](reachability.md#entry-points). fipsy-vet ignores it. |

### policy.module

`policy.module` states a requirement. It doesn't choose the module.

- **fipsy scan.** The module comes from GOFIPS140 only. `policy.module` adds the [`module-required`](reference/rules.md#module-required) build check to each main package, which fails when GOFIPS140 selects another module or none. With GOFIPS140 unset, the rules are still those for an unknown module, so nothing is approved. A scan with no main package runs no other build checks, so `module-required` is checked once for the target and reported under `target_findings`.
- **fipsy-vet.** fipsy-vet doesn't read GOFIPS140 from the environment. `target.gofips140`, when set, names the module. Otherwise `policy.module` does. When both are set, they must select the same module, or fipsy-vet exits 1. `latest` and `off` select no module, so they conflict with any `policy.module`.

## waiver_files

`waiver_files` is a top-level list of strings, with no default. Each entry names a file of waiver blocks, so long waiver lists can live apart from `fipsy.hcl`.

- A path is relative to `fipsy.hcl`'s directory, and has to stay inside it. An absolute path, a `..` that leaves the directory, or a symbolic link that points outside it, is an error.
- A waiver file holds only `waiver` blocks. Any attribute, including `waiver_files`, or any other block, is an error.
- fipsy loads every block in `fipsy.hcl` first, then the waiver files' blocks in the order `waiver_files` lists the files. That holds wherever the attribute sits in `fipsy.hcl`. The order matters, because the first block that matches a use waives it. See [Precedence](waivers.md#precedence).
- Waiver names are unique across `fipsy.hcl` and every waiver file.

## Waiver blocks

A `waiver` block waives uses by package, by function, or both. It can be in `fipsy.hcl` or a waiver file, and there can be any number. [Waiver blocks](waivers.md#waiver-blocks) describes how a block matches a use, and [Precedence](waivers.md#precedence) describes which waiver applies.

```hcl
waiver "<name>" {
  package  = "<import path>"
  uses     = ["<function>"]
  category = "<category>"
  reason   = "<reason>"
  owner    = "<owner>"
  expires  = "<YYYY-MM-DD>"
}
```

| Attribute | Type | Required | Meaning |
|---|---|---|---|
| name (label) | string | yes | Name that reports use to identify the block. It can't be empty or blank, and is unique across files. |
| `package` | string | no | Import path whose uses the block matches. Unset, any package. |
| `uses` | list of strings | no | Full function names whose uses the block matches, as a use's `function` field in the JSON report gives them, such as `crypto/sha1.Sum` or `(*crypto/sha3.SHA3).Write`. No entry can be empty. Unset, any function. |
| `category` | string | yes | `non-security`, `protocol`, `legacy`, `accepted-risk`, or `verified` ([Waivers: Comments](waivers.md#comments)). |
| `reason` | string | yes | Why the uses are acceptable. It can't be empty or blank. |
| `owner` | string | yes | Who answers for the decision. It can't be empty or blank. |
| `expires` | string | no | Last day the block applies, `YYYY-MM-DD`. Unset, it doesn't expire. See [Expiry](waivers.md#expiry). |

A block needs `package`, `uses`, or both. With both, a use has to match both.

## Flags and the file

A `fipsy scan` flag that's set overrides the file, and the file overrides the default. A flag set to an empty value still overrides the file: for `--gofips140`, `--goos`, and `--goarch`, empty leaves the value to go env.

| Flag | Overrides | Notes |
|---|---|---|
| `[packages]` | `target.packages` | Default `./...` when neither is given. |
| `--goos` | `target.goos` | |
| `--goarch` | `target.goarch` | |
| `--tags` | `target.tags` | Set, even to empty, it replaces GOFLAGS' `-tags` too. |
| `--gofips140` | `target.gofips140` | |
| `--fail-on` | `policy.fail_on` | Empty means no class. |
| `--include-tests` | `policy.include_tests` | `--include-tests=false` overrides `include_tests = true`. |
| `--entry-points` | `policy.entry_points` | |
| `--date` | nothing | Day that waiver expiry is checked against. |

`policy.module`, `waiver_files`, and waiver blocks have no flag. fipsy-vet has no flags for any attribute. Its `-fipsy.config` chooses the file, and `-fipsy.date` sets the day.

## Errors

fipsy validates the whole file, and its waiver files, before it runs. It reports every error it finds, one per line, each with its file and position, such as `fipsy.hcl:3,14-18: Invalid packages; A package pattern can't be empty.` The exception is a syntax error in `fipsy.hcl`, which stops parsing, so only its syntax errors are reported.

| Command | Exit code for a config error |
|---|---|
| `fipsy scan` | 2 |
| `fipsy-vet` | 1, or 0 with `-json`, which writes the error to the JSON |
| `go vet -vettool=fipsy-vet` | 1 |

`fipsy binary`, `rules`, `explain`, and `version` don't read the file.

Validation errors:

- **Syntax errors**, such as `Invalid expression`, and `Attribute redefined` for an attribute set twice in one block.
- **`Unsupported block type`**: a block other than `target`, `policy`, or `waiver` at the top level, any block inside those, or a block other than `waiver` in a waiver file.
- **`Unsupported argument`**: an attribute the block doesn't have, or any attribute in a waiver file.
- **`Missing required argument`**: a waiver block without `category`, `reason`, or `owner`.
- **`Unsuitable value type`**: a value of the wrong type, such as a string for `include_tests`.
- **`Variables not allowed`** and **`Function calls not allowed`**: an expression that refers to a variable or calls a function.
- **`Invalid <attribute>`, "can't be null"**: `null` for any attribute.
- **`Duplicate target block`** and **`Duplicate policy block`**: a second `target` or `policy` block.
- **`Invalid packages`**: an empty package pattern.
- **`Invalid tags`**: an empty tag, or a tag with a comma, white space, or a quote.
- **`Invalid module`**: a `policy.module` that isn't `v1.26.0`, `v1.0.1`, or `v1.0.0`.
- **`Invalid fail_on`**: a class that `fail_on` doesn't take, including `approved`, or a class listed twice.
- **`Invalid entry_points`**: a value other than `auto`, `main`, `exported`, or `both`.
- **`Invalid waiver_files`**: a waiver file that can't be read, because it doesn't exist, can't be opened, or is outside `fipsy.hcl`'s directory.
- **`Invalid waiver name`**: an empty or blank waiver name.
- **`Invalid uses`**: an empty entry in `uses`.
- **`Invalid category`**: a category other than `non-security`, `protocol`, `legacy`, `accepted-risk`, or `verified`.
- **`Invalid reason`** and **`Invalid owner`**: an empty or blank reason or owner.
- **`Invalid expires`**: an `expires` that isn't a `YYYY-MM-DD` date.
- **`Waiver matches nothing`**: a waiver block with neither `package` nor `uses`. It's reported only when the block has no other error.
- **`Duplicate waiver`**: a waiver name already used in `fipsy.hcl` or another waiver file.
- **`reading config`**: `fipsy.hcl` itself can't be read.

Some values are checked only when a command uses them:

- `target.gofips140` malformed, or naming a snapshot the toolchain doesn't have: `fipsy scan` exits 2, and `fipsy-vet` exits 1.
- `target.gofips140` selecting a different module from `policy.module`: `fipsy-vet` exits 1. In `fipsy scan`, it's a `module-required` fail for each main package, or for the target when no main package is scanned, and the scan exits 1.
- `target.goos` or `target.goarch` that the toolchain doesn't support, or a `target.packages` pattern that matches no directory: the go command fails, and `fipsy scan` exits 2.
- `entry_points` choice with no package to start from, such as `main` with no main package: `fipsy scan` exits 2. See [Entry points](reachability.md#entry-points).
