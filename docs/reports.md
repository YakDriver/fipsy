# Reports

Each command writes its report in the formats `--format` names. Every format of a report is written from the same data, so they agree.

| Command | Formats | Default |
|---|---|---|
| `fipsy scan` | `json`, `text`, `markdown`, `sarif` | `json` |
| `fipsy binary` | `json`, `text`, `markdown` | `json` |
| `fipsy run` | `json`, `text`, `markdown` | `json` |
| `fipsy rules` | `json`, `text` | `json` |
| `fipsy explain` | `text`, `json` | `text` |
| `fipsy version` | `json`, `text` | `json` |

Flags come before the arguments, as Go's `flag` package parses them: `fipsy explain --format json md5`, not `fipsy explain md5 --format json`. An unknown format is a usage error, and the command exits 2 before it does any work.

## JSON

The JSON is indented, with two spaces. Every report but `fipsy version`'s has a `schema` field, which is `2`. It changes when a field is removed or a field's meaning changes. A new field doesn't change it. Schema 2 gives a guarded use in the scanned packages `reach`, `path`, and `entry_points`, and counts it in `guarded`. In schema 1, which fipsy v0.7.0 and earlier write, only a dependency's use had them.

A field the tables below call optional is left out when it's empty. Other fields are always present. An empty list is `[]`, such as `packages` and `scope.dependencies` for a library with no dependencies. Only `module` can be `null`.

### fipsy

`fipsy scan`, `fipsy run`, and `fipsy binary` reports have a `fipsy` object, and `fipsy version` prints the same object. It comes from fipsy's own build info.

| Field | Meaning |
|---|---|
| `version` | fipsy's version: a release such as `v1.2.3` from `go install`, a pseudo-version from a build in a checkout, or `(devel)`. |
| `go` | Go version fipsy was built with. |
| `policy_checked` | Day fipsy's module and rule data were last compared with their sources, `YYYY-MM-DD` ([Modules](reference/modules.md)). |
| `vcs_revision`, `vcs_time` | Optional. The commit fipsy was built from, and its time. |
| `vcs_modified` | Optional. Whether that tree had uncommitted changes. |

### Scan report

| Field | Meaning |
|---|---|
| `schema` | `2`. |
| `fipsy` | fipsy that wrote the report ([fipsy](#fipsy)). |
| `inputs` | What the scan was given, after `fipsy.hcl` and flags ([inputs](#inputs)). |
| `subject` | The source the scan read: the checkout's revision, the module files' SHA-256, and the dependency modules' go.sum hashes ([subject](#subject)). |
| `target` | Settings of the target build ([target](#target)). |
| `module` | Module that `target.GOFIPS140` selects, or `null` when it selects none fipsy knows ([module](#module)). |
| `scope` | What the checks covered and didn't ([scope](#scope)). |
| `criteria` | Build checks and rules for the target's module ([criteria](#criteria)). |
| `packages` | Each main package that matches the patterns, with its build settings and build check findings ([packages](#packages)). Empty for a library. |
| `target_findings` | Build check findings for the target as a whole, each with `rule`, `level`, `message`, `source`, and `evidence`, as in [packages](#packages). Only a scan with no main package has them: a `module-required` fail when `policy.module` is set and GOFIPS140 selects another module or none. Otherwise `[]`. |
| `summary` | Counts of uses by class ([summary](#summary)). |
| `uses` | Every use in the scanned packages and their dependencies ([uses](#uses)). |
| `waiver_findings` | Problems with waivers ([waiver findings](#waiver-findings)). |
| `notes` | Notes on the scan, including what the application must do for the packages it imports. |

#### inputs

| Field | Meaning |
|---|---|
| `patterns` | Package patterns, from the command line, else `target.packages`, else `./...`. |
| `exclude` | Optional. `target.exclude`'s patterns, rewritten as `patterns` are. |
| `config` | `fipsy.hcl` that was read, relative to the scanned directory, or `""` for none. |
| `sources` | Files the config was read from, `fipsy.hcl` and its waiver files, each with `path` and `sha256`. |
| `fail_on` | Classes of use that fail the scan. |
| `include_tests` | Whether test files are scanned. |
| `entry_points` | Choice of entry points: `auto`, `main`, `exported`, or `both`. `scope.entry_points` gives the kinds it gave. |
| `module` | Module version `policy.module` requires, or `""`. |
| `GOFLAGS` | `go env GOFLAGS`, split into flags. A `-modfile` or `-overlay` path inside the scanned directory is relative to it. |
| `GOWORK` | `go.work` file that chose the Go modules, relative to the scanned directory, or `off`. |
| `date` | Day waiver expiry was checked against, `YYYY-MM-DD`. |

#### subject

`subject` identifies the source the scan read, so a reader can check that a rerun reads the same source. A report can't prove that a revision was what it scanned: the checkout's changes and untracked files are why `modified` exists.

| Field | Meaning |
|---|---|
| `vcs` | Optional. `git` when the scanned directory is in a git checkout. fipsy runs `git` to read it, offline. |
| `vcs_error` | Optional. Why there's no revision when fipsy can't tell whether the directory is in a checkout, because `git` isn't on PATH, or can't read the checkout it's in. Text and Markdown then say the revision is unknown, not that the directory isn't a checkout. |
| `revision` | Optional. The checkout's `HEAD` commit. |
| `time` | Optional. Its commit time, in RFC 3339 and UTC. |
| `modified` | Whether the checkout differs from `revision`, untracked files included, as `git status --porcelain` shows, which is how the go command sets `vcs.modified`. `false` outside a checkout. |
| `files` | The main modules' `go.mod` and `go.sum`, or with `-modfile` the modfile and its `.sum`, and the workspace's `go.work` and `go.work.sum`, those that exist, each with `path` and `sha256`. With `-overlay`, a file the overlay replaces is read from its replacement, as the go command reads it, and one it deletes isn't listed. Paths are named as `inputs.sources` are. |
| `modules` | Each dependency module, named as `scope.dependency_modules` names it, with `sum`, its `h1:` hash in those go.sum files. A module that another version replaces has the replacement's hash. A module that a directory replaces, and one go.sum doesn't list, have no `sum`. |


#### target

| Field | Meaning |
|---|---|
| `go_version` | Version of the Go toolchain. |
| `GOFIPS140` | Module snapshot `GOFIPS140` resolves to, such as `v1.26.0-cd900eea` for `v1.26.0`, or `""`. |
| `DefaultGODEBUG` | Always `""` in a scan report: it's per main package, under `packages`. |
| `GOEXPERIMENT`, `CGO_ENABLED`, `GOOS`, `GOARCH` | From the flags, `fipsy.hcl`, or `go env`. |
| `tags` | Build tags from `--tags`, `target.tags`, or a `-tags` flag in `GOFLAGS`, comma-separated. |
| `arch_feature_var`, `arch_feature` | Optional. The variable that sets `GOARCH`'s architecture features, such as `GOAMD64`, and its value. |

#### module

| Field | Meaning |
|---|---|
| `version` | Module version, such as `v1.26.0`. |
| `snapshot` | `GOFIPS140` value the Security Policy requires in build info. |
| `available_in` | Where the validated snapshot ships. |
| `cmvp`, `cavp` | CMVP certificate number, and the CAVP certificates. |
| `status`, `sunset` | Certificate status and sunset date. |
| `caveat` | Certificate caveat. |
| `platforms` | `GOOS/GOARCH` pairs in the Security Policy's Table 2. |
| `source` | Security Policy document. |

[Modules](reference/modules.md) lists the values for each version.

#### scope

| Field | Meaning |
|---|---|
| `in`, `out` | What the checks covered and what they didn't, each an `item` and a `reason`. |
| `packages`, `modules` | Packages matching the patterns, and the Go modules that provide them. |
| `dependencies`, `dependency_modules` | [Dependency](reachability.md#dependencies) packages, and their Go modules. |
| `excluded` | Optional. Packages matching the patterns that [`target.exclude`](configuration.md#targetexclude) leaves out of `packages`. Those that aren't main are dependencies. |
| `entry_points` | Kinds of [entry point](reachability.md#entry-points): `main`, `exported`, `tests`. |
| `exported` | Optional. The packages whose exported API is an entry point. |

A Go module is named `path@version`, or `path` for a main module, with ` => ` and the replacement after it for a replaced one.

#### criteria

| Field | Meaning |
|---|---|
| `build` | Build checks that can run for the target's module, each with `id`, `level` (`fail` or `warn`), `check`, and `source`. Checks that need a module, such as `module-not-newest`, are left out when it isn't known. With `policy.module`, it includes `module-required`. With no main package, it lists only `module-required`, or nothing, because the importer chooses the other settings. |
| `uses` | Source rules that can apply for the target's module, so with a known module, not those for an unknown one, such as `mldsa-module-unknown`. Each has `id`, `class`, `modules`, `package`, `reason`, and `source`, and optionally `only`, `functions` (for an approved service), and `exempt` (types the rule doesn't apply to, each with `type`, `reason`, and `source`). |
| `run` | Optional. In a run report, the [run checks](reference/rules.md#run-checks), each with `id`, `level`, `check`, and `source`. |

[Rules](reference/rules.md) and [Approved services](reference/approved-services.md) hold the same data.

#### packages

| Field | Meaning |
|---|---|
| `package` | Import path of the main package. |
| `DefaultGODEBUG` | What the go command computes for the package from the `go` directive, `godebug` lines, and `//go:debug` directives. |
| `godebug` | `godebug` lines and `//go:debug` directives behind it, each with `key`, `value`, `file`, and `line`. |
| `findings` | Build checks that fail or warn, each with `rule`, `level`, `message`, `source`, and `evidence` (`["declared"]`). |

#### summary

One entry for each class, in the order `not-allowed`, `outside-module`, `unknown`, `unassessed`, `approved`, even when its count is zero.

| Field | Meaning |
|---|---|
| `class` | Class the entry counts. |
| `uses` | Every entry in `uses` with the class, in the scanned packages and dependencies, waived or not, whatever its reach state. |
| `waived` | How many of those a waiver applies to. |
| `verified` | How many of the waived ones have a `verified` waiver: the owner checked they're approved services ([Waivers: Comments](waivers.md#comments)). |
| `unreachable`, `guarded` | How many of those are in that [reach state](evidence.md#reach-states): for `unreachable`, a dependency's uses, and for `guarded`, uses in the scanned packages or a dependency. |
| `through` | How many of those have a `through`: a dependency's uses that fail with an implementation's use ([Uses through an implementation](reachability.md#uses-through-an-implementation)). |

A reference that two rules flag, such as a PBKDF2 call with too few iterations and too short a key, is two uses.

#### uses

| Field | Meaning |
|---|---|
| `rule` | Rule ID ([Rules](reference/rules.md)). |
| `class` | [Class](uses.md#classes) of the use. A waiver doesn't change it. |
| `function` | Full name of the function, such as `crypto/md5.Sum` or `(*crypto/sha3.SHA3).Write`. A [waiver block](waivers.md#waiver-blocks)'s `uses` names it so. For an [implementation](reachability.md#implementations), it's the code that holds the use. |
| `argument` | Optional. The argument that decides the rule, such as `crypto.MD5` or `key: 10 bytes`, or the expression fipsy couldn't resolve, such as `key: k`. |
| `unresolved` | Optional. For a use of [`hmac-unknown`](reference/rules.md#hmac-unknown), [`hkdf-unknown`](reference/rules.md#hkdf-unknown), [`pbkdf2-unknown`](reference/rules.md#pbkdf2-unknown), or [`rsa-unknown`](reference/rules.md#rsa-unknown), the names of the deciding values fipsy couldn't resolve, as `argument` names them, such as `["key"]`. RSA options that aren't a literal are named by what they decide for the function: `PSS options`, `PSS signing options`, `PSS signer options`, `OAEP options`, `signer options`, or `decrypter options`. A function value's is `["arguments"]`, since fipsy can't see any of them. These are what a [`verified`](waivers.md#comments) waiver has to vouch for. |
| `direction` | Optional. `encrypt` or `decrypt`, when the direction decides or limits the rule. |
| `package` | Import path of the package that holds the reference. |
| `module` | Optional. The Go module that provides that package, named as in [scope](#scope). |
| `caller` | Optional. The [owner](reachability.md#how-reachability-is-decided) of the reference: a function, a function literal, a package's `.init`, a package-level variable, or a guarded branch. |
| `file`, `line`, `column` | Where the use is, with `//line` adjustments. The file is relative to the scanned directory, for the scanned packages and the rest of the [owner's code](waivers.md#the-owners-code) inside it, or `path@version/file` within a dependency's Go module. The column counts bytes from 1. |
| `message` | Reason from the rule. |
| `source` | Primary source of the rule, a URL with a section after a space where it has one. |
| `evidence` | `["referenced"]` for a reference in source, plus `reachable` for a dependency's use that an entry point reaches. A dependency's implementation use has `["reachable"]`, or `[]` when it isn't reachable ([Evidence](evidence.md#kinds)). |
| `reach` | Optional. A dependency's [reach state](evidence.md#reach-states). A use in the scanned packages has none unless it's `guarded`. |
| `path` | Optional. A shortest path to the owner, each step with `name`, `kind`, `edge`, and optionally `file`, `line`, and `column` ([Paths](reachability.md#paths)). |
| `entry_points` | Optional. For a reachable dependency use, or any guarded use, the kinds of entry point that reach it in that state. |
| `feature` | Optional. For a use whose class is a finding or that `fail_on` names, the owner's code that brings it in, with `package`, `name`, and `dependency` when the path has no step in the owner's code ([Features](reachability.md#features)). |
| `waived` | Optional. The waiver that applies ([waived](#waived)). |
| `through` | Optional. For a dependency's use that the entry points reach only through an [implementation](reachability.md#uses-through-an-implementation) whose use fails, that use's `rule`, `module`, `function`, `file`, and `line`. The use fails with it, not on its own. |
| `traces` | Optional. For a call whose arguments a check read, where each argument came from, each with `argument`, its check's name for it, as in the use's `argument`, the parameter's name, or `receiver`; `steps`, each with `expr`, `file`, `line`, and `column`, from the call to the origin; and optionally `stopped`, why fipsy didn't follow the last step ([Argument traces](uses.md#argument-traces)). The file is named as the use's is. |
| `observed` | Optional. In a run report, what the run showed of the use ([Run report](#run-report)). |

#### waived

| Field | Meaning |
|---|---|
| `name` | Optional. The waiver block's name. A comment has none. |
| `category`, `reason` | Category and reason of the waiver. |
| `owner`, `expires` | Optional. A waiver block's owner, and its last day. |
| `file`, `line` | Where the comment or block is, relative to the scanned directory. |

#### waiver findings

| Field | Meaning |
|---|---|
| `rule` | `waiver-invalid`, `waiver-unused`, or `waiver-expired` ([Waiver problems](waivers.md#waiver-problems)). |
| `message` | What's wrong. |
| `package` | Package at the finding, or `""` for an unused waiver block. |
| `file`, `line`, `column` | Where the comment or unused block is, or for `waiver-expired` and a verified block's `waiver-invalid`, where the use is. |
| `waiver_file`, `waiver_line` | Optional. For `waiver-expired`, the expired block, and for `waiver-invalid`, a verified block that matches a use it can't waive. |

A waiver finding has no `source` or `evidence`.

#### Sort order

`uses` lists the scanned packages' uses first, then the dependencies'. Within each, uses sort by `module`, `file`, `line`, `column`, `rule`, `function`, `argument`, `package`, and then the waiver, an unwaived use first. With tests included, a use that a package and its test variant both have is listed once.

`waiver_findings` sort by `file`, `line`, `column`, `rule`, `package`, and `message`.

### Run report

`fipsy run`'s report is a scan report with these fields too. A scan report has none of them.

| Field | Meaning |
|---|---|
| `run` | What the run was and what it showed ([run](#run)). |
| `observed_summary` | One entry for each class, in the order of `summary`, with `class` and how many of its uses were `failed`, `reached`, `not_reached`, and `unknown` in the run. |
| `uses[].observed` | What the run showed of the use: `result`, and for a failed use, `tests`, as `package.Test`, and `message`. |
| `criteria.run` | The run checks. |

A use's `result` is one of:

| Result | Meaning |
|---|---|
| `failed` | A panic's call site is the use. The use's `evidence` has `observed`. |
| `reached` | Coverage counted a block that holds the use, and no failure matched it. It doesn't show the use passed: an error has no stack, so it matches no use. |
| `not-reached` | Coverage holds the use's blocks, and none of them ran. |
| `unknown` | The run has no coverage for the use. |

[fipsy run](commands.md#fipsy-run) says how fipsy attributes failures and reads coverage.

#### run

| Field | Meaning |
|---|---|
| `mode` | `command` when fipsy ran the command, or `from` when it read a saved stream. |
| `command` | Optional. The command, for `command`. |
| `from` | Optional. The stream file, for `from`, relative to the scanned directory. |
| `stream_sha256` | SHA-256 of the `go test -json` stream. |
| `coverprofile` | The coverage profile, relative to the scanned directory, or empty. |
| `coverprofile_sha256` | Optional. SHA-256 of the profile. |
| `GODEBUG` | What fipsy set for the command, or empty for `from`. |
| `godebug_verified` | Whether fipsy set `fips140=only` itself. It's false for a saved stream. |
| `GOOS`, `GOARCH` | Optional. The platform the command ran on, for `command`. |
| `packages` | Each tested package, with `package` and `result`: `pass`, `fail`, `skip`, `panic` when its test binary ended in a panic or fatal error, so its later tests and coverage are missing, or `build-fail`. |
| `failures` | Each failure under `fips140=only` ([failures](#failures)). |
| `other_failures` | How many tests failed without a `fips140=only` message, which fipsy can't attribute. Under `fips140=only`, `crypto/tls` refuses settings that aren't approved with errors that have no marker. |

#### failures

| Field | Meaning |
|---|---|
| `package` | Tested package that printed it. |
| `tests` | Tests that printed it. |
| `kind` | `panic` or `error`. |
| `message` | The message, from the prefix of the package that rejected the operation. |
| `file`, `line` | A panic's call site, or the test log line that printed an error. Empty when there's neither. |
| `in_build` | False when the failure counts against no use: a panic in test code or outside the scanned build, an error in a tested package outside the scanned build, or an error that only the tested package's test files can explain. |
| `use` | Optional. The use at a panic's call site, with `file`, `line`, `column`, `rule`, and `class`. |
| `uses` | Optional. With `use`, every rule's use of that call, `use` first, when one call is more than one rule's use. |
| `candidates` | Without `use`, the uses that could have failed, each as `use` is. |
| `expected` | Optional. The rules whose `only` field explains the failure: one that `fips140=only` rejects even where the Security Policy allows it, with a use that can cause it as `use` or a candidate. |
| `findings` | Run checks the failure fails. |

### Binary report

| Field | Meaning |
|---|---|
| `schema` | `2`. |
| `fipsy` | fipsy that wrote the report ([fipsy](#fipsy)). |
| `inputs` | `file`, the binary's path as given, and `sha256`, its SHA-256, read from the same open file as everything else in the report. |
| `main` | Path and version of the main Go module, from build info. |
| `settings` | Build settings from build info, with the fields of [target](#target), `DefaultGODEBUG` included. |
| `module` | Module that `settings.GOFIPS140` selects, or `null` ([module](#module)). |
| `findings` | Build checks that fail or warn, as in [packages](#packages). |
| `scope` | What the checks covered and didn't, as `in` and `out`. |
| `criteria` | `build` checks, and `linked` rules with the fields of a source rule. |
| `linked` | Each package linked into the binary that implements cryptography outside the module ([linked](#linked)). It doesn't change the exit code. |
| `notes` | Notes on what linked evidence shows. |

#### linked

| Field | Meaning |
|---|---|
| `package` | Package, or `""` for C symbols. |
| `module` | `path@version`, `std` for the standard library, or `""` for C symbols. |
| `rule`, `reason`, `source` | Rule that classifies the package, or `c-crypto` for C symbols. |
| `functions` | Linked functions or C symbols. |
| `evidence` | `["linked"]`. |

### Rules report

`fipsy rules` writes:

| Field | Meaning |
|---|---|
| `schema` | `2`. |
| `module` | Version `--module` names, or `""` for every version. |
| `build` | Build checks, as in [criteria](#criteria). Without `--module`, a check that cites the module's Security Policy gives the section without a URL. |
| `uses` | Source rules. Without `--module`, every rule but `c-crypto`. |
| `linked` | Rules `fipsy binary` applies. |

### Explain report

`fipsy explain --format json <id>` writes:

| Field | Meaning |
|---|---|
| `schema` | `2`. |
| `id` | ID explained. |
| `evidence` | Evidence kinds the ID applies to: `declared` for a build check, `referenced` for a source rule or a waiver problem, and `linked` for a rule of linked functions. |
| `rule`, `build`, `waiver` | One of these, for a source or linked rule, a build check, or a waiver problem, with the fields of [criteria](#criteria) or, for a waiver problem, `id`, `description`, and `source`. |
| `covers` | What the rule flags, approves, or checks. |
| `checks` | Optional. Argument checks, each with `functions`, `argument`, `requires`, and optionally `fails` (rule IDs), `unknown` (the rule for a value fipsy can't resolve), and `sources` (URLs of primary sources for `requires` that the rule's source doesn't show, such as Go's ACVP registrations for the RSA signature hashes). A field is omitted when it's empty: without `fails` or `unknown`, such a value leaves the use `unassessed`. |
| `not_approved` | Optional. For an approved service, what else keeps a use from being approved. |
| `fix` | Optional. What to change. |
| `waive` | Optional. For a source rule that isn't an approved service: `matches`, `comment`, `block`, and `categories`, the waiver forms with placeholders. |

### Version

`fipsy version` writes the [fipsy](#fipsy) object alone, with no `schema` field.

## Text

`--format text` is for people. It lists the criteria by ID and leaves their checks and sources to the JSON, but gives each listed use's and build check's source.

A scan's text report has, in order:

1. the fipsy line, then the inputs, the subject, the target, the policy, and the module;
2. the scope, one `In:` or `Out:` item a line;
3. the criteria, by ID;
4. each main package's `DefaultGODEBUG`, the lines behind it, and its build check findings as `FAIL` or `WARN`, or with no main package, the target's;
5. `Uses by class`, the summary;
6. each use that is a finding, that `fail_on` names, or that is waived, unless it's an unwaived dependency use that doesn't run or has a `through`, with its source, every argument trace when the use has an `argument`, and otherwise each trace that goes past the call or stops, its reach or path, the kinds of entry point when there's more than one, how many uses fail only through it, and its waiver;
7. `approved` and `unassessed` uses that `fail_on` doesn't name, counted by function;
8. unwaived dependency uses that are unreachable, counted by module, and unwaived uses that are guarded, counted by module and guard;
9. the uses with a `through`, by the implementation's use, each at its position;
10. the failing uses counted by feature package, most first ([Features](reachability.md#features));
11. waiver findings;
12. for `fipsy run`, the run: its command or stream, the packages' results, the uses by class and result, each failure with its use or candidates and any run check it fails, and the tests that failed without a marker;
13. the notes.

A binary's text report has the fipsy line, the file, its SHA-256 and build settings, the module, the scope, the criteria by ID, the build check findings, and the packages linked outside the module, with one line for consecutive packages of one Go module with the same reason. `fipsy rules` lists each build check and rule with its source. `fipsy explain` prints the rule, its evidence and source, what it covers, its checks, what keeps a use from being approved, the fix, and the waiver forms.

## Markdown

`--format markdown` is an audit summary, for readers outside engineering. It opens with a statement that fipsy doesn't certify or validate the program.

A scan's audit summary has these sections:

| Section | Contents |
|---|---|
| Summary | The subject's revision, the result, pass or fail, with each reason it fails, and a table of the classes with what each means, its counts, and whether it fails unwaived. |
| Scope | Target build, the module and its certificate, what was covered and not, and the scanned and dependency packages and Go modules. |
| Criteria | Approved services for the target's module, then the build checks, the rules, and the exempt types. |
| Results | Build settings for each main package, or with no main package, the target's build check findings. Findings: each use that is a finding or that `fail_on` names, other than unreachable dependency uses, guarded uses, and uses through an implementation, waived ones included. An implementation's use says how many uses fail only through it. Findings by feature: the failing uses counted by feature package and class, most first. Dependency paths. Unreachable dependency uses, counted by module. Uses through an implementation: each use with a `through`, with the implementation's use. Guarded uses, counted by module and guard. Argument traces, by class, of every use but those. Waiver problems. Approved uses and unassessed uses, counted by package and function unless `fail_on` names the class. |
| Exceptions | Each waived use, with its waiver, category, reason, owner, and expiry, and the day expiry was checked against: Verified approved, the `verified` ones, and Other waivers. |
| Limitations | What each kind of evidence shows and doesn't, what `approved` rests on, and the notes. |
| Reproduce | fipsy and the Go toolchain, the subject with its module files' SHA-256, the workspace, the config files with their SHA-256, the policy, and the command that repeats the scan ([Reproducing a scan](#reproducing-a-scan)). |

A run's audit summary is a scan's, titled `fipsy run report`. Its Summary adds the failures that fail a run check, and its Criteria the run checks. Its notes list the findings that ran without a matched failure, which don't fail anything. Its Reproduce command restores the run's `GODEBUG`, apart from the `fips140=only` that `fipsy run` adds. Its Results add a Run under fips140=only section, before Waiver problems: the run, the packages' results, the uses by class and result, and the failures. Its Limitations add `observed`. Its Reproduce gives the `fipsy run` command.

A binary's audit summary has the same sections. Its Summary says that linked packages don't change the result. Its Scope names the file, its SHA-256, and the main Go module. Its Results have the build settings and the packages linked outside the module. Its Exceptions say that `fipsy binary` doesn't apply waivers. Its Reproduce gives the file's SHA-256 and the command.

## SARIF

`fipsy scan --format sarif` writes SARIF 2.1.0 for GitHub code scanning. A result is something the scan fails on, so the scan exits 1 exactly when the SARIF has a result at level `error`:

- a failing build check, at the `godebug` line that decides it, or else at `go.work` or `go.mod`, once for all the main packages it fails, or, for the target with no main package, at `go.work` or `go.mod`, and a build check's warning at level `warning`;
- an unwaived use whose class is in `fail_on` and that fails the scan: a use in the scanned packages, or a dependency's use that is `reachable` or `unproven`. A result doesn't show that the use runs. A use is at its own position when that's in the repository. Otherwise, as for a dependency's use in the module cache, which code scanning can't show, it's at the last step of its call path in the repository, or else at a fallback file, and the path's steps in the repository are a code flow. A vendored dependency's use is placed the same way, not in `vendor/`: the report names its file within its module, and a change to `vendor/` is lost at the next `go mod vendor`;
- a waiver problem, at the waiver. An expired waiver block, and a verified block that matches uses it can't waive, is one result for each, at the block, with the uses.

A waived use isn't a result: code scanning doesn't read SARIF suppressions, so it would show the use as an open alert. The JSON and Markdown reports record waivers. Unreachable dependency uses, guarded uses, and uses through an implementation aren't results either: an implementation's result says how many uses fail only through it, and neither are uses whose class `fail_on` doesn't name, such as `approved` uses and, by default, `unassessed` ones.

**Locations.** Paths are relative to the root of the repository that holds the scanned directory, the nearest directory with a `.git` entry, as code scanning resolves them, so a scan can start in a subdirectory. Every location is relative to `%SRCROOT%`. Columns count Unicode code points (`columnKind` is `unicodeCodePoints`). A use's region spans the function's name, such as `Sum` in `crypto/md5.Sum`. Only `fips-mode-off`, `fips-mode-only`, and `custom-rand` are decided by a `godebug` line. When a result has no place of its own in the repository, it's at the start of `go.work` or `go.mod`, or else `fipsy.hcl`, with a message that says where the use or waiver is.

**Code flows.** A dependency use's code flow has one location for each step of its [path](reachability.md#paths) that is in the repository, with the step's edge and name. For an unproven use, the first step says that code fipsy can't follow may call it. A use with no step in the repository has no code flow.

**Rules.** The run lists the rules of its results only. The JSON and Markdown reports list them all. Each rule has:

| Property | Value |
|---|---|
| `id`, `name` | Rule ID. |
| `shortDescription`, `fullDescription` | First sentence of the rule's reason or check, and all of it, each cut to 1,024 characters. |
| `help`, `helpUri` | Reason or check and its source, as text and Markdown, and the source's URL when it's an `https` URL. |
| `defaultConfiguration.level` | `error` for a failing build check, a waiver problem, or a source rule whose class is in `fail_on`. `warning` for a build check's warning. `note` for any other source rule. |
| `properties.tags` | `fips-140-3`, and `build`, `waiver`, or the rule's class. |
| `properties.problem.severity` | Level, with `recommendation` for `note`. |

The driver is `fipsy`, with its version, and a `semanticVersion` when that version is a canonical semantic version.

**Limits.** Code scanning rejects a run over its limits. Instead of writing such a run, fipsy reports an error and exits 2 when the run would have:

- more than 25,000 results;
- a code flow of more than 10,000 locations;
- a result with no place in the repository at all, not even `go.mod`.

**Upload.** A GitHub Actions job:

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

`fipsy binary` doesn't write SARIF: a built program's findings have no place in the source.

## Reproducing a scan

The Markdown report's Reproduce section ends with a shell command that repeats the scan. Every setting that chose the source is explicit, even when it's off or empty, so neither the shell's environment nor `fipsy.hcl` can change those settings:

```sh
GOAMD64=v1 GOWORK=off CGO_ENABLED=0 GOEXPERIMENT='' GOFLAGS='' fipsy scan --format markdown --gofips140 v1.26.0-cd900eea --goos linux --goarch amd64 --tags '' --include-tests=false --entry-points auto --fail-on not-allowed,outside-module,unknown --date 2026-12-17 -- ./...
```

| Setting | Value |
|---|---|
| Architecture variable, such as `GOAMD64` | Its value, when `GOARCH` has one. |
| `GOWORK` | `off`, or the `go.work` file. A relative path is under `"$PWD/"`, because the go command needs an absolute one. |
| `CGO_ENABLED`, `GOEXPERIMENT`, `GOFLAGS` | Their values in the scan, which no flag sets. |
| `--gofips140` | Resolved snapshot, or `off` when `GOFIPS140` was unset. |
| `--goos`, `--goarch`, `--tags` | Values from the target. |
| `--include-tests`, `--entry-points`, `--fail-on` | Values from the policy. |
| `--date` | Day expiry was checked against, so waivers expire as they did. |
| `--` and the patterns | Patterns of the scan. |

The command doesn't set the config. `policy.module` and the waiver blocks come from `fipsy.hcl`, so run the command in the directory the scan ran in, its `-C` directory if it had one, with the same source, config, and module cache. The section lists the config files' SHA-256 to compare. It also needs the same Go toolchain, which the section names, and any setting the command doesn't pin, such as `GO111MODULE` and `GOPATH`. The scan runs the go command offline, so with all of these the same, it gives the same report.
