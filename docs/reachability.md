# Dependencies and reachability

`fipsy scan` applies the same rules to a program's dependencies as to the scanned packages. A use in a scanned package counts whether or not anything reaches it, unless it's [guarded](#fips-140-3-mode-guards). A dependency's use gets a [reach state](evidence.md#reach-states). It can fail the scan when it's `reachable` or `unproven`: an entry point reaches it, or code fipsy can't follow may. An `unreachable` or `guarded` use doesn't fail. `fipsy-vet` and `fipsy binary` don't decide reachability.

For why fipsy decides reachability from source summaries rather than from a call graph, see [the design](design/initial.md#reachability).

## Dependencies

The dependencies are every package in the build that the patterns don't match, or that [`target.exclude`](configuration.md#targetexclude) excludes, and that isn't in the standard library, as `go list -deps` reports them. That includes GOPATH mode, where no package has a module. With `include_tests`, they also include the packages that only the tests import. A test variant of a package isn't loaded twice.

- **Loading.** Dependency packages load 250 at a time, with syntax and type information. Their own imports load from export data.
- **Classifying.** The rules run on each batch with the scan's configuration, with two differences. A dependency's test files are never read, and its `//fipsy:waive` comments don't apply unless it's the [owner's code](waivers.md#the-owners-code) ([Waivers: Dependencies](waivers.md#dependencies)). Waiver blocks do apply.
- **Summarizing.** Each package is summarized as its batch loads, and then its syntax is freed. [How reachability is decided](#how-reachability-is-decided) says what a summary holds.
- **Implementations.** A package that a rule classifies as outside the module in full is summarized, but the rules don't run on it ([Implementations](#implementations)).
- **Errors.** A package that fails to load or type-check stops the scan with exit code 2, because a skipped package would make the report look clean. So does a package error or dependency error from `go list`.

A dependency's file is named within its Go module, as `path@version/file`, so the report doesn't depend on where the module cache is. A file of the [owner's code](waivers.md#the-owners-code) inside the scanned directory is named relative to it instead. In vendor mode, the go command reports no module directory, but a vendored module's files are in `vendor/` under the module's path, so they're named the same way. A vendored scan and a scan from the module cache of the same source give the same uses.

The standard library isn't summarized, unless the patterns name its packages. It can call other code only through values that code gave it, such as a function value or a value in an interface, and the summaries of the code that made those values already record them.

### Forwarding in golang.org/x/crypto

Some `golang.org/x/crypto` packages forward to the standard library from a given version on: `hkdf`, `pbkdf2`, `sha3`, and `ed25519`. Their rules, [`x-hkdf`](reference/rules.md#x-hkdf), [`x-pbkdf2`](reference/rules.md#x-pbkdf2), [`x-sha3`](reference/rules.md#x-sha3), and [`x-ed25519`](reference/rules.md#x-ed25519), give the versions and the functions that forward.

- The version is the build's `golang.org/x/crypto` version. A replacement with another path or a local directory, or a version that isn't valid, counts as one that doesn't forward.
- A forwarding function has no `outside-module` rule. A call to it gets the argument checks of its [approved service](reference/approved-services.md), such as [`x-hkdf-5581`](reference/approved-services.md#x-hkdf-5581), when it has one, and is `unassessed` otherwise.
- These packages aren't [implementations](#implementations), so the rules run on them as on any dependency, except in the forwarding functions themselves at versions that forward. A forwarding function's body is the standard library call it forwards, with its caller's arguments, so the caller's call is the use. For example, `golang.org/x/crypto/hkdf.Extract` calls `crypto/hkdf.Extract(h, secret, salt)`, which isn't a use of its own.
- The other functions of these packages are dependency code like any other. In `golang.org/x/crypto/hkdf`, for example, `Expand` implements HKDF with `crypto/hmac`, and that call is a use with the standard library's rules.

## Entry points

Reachability starts from entry points. `entry_points` in [`fipsy.hcl`](configuration.md#policy), or `--entry-points`, chooses them:

| Choice | Entry points |
|---|---|
| `auto` (default) | `main` for each main package the patterns match, and `exported` for each other package they match that another Go module can import. A Go module with both gets both. |
| `main` | `main` only. |
| `exported` | `exported` only. |
| `both` | `main` and `exported`. |

The kinds of entry point:

| Kind | Roots |
|---|---|
| `main` | `main` function of each main package that matches the patterns, and the initialization of every package it links. |
| `exported` | Exported API of each matching package that another Go module can import, and the initialization of every package it links. |
| `tests` | With `include_tests` or `--include-tests`, each test binary's `TestMain`, tests, benchmarks, fuzz targets, and examples with output, as the go command's [generated test main](https://github.com/golang/go/blob/go1.27.5/src/cmd/go/internal/load/test.go) registers them, and the initialization of every package the test binary links. Only the scanned packages' tests count. |

A package that another Go module can import is one outside the standard library, other than a main package, with no `internal` element in its import path. Exported functions in `package main` aren't entry points, because nothing imports them.

The exported API of a package is:

- its exported functions and exported package-level variables;
- the named types other than interfaces that an importer can use through them: what an exported type or alias is or is made of, such as `T` in `type Public = *dep.T`, and the types in an exported function's signature, an exported variable's or constant's type, the fields and method signatures of a type among them, interfaces included, and a type parameter's constraint, a generic alias's too.

So `lib.New().M()` reaches `(dep.T).M` when `New` returns a `dep.T`, even if `New`'s body never names it. An importer's calls through an interface aren't in the source, so from the exported API fipsy follows interfaces' method signatures too, as `p.X.Next().M()` would. A type's root reaches its methods and the types it contains, because an importer can use the type, by reflection too. Arguments from the importer are unknown values. The importer also chooses its own build settings, so for the uses the exported API reaches, fipsy treats `cryptocustomrand`, `crypto/rand.Reader`, and registered hashes as unknown. A use in the same package that only a main package or a test reaches keeps the scanned programs' settings ([Program-wide state](uses.md#program-wide-state)).

A library with no main package can be scanned. Its report has no build settings, because the importer chooses them.

Each kind is searched separately and the results merged. A reachable or guarded use lists, in `entry_points`, the kinds that reach it in that state. The report's scope lists the kinds, and the packages whose exported API is an entry point.

A choice that gives no entry point is an error, and the scan exits 2:

| Case | Error |
|---|---|
| `auto` is chosen, and the patterns match no main package and no package another Go module can import. | `no main package, or package other modules can import, matches <patterns>` |
| `main` or `both` is chosen, and no main package matches. | `no main packages match <patterns>, so main can't be an entry point` |
| `exported` or `both` is chosen, and no package another Go module can import matches. | `no package that other modules can import matches <patterns>, so no exported API can be an entry point` |

## How reachability is decided

fipsy builds a graph from the package summaries and searches it from the entry points. A use's state is the state of its owner, the node that holds the reference: a function, a function literal, a package's initialization, or a package-level variable. Reachable means a path exists in the source, not that the program takes it.

**What a summary records.** For each declared function and each function literal, the summary records:

- the functions it calls or refers to, such as a function value;
- the package-level variables it refers to;
- the named types its expressions have, and the type arguments of the generic functions and types it uses.

A function literal has a node of its own, which the enclosing code calls or refers to. A literal that a declared function's own `return` statement gives as a result, `return func() {...}`, belongs to the function's result node instead, `example.com/p.F@result`. Only what gets the result can call the literal ([Returned function literals](#returned-function-literals)). A package's initialization is one node: its `init` functions and its package-level variable initializers that make a call, which run together.

**A type counts when any expression has it.** A type's node holds its methods, for both `T` and `*T`, including promoted ones. It also holds the named types it contains: struct fields, elements, map keys and values, pointer targets, type arguments, the types in its methods' signatures, and the types in an anonymous interface's method signatures. Once code has an expression of a type, everything in that type's node is reachable. A value gets into an interface only through an expression of its type, or of a type that contains it, so reflection and type switches outside the scanned source are covered. For example, `json.Marshal(struct{ X T }{...})` reaches `T.MarshalJSON`, and `json.Marshal([]T{T{}})` reaches `(*T).MarshalJSON`, because the encoder checks `PointerTo(T)`. A named interface's node holds nothing: a call through an interface is an expression of the result's type, which counts on its own. A type declared in a function has its own node, apart from a package-level type of the same name.

**Package variables hold what they refer to.**

- A call in an initializer runs during initialization, so it, and what it's given, are reachable from the package's initialization. `copy`, `append`, `clear`, and `delete` count as calls, because they can write into storage that other code reads. Conversions and the builtins `len`, `cap`, `make`, `new`, `complex`, `real`, `imag`, `min`, and `max` don't.
- The rest of an initializer only stores what it refers to, and so does the rest of a value assigned to one of the package's own variables, `v = x`. A call can't use it, since the value is built after the call returns. What it stores is reachable once reachable code refers to the variable. So a table of functions that nothing reads, such as `var unused = md5.New`, keeps them unreachable, and so does `var t = &T{f: md5.New, n: size()}`.
- A store into an element, `v[k] = x`, is the variable's too, as `v = x` is, when `v` is an unexported map, slice, or array of the package and no other variable's storage can be `v`'s. That holds when every initializer and assignment gives `v` a composite literal, `make`, or `nil`, and no code in the package or its test files takes `v`'s address, names `v` in a selector, as a method with a pointer receiver does, or names `v` in a `//go:linkname` directive. Code that does those can give `v` another variable's storage, and code that reads the other variable then reads the store without referring to `v`, so the store counts where it's made, as it does for an exported variable. Other ways to share `v`'s storage, such as `&v[0]`, `v[:]`, or `w := v`, are in code that refers to `v`, so what's stored in `v` is reachable once that code is. `golang.org/x/crypto/ssh`'s `init` stores its key exchanges and ciphers this way, so a program that only parses keys doesn't reach them.
- A store into an element of any variable doesn't refer to the variable, since it gets none of the variable's elements. Neither does a read that only tests whether an element is there, `_, ok := v[k]`, `v[k] == nil`, or `v[k] != nil`.
- A store into another package's variable, such as `http.DefaultTransport = t`, counts where it's made, because code that fipsy has no summary of may read it.

**Assembly can call what it names.** A function declared without a body is implemented in assembly. Its node refers to every Go symbol that the package's `.s` files name, such as `·checksum(SB)` or `example.com∕p·F(SB)`. Files that an assembly file includes aren't read for this.

**Only proven-unreachable uses are dropped.** A dependency's use that no entry point reaches is `unreachable` and doesn't fail. A use that fipsy can't rule out keeps its class and stays subject to `fail_on`, as `unproven` ([Unproven uses](#unproven-uses)). Uncertain reachability never changes a use's class.

### Returned function literals

A function's result node is reachable from what gets the result:

- the code that calls the function, which can call the literal;
- the variable a store puts the result in, `v = F()`, `v = F[T]()`, or `v[k] = &T{f: F()}`, as for the rest of a stored value. The call runs where the store is made, but only code that reads the variable can call the literal. A call whose result goes anywhere else, such as `v = G(F())`, counts in the code that makes it;
- anything that gets the function other than by a call fipsy can see: a function or method value, an interface method of a type the code uses, an entry point, assembly, or code fipsy can't follow, such as a `//go:linkname`.

A literal that a `return` statement doesn't give directly, such as one assigned to a local variable first, stays the function's, and so do the literals of a function with named results, since a deferred call can read a result before the caller gets it. So does one returned in code that a folded guard skips, which stays the branch's, and one that another literal returns. `golang.org/x/crypto/ssh`'s `init` stores `streamCipherMode(...)` in `cipherModes`, and the literal it returns reads `macModes`, so the MACs are reachable only in a program that reads `cipherModes`, such as one that opens a connection. In a program that only parses keys, they're `guarded`: `init` also stores `streamCipherMode(...)` for the RC4 ciphers, but only in code that a guard skips, where a store counts where it's made.

## FIPS 140-3 mode guards

Code such as `golang.org/x/crypto/ssh` branches on `crypto/fips140.Enabled()`. In FIPS 140-3 mode the call returns true, so the code it skips doesn't run. fipsy folds these guards when all of these hold:

- the entry points include `main` or `tests`;
- every main package in the scan, and with `include_tests` every test binary, has `fips140=on` or `fips140=only` in its `DefaultGODEBUG`.

When a main package isn't in FIPS 140-3 mode by default, fipsy follows both branches. That program then fails the [`fips-mode-off`](reference/rules.md#fips-mode-off) build check. A `GODEBUG` set at run time can change the mode, which no report can see.

From the exported API, guards are never folded, because the importer chooses whether its program runs in FIPS 140-3 mode. The code a guard skips is then reachable from the exported API. With `both`, a use that `main` reaches only past a guard and the exported API reaches directly is `reachable`.

A guard is an `if` statement's condition whose value follows when `fips140.Enabled()` is true. It's built from:

- a call to `crypto/fips140.Enabled()`;
- a local variable declared with one name and set from that call, such as `on := fips140.Enabled()`, that is never assigned again, never a `range` key or value, and never has its address taken;
- `!`, `&&`, and `||` of those, and of other operands whose value doesn't matter, such as `fips140.Enabled() || debug`.

What a folded guard skips goes to a node of its own, which only an edge named `runs only outside FIPS 140-3 mode` reaches:

- the branch the condition rules out, including an `else if` chain;
- the right operand of an `&&` whose left operand is false, or of an `||` whose left operand is true;
- when the taken branch ends with a `return` or a call to `panic`, the statements after the `if` statement in the same block, up to a label that a `goto` names.

A use that only such a node reaches is `guarded`, in the scanned packages as in a dependency. It doesn't fail, and reports count it by module and guard. That's the usual fix for a feature that can't use approved cryptography: return an error when `fips140.Enabled()` is true. A scanned use in code nothing reaches isn't guarded, since no entry point reaches the guard, so it still counts. The node is named for the guard's position, such as `example.com/dep.fips140.Enabled@dep.go:11:5`, and a guarded use's `caller` can be that name.

Only `if` statements are folded. A `switch` on `fips140.Enabled()`, a guard value returned from a function, and a package-level variable set from it aren't. A function literal in a package-level variable's initializer has guards of its own. A store into a package variable in skipped code counts where it's made.

## Unproven uses

A dependency's use is `unproven` when fipsy can't show that no entry point reaches it. It fails the scan as a reachable use does. These make code unproven, and with it everything that code reaches that no entry point reaches:

- a function or variable named in a `//go:linkname` or `//go:linknamestd` directive, in either direction: the local name, and the symbol it names, which the local one also refers to. The compiler accepts both directives with the same arguments ([noder.go](https://github.com/golang/go/blob/go1.27.5/src/cmd/compile/internal/noder/noder.go#L281));
- a function named in a cgo `//export` directive;
- a use whose owner fipsy has no summary of. That happens, for example, when `//line` directives give references in two owners one position, in one package or two.

An unproven use's path starts at the code fipsy can't follow, with the edge `entry point`, as a path from an entry point does. Its `reach`, `unproven`, tells them apart, and text and SARIF reports label the step as code fipsy can't follow. A use with no summary has no path.

## Implementations

The rules don't run on a package that a rule classifies as outside the module in full, such as `github.com/ProtonMail/go-crypto/...`, `github.com/cloudflare/circl/...`, or `golang.org/x/crypto/cast5`. Its internal references would repeat one finding many times. A call into it isn't enough either, because a program can use it through an interface, such as `crypto.Signer`, without naming one of its functions.

Instead, every declared function and function literal of such a package is a candidate use, and so is its initialization when that makes a call, because it runs whenever the program links the package. The report has one use for each Go module, rule, and set of matching [waiver blocks](waivers.md#waiver-blocks). It's the candidate nearest an entry point, chosen in this order:

1. reachable on a path that starts outside the Go module;
2. reachable on a path that starts in the Go module, such as from its own initialization;
3. unproven;
4. guarded;
5. unreachable.

Among candidates in the same place, code other than an initialization wins, then the shortest path, then the name. One rule covers a module such as `github.com/cloudflare/circl`, so it gets one use for each set of blocks. Each package of `golang.org/x/crypto` with its own rule gets its own use. Grouping by waiver blocks keeps a block that covers one package from waiving another package's code.

The use's `function` and `caller` are the candidate's name: a function's full name, a function literal's `path.func@file.go:line:column`, or a package's `path.init`. Its position is the candidate's declaration. A waiver block's `uses` has to name it that way, so a block for an implementation usually gives only `package` ([Waivers: Dependencies](waivers.md#dependencies)).

A package whose rule forwards some functions to the standard library, such as `golang.org/x/crypto/hkdf`, isn't an implementation ([Forwarding in golang.org/x/crypto](#forwarding-in-golangorgxcrypto)).

Types outside these packages that implement `hash.Hash` or the `crypto/cipher` interfaces are [`hash-implementation`](reference/rules.md#hash-implementation) and [`cipher-implementation`](reference/rules.md#cipher-implementation) uses at their methods. They're described in [Uses and classes](uses.md#what-counts-as-a-use).

### Uses through an implementation

A dependency's use that the entry points reach only through an implementation, such as terraform-provider-aws's `golang.org/x/crypto/argon2.IDKey`, which only `github.com/ProtonMail/go-crypto`'s key encryption calls, belongs to the same decision: replacing or guarding the implementation removes it. So it fails with the implementation's use, not on its own, and its `through` names that use.

To find these uses, fipsy searches from the entry points again. The search leaves out the implementation's code: its functions, function literals, initializations, and guarded branches, and the initializations of the packages that only it links. It keeps the implementation's types and variables, since other code can use a value of its type or read its variable, such as a function value, without running its code. A use that this search doesn't reach, or reaches only as `guarded`, is through the implementation. A use with any other path, from an entry point or from code fipsy can't follow, fails on its own. fipsy searches only for an implementation that some failing use's shortest path goes through or starts at.

A use is marked only when:

- it's a dependency's, unwaived, `reachable` or `unproven`, and its class is in `fail_on`;
- the implementation's use is unwaived, `reachable` or `unproven`, and its class is in `fail_on`. So that use fails for every use through it.

A waived implementation's use marks nothing. A waiver block matches some of the implementation's code, which needn't be the code a use is reached through, so waiving it doesn't waive what it reaches: each of those uses fails on its own until a waiver covers it.

An implementation's own use stands for all the code that fipsy could pick for it ([Implementations](#implementations)), so it's through another implementation only when none of that code is reachable without the other. A rule for a path prefix, such as `golang.org/x/crypto/openpgp/`, covers the package at its root as well. When every path to a use goes through two implementations, such as `circl` code that only `ProtonMail/go-crypto` calls, the use is through the outer one, whose own use isn't through another. An implementation whose use is through another marks nothing of its own, so no two uses fail only through each other. When the implementation has several uses, one for each set of waiver blocks, `through` names the first unwaived one that's reachable or unproven.

On terraform-provider-aws, 8 of the 43 uses that failed before are through ProtonMail/go-crypto, so 35 fail. They're argon2, blake2b, cast5, circl's X25519, x/crypto/hkdf's three, and the BLAKE2s that `blake2s`'s initialization registers, which only circl imports. On Terraform core, the first 7 are, and Blowfish is through bcrypt.

## Paths

A dependency's use records a shortest path to its owner when the use is guarded, or when it isn't unreachable and its class is a finding (not `approved` or `unassessed`) or is in `fail_on`. When several kinds of entry point reach a use, the path comes from the one whose state the use takes, and among those the shortest. Uses in the scanned packages have no path unless they're guarded.

Each step names a node and the edge from the step before it:

| Edge | Meaning |
|---|---|
| `entry point` | First step: an entry point, or code fipsy can't follow, such as a function named in a `//go:linkname` directive. An unproven use's path starts at the second. A guarded use's path can start at either. |
| `calls` | The step before calls this function. |
| `refers to` | The step before refers to this function or variable without calling it, such as a function value or a variable read. |
| `uses type` | The step before has an expression of this type. |
| `has method` | This function is a method of the type before. |
| `contains` | The type before contains this type. |
| `may call from assembly` | The function before has no body, and the package's assembly names this symbol. |
| `runs only outside FIPS 140-3 mode` | Code that a folded guard in the step before skips. |
| `holds what it returns` | The variable before holds a result of this function, whose result node it is. |
| `returns` | This is the result node of the function before. Every way of reaching the function, other than a call whose result a store holds, reaches its result too. |

A step's `kind` is `function`, `type`, `variable`, or `branch`, for the code a guard skips. Names are:

- a function's full name, such as `crypto/md5.Sum` or `(*example.com/p.T).M`;
- a function literal's `example.com/p.func@f.go:12:9`;
- a function's result node, its name and `@result`, such as `example.com/p.F@result`, which has the function's position. The step before is the function, with the edge `returns`, unless the result node comes from a variable that `holds what it returns`;
- a package's initialization, `example.com/p.init`;
- a type's or package-level variable's `example.com/p.Name`, and for a type declared in a function, its position after `@`;
- a guarded branch's `example.com/p.fips140.Enabled@f.go:11:5`.

A step has a `file`, `line`, and `column` where its function, function literal, package-level variable, or guarded branch is declared, without `//line` adjustments. The file is named as a use's is: relative to the scanned directory for the owner's code, or within its Go module as `path@version/file`. Types, package initializations, and standard library functions have no position.

Text reports write a path as `example.com/app.main → example.com/dep.Make → (uses type) example.com/dep.T → (has method) (example.com/dep.T).Hash`, with the edge before each step that isn't a call. [Reports](reports.md) shows where each format puts paths.

## Features

A finding's `feature` says which part of the program brings it in, so a plan can weigh a feature against what it costs in FIPS 140-3 mode. It's set for every use whose class is a finding or that `fail_on` names, when fipsy can tell:

- **A use in the scanned packages** is its own feature: its package and `caller`.
- **A dependency's use with a path** takes the path's last step in the [owner's code](waivers.md#the-owners-code): where the owner's code hands off to the dependency. For terraform-provider-aws's OpenPGP findings that's `internal/vault/helper/pgpkeys`, and for Terraform core's Alibaba Cloud SDK findings it's `internal/backend/remote-state/oss`.
- **A path with no step in the owner's code**, such as one from a dependency's initialization, takes its first step, with `dependency` set. golang.org/x/crypto/ssh's algorithm tables are an example: linking ssh reaches them.
- **A dependency's use with no path**, unreachable or unproven with no summary, has none.

Text and Markdown reports count the failing uses by the feature's package, most first. A step's package is the longest import path in the build that its name starts with.

## Which dependency uses fail

A dependency's use fails `fipsy scan` when all of these hold:

- no waiver applies to it;
- its class is in [`fail_on`](uses.md#fail_on);
- its reach state is `reachable` or `unproven`;
- the entry points don't reach it only through an implementation whose use fails ([Uses through an implementation](#uses-through-an-implementation)).

A `guarded` or `unreachable` use never fails, and reports count both by module. A use in the scanned packages fails on the first two conditions alone, unless it's guarded. [Commands: Exit codes](commands.md#exit-codes) lists everything else that fails a scan.
