# Limits

fipsy reports evidence, never a certification, validation, or proof that a program runs in FIPS 140-3 mode. This page collects the limits that the other pages state in place. Each report also lists the limits that apply to it in its scope.

## Build settings

- Build settings show only the default mode. A `GODEBUG=fips140=off` in the program's environment turns FIPS 140-3 mode off, and `fips140ems=0` there, or set with `os.Setenv`, lets TLS 1.2 skip Extended Master Secret in FIPS 140-3 mode. `fips140` can't change once the program starts, so `os.Setenv` can't turn the mode off. Build info doesn't show either, and fipsy doesn't look for `os.Setenv`. The build checks see both in DefaultGODEBUG ([`fips-mode-off`](reference/rules.md#fips-mode-off), [`tls-ems-off`](reference/rules.md#tls-ems-off)). See [Build checks](evidence.md#build-checks).
- `fipsy scan` checks one target build: the `GOFIPS140`, `GOOS`, `GOARCH`, and tags it's given, as the local go command builds it (`GOTOOLCHAIN=local`). Files that only other targets build aren't read. A release built with another Go version or environment can differ. See [The go command](commands.md#the-go-command).
- `CGO_ENABLED`, `GOEXPERIMENT`, and the architecture variables such as `GOAMD64` come from the go environment. No flag sets them.
- A scan whose patterns match no main package has no build checks but `module-required`, because the importer builds the program and chooses its settings.

## Platforms

- The [platform](reference/rules.md#platform) build check compares `GOOS` and `GOARCH` with the module's Security Policy Table 2. It doesn't check the operating system version, the processor, or other hardware that the table also lists.
- The check runs only when `GOFIPS140` names a module that fipsy knows.
- Architecture feature levels, such as `GOAMD64=v1`, are recorded in the report and not checked.

## Reachability

- Reachable means a path exists in the source from an entry point. It doesn't mean the program takes the path, which can depend on input or configuration. See [How reachability is decided](reachability.md#how-reachability-is-decided).
- A type's methods count as reachable once any expression has the type, because reflection or a type switch can call them. So a reachable use can be one the program never calls.
- Reflection is covered only by that rule. A call through `unsafe` still needs a reference to the function, so reachability sees it.
- A function or variable named in a `//go:linkname` or `//go:linknamestd`, in either direction, or a cgo `//export` is a root fipsy can't follow. Its uses are unproven, and unproven uses fail like reachable ones. So does a use whose caller fipsy has no summary of. See [Unproven uses](reachability.md#unproven-uses).
- A `crypto/fips140.Enabled()` guard is folded only when every main package, and with tests every test binary, runs in FIPS 140-3 mode by default. It's never folded from the exported API. A runtime `GODEBUG` can still take the skipped branch. See [FIPS 140-3 mode guards](reachability.md#fips-140-3-mode-guards).
- Uses in the scanned packages count whether or not an entry point reaches them. Only dependency uses get a reach state. See [Reach states](evidence.md#reach-states).

## Code fipsy doesn't read

- fipsy doesn't read C code or code that a plugin loads. Either can replace `crypto/rand.Reader` or register a hash without fipsy seeing it. See [Program-wide state](uses.md#program-wide-state).
- A package with a `.syso` object, or an assembly file that includes a header fipsy can't find, counts as replacing `crypto/rand.Reader` and as registering every hash. Services that rely on either aren't approved in a program that links it.
- Assembly is read only for the symbols it names. A function declared without a body refers to every Go symbol the package's `.s` files name.
- With `-overlay`, `-asmflags`, `-toolexec`, or `-linkshared` in the build flags, the go command builds more than the files on disk show. With `-buildmode=plugin` or `shared`, the host program isn't visible. In either case no program counts as keeping `crypto/rand.Reader` or any registered hash.
- A package that fails to load, or whose dependency fails to load, stops `fipsy scan` with exit code 2. fipsy doesn't report on a partial load. `fipsy-vet` exits 1.
- Test files are out of scope unless `include_tests` or `--include-tests` is set. Dependencies' test files are never scanned.

## Uses and values

- A call through an interface is a use only when a rule covers it, such as `Encrypt` on a `cipher.Block`, or when it's an approved service whose value fipsy traced. Other calls through interfaces aren't listed. See [What counts as a use](uses.md#what-counts-as-a-use).
- Argument checks resolve constants, local variables assigned once with `=` or `:=` (followed through at most 8 variables), and the lengths of some byte expressions. They don't resolve package-level variables, struct fields, parameters, function results, or values from other functions. Every argument of a function value, such as `f := hmac.New`, is unresolved. See [Argument checks](uses.md#argument-checks).
- An [argument trace](uses.md#argument-traces) follows an argument's own local variables, as the checks do, but not the values inside its origin, such as the `n` in `make([]byte, n)`, and it doesn't say whether fipsy resolved the value: the use's class and `argument` do.
- A deciding value that fipsy can't resolve is never approved. Where the check reports, the use gets the rule's unknown rule, such as [hmac-unknown](reference/rules.md#hmac-unknown). Where it only decides approval, such as a SHAKE output length, the use is `unassessed` and doesn't fail by default. A key's size, when the key is parsed or loaded at run time, is one such value ([rsa-unknown](reference/rules.md#rsa-unknown)).
- With `GOFIPS140` unset or naming no module fipsy knows, no use is approved, and rules whose class depends on the module are unknown. See [Unknown module](uses.md#unknown-module).

## Application requirements

fipsy doesn't check the requirements a Security Policy puts on the calling application. `fipsy scan` prints some of them as notes when a scanned package imports one of these packages directly, for the modules whose Security Policy has them, or for an unknown module:

| Imports | Requirement left to the application |
|---|---|
| `crypto/mlkem`, `crypto/hpke` | Security Policy 5581 (v1.26.0) §2.7: a parameter set strong enough for the use (SP 800-227 RM2), a static encapsulation key the other party owns (RM3), an ephemeral key pair used for one key establishment and destroyed (RS6), and channel integrity (RM5). |
| `crypto/pbkdf2`, `golang.org/x/crypto/pbkdf2` | Security Policies 5581 and 5247 §2.7: keys from passwords used only in storage applications (IG D.N), and the password's length and character set. |
| `crypto/mldsa` | Security Policy 5581 (v1.26.0) §2.7: an external μ from a module whose SHAKE256 is CAVP certified. |

A dependency's or the standard library's import brings up no note, and `fipsy-vet` and `fipsy binary` print none.

Other requirements are in the approved services' descriptions:

- AES-GCM with random nonces: §2.7 allows at most 2³² encryptions with one key. See [aes-5581](reference/approved-services.md#aes-5581).
- ECDH: §2.10 leaves deriving keys from the shared secret to the application. See [ecdh-5581](reference/approved-services.md#ecdh-5581).
- Key origin: for an AES key, an HMAC key, an HKDF secret, and a PBKDF2 salt, fipsy reports only `math/rand` and constants ([`key-math-rand`](reference/rules.md#key-math-rand), [`key-constant`](reference/rules.md#key-constant)). It doesn't check where an ML-KEM encapsulation or decapsulation key, an Ed25519 key, or an ML-DSA key comes from, and the certificate gives no assurance for keys loaded from outside the module. See [mlkem-5581](reference/approved-services.md#mlkem-5581), [ed25519-sig-5581](reference/approved-services.md#ed25519-sig-5581), and [mldsa-sig-5581](reference/approved-services.md#mldsa-sig-5581).

## Checks fipsy doesn't have

- `tls.Config` isn't inspected, and calls to `crypto/tls` are [`tls`](reference/rules.md#tls), class `unassessed` ([TLS and X.509](uses.md#tls-and-x509)). Some settings still matter, though none is a question about the module's services:
  - `InsecureSkipVerify` and `VerifyPeerCertificate` decide whether the peer is authenticated.
  - `KeyLogWriter` writes the TLS 1.2 master secret, which the Security Policies list as an SSP, and TLS 1.3's handshake and traffic secrets, to its `io.Writer`.
  - `Rand`, when it's set, is what crypto/tls reads for session ticket keys, hello randoms, TLS 1.2 session IDs, CBC record IVs, and RSA-PSS salts, whatever `cryptocustomrand` is. With `cryptocustomrand=1`, it's also the random source of key shares and ECDSA signatures ([program-wide state](uses.md#program-wide-state)). Session ticket keys from it are keys generated outside the module's DRBG.
  - `EncryptedClientHelloConfigList` and `EncryptedClientHelloKeys` turn on Encrypted Client Hello, whose HPKE crypto/tls doesn't filter in FIPS 140-3 mode, so it can use X25519 and ChaCha20-Poly1305.
  - `Certificates`: crypto/tls doesn't check the program's own keys in FIPS 140-3 mode, so a server can sign with an RSA key under 2048 bits, which both Security Policies list as not approved. A certificate's `PrivateKey` is any `crypto.Signer`, which can sign outside the module, such as a key in a hardware or cloud key service. fipsy can't see the size of a key loaded from a file, as `tls.LoadX509KeyPair` loads it.
  - `InsecureSkipVerify` on a client, and `ClientAuth` below `VerifyClientCertIfGiven` on a server, skip verifying the peer's chain, and with it crypto/tls's check of the peer's key in FIPS 140-3 mode.
  - `RootCAs` and `ClientCAs`: on darwin, ios, and windows, when the pool is nil or the system's, the operating system verifies the chain's signatures, outside the module (crypto/x509's `systemVerify`).
- fipsy doesn't check which TLS key exchange a connection negotiates. In FIPS 140-3 mode, crypto/tls allows X25519MLKEM768, whose X25519 part the module doesn't provide.
- `crypto/fips140.WithoutEnforcement` gets no special treatment. It's an `unassessed` use like other functions no rule covers.
- There's no runtime evidence. fipsy never runs the program, under `GODEBUG=fips140=only` or otherwise. The [differential test](testing.md#differential-test) runs fipsy's own test program that way, not yours.

## fipsy binary

- Linked means a function is in the binary, not that it runs. A function behind a runtime condition is still linked.
- A binary doesn't show arguments, such as key sizes or nonces. `fipsy binary` reports no `not-allowed` uses and no approved services.
- `fipsy binary` applies no waivers and computes no reachability.
- Linked functions never change the exit code. Only a failing build check does. See [Exit codes](commands.md#exit-codes).
- C cryptography is recognized only by OpenSSL and BoringSSL symbol prefixes ([c-crypto](reference/rules.md#c-crypto)). C symbols come from dynamic imports and, in a binary that isn't stripped, the symbol table. A stripped binary with statically linked C shows none.
- `crypto/tls` and `crypto/x509` link packages outside the module for protocols that FIPS 140-3 mode rejects, so a binary's list of linked packages includes code the program may never call. `fipsy scan` separates the program's own uses.
- `fipsy binary` doesn't write SARIF.

## fipsy-vet

See [fipsy-vet](commands.md#fipsy-vet).

- `fipsy-vet` analyzes one package at a time, and only the packages the patterns match. It doesn't scan dependencies or compute reachability.
- It has no build checks.
- It doesn't know which programs link a package. So it never knows `cryptocustomrand`, whether `crypto/rand.Reader` is kept, or whether a hash's registration is kept. So services that read a caller's random source or use `(crypto.Hash).New` are never `approved` under `fipsy-vet`, such as RSA, ECDSA, Ed25519, and ECDH key generation, RSA and ECDSA signing, RSA-PSS, and `(crypto.Hash).New` itself. ML-DSA, which reads the module's DRBG directly, can be. A random source other than `crypto/rand.Reader` is `rand-unknown` where Go reads it only with `cryptocustomrand=1`. See [Program-wide state](uses.md#program-wide-state).
- It doesn't report waiver blocks that match no use.
- It doesn't pin the go command's environment. It runs `go env GOROOT` and `go list -m`, and loads packages, with your environment, so it isn't held offline the way `fipsy scan` is.
- Under `go vet`, results are cached by source, tool, and flags. The tool's ID includes `fipsy.hcl` and its waiver files, but not the day or the contents of a `-fipsy.config` file. Pass `-fipsy.date`, and clear the cache after changing a `-fipsy.config` file.
- The x/tools `-test` flag defaults to true, but `_test.go` files are still dropped unless `include_tests` is set.

## Waivers

- A dependency's `//fipsy:waive` comments don't apply. Waiver blocks do. See [Dependencies](waivers.md#dependencies).
- A waiver block matches by exact package and exact full function name. It has no file, line, or wildcard. See [Waiver blocks](waivers.md#waiver-blocks).
- A comment waives every use on its line, whatever the rule.

## Dependency versions

- Whether a `golang.org/x/crypto` function forwards to the standard library depends on the Go module's version. `fipsy scan` and `fipsy binary` take it from the build, and `fipsy-vet` from the nearest `go.mod` and `go.work`. With `GO111MODULE=off`, the go command ignores `go.mod`, so `fipsy-vet` has no versions and counts every `golang.org/x/crypto` package as not forwarding.
- A replacement with the same path and a version counts as that version. A replacement with another path, such as a fork, or with a directory counts as not forwarding, and so does a version that isn't valid semver, or another module in the build whose path is a prefix of the package's, such as a module `golang.org/x/crypto/sha3`. Their uses are `outside-module`.
- A pseudo-version counts by semver order: a commit after a tag but before the forwarding release counts as not forwarding. The versions are in [x-hkdf](reference/rules.md#x-hkdf), [x-pbkdf2](reference/rules.md#x-pbkdf2), [x-sha3](reference/rules.md#x-sha3), and [x-ed25519](reference/rules.md#x-ed25519).

## fipsy run

- `fips140=only` is a best-effort testing mode: Go says it may have false positives or false negatives ([The fips140 GODEBUG option](https://go.dev/doc/security/fips140#the-fips140-godebug-option)). A run says nothing about code its tests don't execute.
- Most of the standard library's rejections are errors, which have no stack. An error matches no use, so it gives no use `observed` evidence. Its candidates, and the run checks, rest on which packages and arguments the message and the uses name.
- Code can swallow an error, so a `reached` use isn't one that passed.
- A panic ends its test binary: that package's later tests don't run, and it writes no coverage.
- A saved stream doesn't record its environment. With `--from`, fipsy assumes `fips140=only` and can't check it.
- Under `fips140=only`, `crypto/tls` refuses settings that aren't approved with errors that have no marker, so fipsy counts those failures but can't attribute them.
- Coverage covers only the packages the tests instrument: dependencies need `-coverpkg`.
- A stack has no column, so two calls of one function on a line are both candidates, and neither gets `observed` evidence.
- fipsy sets the scan's `GOFIPS140` and tags for the command, but can't see build flags in the command's arguments, such as `-tags` or `-overlay`.

## Policy data

- Module versions, certificates, statuses, sunset dates, and platforms ship with fipsy and were last checked on the date in [Modules](reference/modules.md). A later change, such as a certificate moving to historical or a new module, isn't seen until fipsy's data is updated. Reports record the date as `policy_checked` in their `fipsy` field.
- A `GOFIPS140` that names a module fipsy doesn't know fails [gofips140-unknown](reference/rules.md#gofips140-unknown), and no use is approved.
- Rule sources cite Go source at `go1.27.5` and `golang.org/x/crypto` at the tags the rules name. The data records no separate date for when those sources were checked.

## Testing

- The [differential test](testing.md#differential-test) builds against modules v1.26.0 and v1.0.0 only, on the machine that runs it. It doesn't cover module v1.0.1, `unknown` rules, `unassessed` uses, linked-only rules, or rules for `golang.org/x/crypto` and third-party packages.
- Analyzer fixtures for `golang.org/x/crypto` and third-party modules are stubs, so the tests stay offline. See [Fixtures](testing.md#fixtures).
- [Corpus measurements](testing.md#corpus-measurements) are counts from one program at one commit, not a check of correctness.
