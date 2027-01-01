# Uses and classes

A use is one reference in Go source to a cryptography function. fipsy gives each use a class and the rule that decided it. `fipsy scan` lists every use in the scanned packages and in the dependencies, and `fipsy-vet` reports uses as diagnostics. A use that is a reference in source has [`referenced` evidence](evidence.md#kinds). A dependency's implementation use has none of its own ([Evidence](evidence.md#kinds)).

## What counts as a use

A reference is a call, or a function value such as `f := hmac.New`. Its position is the function's name. Its `function` is the full name, such as `crypto/md5.Sum` or `(*crypto/sha3.SHA3).Write`, which [waiver blocks](waivers.md#waiver-blocks) match. A reference to a generic function is a use of its generic declaration.

These references are uses:

- Any reference to a function or method of `crypto`, a package below it, or a package of `golang.org/x/crypto`. fipsy inventories these packages, so a reference that no rule flags is still a use, of class `unassessed` unless it's [approved](#approved-services).
- Any reference to a function of a third-party package that a rule covers, such as [`github.com/ProtonMail/go-crypto`](reference/rules.md#protonmail-go-crypto) and [`github.com/cloudflare/circl`](reference/rules.md#circl). In a dependency, fipsy treats such a package as an [implementation](reachability.md#implementations) instead of analyzing it.
- Calls through an interface, only when a rule flags the call or its arguments, or when it's an approved service whose checks traced the value that chose the algorithm. Otherwise the call that made the value chose the algorithm, and that call is the use.
  - `Encrypt` or `Decrypt` on a `cipher.Block` is ECB: [`ecb`](reference/rules.md#ecb) on a block from `crypto/aes.NewCipher`, and [`block-unknown`](reference/rules.md#block-unknown) on one fipsy can't trace. This includes an interface the program declares with an `Encrypt` or `Decrypt` method that takes `(dst, src []byte)` and returns nothing.
  - `(crypto/ecdh.Curve).GenerateKey` is approved on a curve traced to `ecdh.P256`, `P384`, or `P521` with randomness from the module's DRBG. On a curve fipsy can't trace, it isn't a use.
- `(crypto.Hash).New`, as a use on its receiver. A `crypto` constant for SHA-2 or SHA-3 can be approved ([`hash-new-5581`](reference/approved-services.md#hash-new-5581)). Another constant gets its algorithm's rule, such as [`md5`](reference/rules.md#md5) for `crypto.MD5`. A receiver that isn't a constant, and the method expression `crypto.Hash.New`, get [`hash-unknown`](reference/rules.md#hash-unknown). A SHA-3 constant gets [`hash-registered`](reference/rules.md#hash-registered) when `golang.org/x/crypto/sha3` before v0.44.0 may be in the build.
- `crypto.RegisterHash`, which gets [`register-hash`](reference/rules.md#register-hash), because it replaces what `(crypto.Hash).New` returns in the whole program.
- Types that implement `hash.Hash`, `cipher.Block`, `cipher.Stream`, `cipher.BlockMode`, or `cipher.AEAD`, through `*T` if not `T`. They get [`hash-implementation`](reference/rules.md#hash-implementation) or [`cipher-implementation`](reference/rules.md#cipher-implementation), both `unknown`. The use is the first method that computes and that the type declares itself, rather than gets from an embedded field: `Sum`; `Encrypt`, then `Decrypt`; `XORKeyStream`; `CryptBlocks`; or `Seal`, then `Open`. A wrapper whose computing methods are all promoted has no use of its own. A generic type only needs a method of each name. Types in the standard library, and in packages a rule already covers, aren't checked. The rules exempt some types that aren't cryptography, such as the checksums `github.com/cespare/xxhash/v2.Digest` and `github.com/ulikunitz/xz.crc32Hash`, and some that only wrap a use fipsy classifies where it's made, such as `golang.org/x/crypto/ssh.truncatingMAC`. The reference lists each exemption with a cited reason.

These references aren't uses, unless a rule covers the function:

- A `golang.org/x/crypto` package's references to its own functions, such as `ssh` calling `ssh.Marshal` or `cryptobyte` calling its own methods. They're the package's helpers, and the use is the reference into the package. A reference to another package, such as `ssh` calling `crypto/hmac.New` or a `cryptobyte` method, is still a use.
- `crypto/fips140.Enabled`, `Enforced`, and `Version`, which report the mode and compute nothing. A guard on `Enabled` is folded as [FIPS 140-3 mode guards](reachability.md#fips-140-3-mode-guards) says. `WithoutEnforcement` is a use.

`fipsy scan`'s scope counts the references it leaves out for each reason. A `//fipsy:waive` comment or a waiver block for one of them has no use to match.

One reference can be several uses, one for each rule that flags it, such as `hmac.New` with a short key and a hash that isn't SHA-2 or SHA-3.

A use in the scanned packages counts whether or not the program reaches it, unless it's `guarded`: only code a [`crypto/fips140.Enabled()` guard](reachability.md#fips-140-3-mode-guards) skips reaches it. A dependency's use gets a [reach state](evidence.md#reach-states), and can fail the scan only when it's `reachable` or `unproven`. A dependency's `//fipsy:waive` comments don't apply ([waivers](waivers.md#dependencies)).

Test files aren't scanned unless `include_tests` or `--include-tests` is set ([configuration](configuration.md#policy)). fipsy tells a test file by its own name, ending in `_test.go`, not by a name a `//line` directive gives it. A dependency's test files are never scanned.

## Classes

| Class | Meaning | Finding | In the default `fail_on` |
|---|---|---|---|
| `not-allowed` | Module algorithm used in a way the Security Policy forbids, such as AES-GCM encryption with caller-chosen nonces. | Yes | Yes |
| `outside-module` | Cryptography the module doesn't provide, such as MD5 or a third-party cipher. | Yes | Yes |
| `unknown` | Some value that decides the class isn't known statically. The use's `argument` names it. | Yes | Yes |
| `unassessed` | No rule flags the use, and fipsy has no basis to call it approved. It lists what fipsy didn't judge. | No | No |
| `approved` | Approved service of the target's module, with every deciding argument known and allowed. | No | Can't be |

A finding is a use whose class is `not-allowed`, `outside-module`, or `unknown`. Reports list findings by position, and count `approved` and `unassessed` uses by function unless `fail_on` includes `unassessed`. A waived use keeps its class. Each rule's class, reason, and source is in the [rules reference](reference/rules.md).

## fail_on

`fail_on` lists the classes of use that fail a scan. It's set by `policy.fail_on` in `fipsy.hcl` or by `--fail-on`, a comma-separated list that replaces the file's.

- The default is `not-allowed`, `outside-module`, and `unknown`.
- Each class must be one of `not-allowed`, `outside-module`, `unknown`, and `unassessed`, listed once. `approved` isn't allowed. Any other value is an error, and `fipsy scan` exits 2.
- `fail_on = []`, or `--fail-on ""`, fails on no class of use.

An unwaived use fails the scan when its class is in `fail_on`, unless it's `guarded`, or a dependency's use that is `unreachable`. Two things fail a scan whatever `fail_on` says:

- build checks at level `fail` ([build checks](evidence.md#build-checks));
- any [waiver problem](waivers.md#waiver-problems).

`fipsy-vet` reports a diagnostic for each unwaived use whose class is in `fail_on`, and for each waiver problem.

## Argument checks

Some rules depend on argument values: a key, salt, or output length, an iteration count, a hash, a curve, a random source, or a set of options. fipsy resolves an argument from the source of the function that holds the use, without running it. Each rule's checks and thresholds are in the reference, such as [`hmac-5581`](reference/approved-services.md#hmac-5581), and `fipsy explain <rule>` prints them.

fipsy resolves:

- constants, such as `crypto.SHA256`, `2048`, or a named constant from any package;
- local variables assigned exactly once, by `=`, `:=`, or `var x = v`, that are never incremented or decremented, never a `range` key or value, and never have their address taken, by `&` or by calling a pointer method on them. Parameters, results, and type switch variables don't count. In `a, err := f()`, only `a` gets the call;
- byte lengths that fipsy can compute: an array type, `make([]byte, n)` with `n` resolved, the conversion of a constant string to `[]byte`, a slice literal without keys, a conversion between slice types with the same element type, a slice expression with resolved bounds, and `nil`, whose length is 0;
- `len(x)` of a value whose length fipsy can compute;
- hash constructors: a function such as `sha256.New`, a method value such as `crypto.SHA256.New`, a function literal whose only statement returns a call of one, or a local variable that holds one;
- options as a composite literal, such as `&rsa.PSSOptions{SaltLength: 32}`, or a local variable assigned one once and read only by the call.

fipsy follows a value through at most eight steps, such as local variables, slices, and `len` calls.

fipsy doesn't resolve:

- package-level variables, even one initialized to a constant length;
- struct fields;
- function parameters;
- function results, other than `make`, `len`, conversions, and the hash constructors and key generations on this page;
- arguments of a function value, such as `f := hmac.New`, whose argument is shown as `arguments: function value`;
- local variables assigned more than once, even to the same value.

A check either reports or only decides approval, and the reference says which for each: its Unresolved column names a rule or says `unassessed`. For a check that reports, a value fipsy can't resolve makes the use the rule's unknown rule, such as [`hmac-unknown`](reference/rules.md#hmac-unknown), with the unresolved expressions in the use's `argument`. For a check that only decides approval, such as the output length of `sha3.SumSHAKE128`, an unresolved value leaves the use `unassessed`, which doesn't fail by default. When a resolved value breaks a rule, the use gets that rule instead, such as [`hmac-key`](reference/rules.md#hmac-key), and no unknown rule. A use with any unresolved deciding argument is never approved. An approval can need a minimum that no rule enforces for the module: below it the use is `unassessed`, not a finding, as for PBKDF2 with modules v1.0.0 and v1.0.1 ([`pbkdf2-5247`](reference/approved-services.md#pbkdf2-5247)).

### Argument traces

A call whose arguments a check read has a `traces` list in the JSON report: one trace for each argument, and for a method, its receiver. An argument is named as its check names it in the use's `argument`, such as `hash` or `key length`, for HMAC, HKDF, and PBKDF2, and otherwise by the function's parameter. A trace shows where the value came from, so a reviewer can check an `approved` or `unknown` result without repeating fipsy's work:

- the argument at the call, such as `key`;
- the value assigned to each local variable fipsy followed, by the rules above, such as `make([]byte, 10)` at `main.go:12`. For an RSA, ECDSA, or ECDH key, a trace also follows `&`, `*`, type assertions, the `PublicKey` field, and `Public()`, as the [key checks](#keys-and-digests) do, and for an ECDSA digest, a whole slice such as `sum[:]` and `h.Sum(nil)` to the hash;
- why fipsy stopped, when it did: a parameter, a field, an element of a slice, array, or map, a package-level variable of the package, a named result, a type switch or `range` variable, a variable assigned more than once, changed by `++`, `--`, or an assignment operator, or whose address is taken, a later result of a call with several results, a variable declared without a value, a key, digest, or hash variable that a use could change, as the key and digest checks require, or eight steps already followed.

The last step is the value's origin unless the trace stopped. An origin can be a constant, a literal, another package's variable, such as `crypto/rand.Reader`, or a call, such as `rsa.GenerateKey(rand.Reader, 3072)`. Whether fipsy resolved the value is the use's class and `argument`, not the trace. fipsy reads the receiver of `(crypto.Hash).New` only as a constant at the call, so that trace stops at a variable. A trace follows the argument's own variables, not those inside its origin, such as the `n` in `make([]byte, n)`.

The text report shows every trace of a listed use that has an `argument`, so the deciding one is there, and for another listed use, each trace that goes past the call or stops. The Markdown report has them all under Argument traces, by class.

## Keys and digests

RSA and ECDSA signatures, RSA encryption, and ECDH shared secrets depend on where the key came from. fipsy traces a key through local variables, `&`, `*`, type assertions, the `PublicKey` field, and the private key's `Public` method, to a call of `crypto/rsa.GenerateKey`, `crypto/rsa.GenerateMultiPrimeKey`, `crypto/ecdsa.GenerateKey`, or `(crypto/ecdh.Curve).GenerateKey`.

- An RSA key is approved when its generation has a size CAVP tested and two primes. An ECDSA key is approved when its generation's curve is one fipsy traces.
- To sign, an RSA or ECDSA key's generation also needs randomness from the module's DRBG, as the generation's own use does, because Table 8 of Security Policy 5581 doesn't allow a signature with a key a non-approved DRBG made. A signature with a key from a generation with any other random source is `unassessed`, and the generation's own use reports the random source. Verification reads only the public key, so it doesn't check the random source.
- An ECDH key is approved when its generation's curve is traced and its randomness comes from the module's DRBG.
- An RSA key from anywhere else, such as `x509.ParsePKCS1PrivateKey`, has a size fipsy can't see, so the use gets [`rsa-unknown`](reference/rules.md#rsa-unknown). Its argument names the function that returned the key when fipsy can follow the key that far. An ECDSA or ECDH key from anywhere else only keeps the use from being approved.

fipsy follows a local variable that holds a key only when every use of the variable keeps the key as it was made. A use is kept when it:

- passes the key, `&key.PublicKey`, `key.PublicKey`, or `key.Public()` to an RSA encryption or decryption function, a `crypto/x509` encoding function, `x509.CreateCertificate`, `x509.CreateCertificateRequest`, or an RSA or ECDSA signature function;
- calls a method of the key from `crypto/rsa`, `crypto/ecdsa`, `crypto/elliptic`, or `crypto/ecdh`, as a call and not as a method value such as `key.ECDH`;
- returns the key from the function that declares the variable it was first followed to, when that function has no function literal or `go` statement;
- copies the key to `_`, or to another local variable whose uses are kept and that isn't a named result.

Any other use could change the key, such as a write to a field or passing it to another function, so fipsy stops tracing there.

ECDSA signs and verifies a digest without naming its hash, so an approved ECDSA signature needs a digest fipsy traces to SHA-2 or SHA-3 in the module:

- `sum[:]`, where `sum` is the array from a function such as `sha256.Sum256`;
- `h.Sum(nil)` on a hash from a SHA-2 or SHA-3 constructor, called directly or held in a local variable that is used only to call `Write`, `WriteByte`, `WriteString`, `Sum`, `Reset`, `Size`, or `BlockSize`. `h.Sum(b)` with any other `b` appends the digest to `b`, so it doesn't count;
- local variables holding one of these, whose every use passes it, or for an array all of it sliced, to an RSA or ECDSA signature function.

### Symmetric keys, secrets, and salts

An AES key, an HMAC key, an HKDF secret or pseudorandom key, and a PBKDF2 salt need random bits from an approved RBG. [SP 800-133 Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-133r2.pdf) §4 requires it for a key made from random bits, and [SP 800-132](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-132.pdf) §5.1 for at least part of a PBKDF2 salt. fipsy follows the argument as the [length checks](#argument-checks) do, through local variables, slices, and conversions between slice types, which share its memory, and checks two origins:

- [`key-math-rand`](reference/rules.md#key-math-rand), `not-allowed`: `math/rand` or `math/rand/v2` writes into one of those variables, or into a slice of the same memory that a local variable assigned once holds. An array assigned to another variable is a copy, so a write to the copy doesn't count. A write is `math/rand.Read`, `Read` on a `*rand.Rand` or `*rand.ChaCha8`, as a method or a method expression, `io.ReadFull`, `io.ReadAtLeast`, or `Read` on an interface, such as `io.Reader`, that holds one, or an assignment to an element whose value calls a function of those packages, such as `key[i] = byte(rand.IntN(256))`. fipsy doesn't compare slice bounds or order writes: a write to any part of the memory counts, even a part the key doesn't use, and so does a write after the use, since in a loop it can come first. So a PBKDF2 salt with a `math/rand` part is reported even when another part of at least 16 bytes is from `crypto/rand`, which SP 800-132 allows. Waive such a use as `accepted-risk`, with a reason that says which 16 or more bytes come from `crypto/rand`.
- [`key-constant`](reference/rules.md#key-constant), `unknown`: the value is the conversion of a constant string, or a slice or array literal of constants, keyed or not, such as `[16]byte{}`, and nothing but `len`, `cap`, these key arguments, and copies of an array uses the variables that hold it. fipsy can't tell how a constant was made. The use's `argument` names a variable that holds the constant, or says `a constant` for a literal at the call, so the report doesn't repeat it. The argument's [trace](#argument-traces) still shows each expression it followed. A test vector in a known-answer test can be waived as `non-security`.

The use that takes the value reports it: `hmac.New`, `hkdf.Key`, `hkdf.Extract`, `hkdf.Expand`, `pbkdf2.Key`, the `golang.org/x/crypto` functions that forward to them, and `aes.NewCipher`. `aes.NewCipher` makes a key schedule, not a service, so it stays `unassessed` otherwise, but an AES mode over its block isn't approved when its key gets either rule. Any other key, such as a parameter, a field, one from `crypto/rand.Read`, or a constant that a call could overwrite, is as before: fipsy doesn't check where it comes from, and the certificate gives no assurance for keys loaded from outside the module. A zero-filled key from `make` isn't a constant to fipsy.

## Program-wide state

Some approvals depend on state that any code in the program can change. `fipsy scan` approves those uses only with evidence about every program that links the use's package. A program is a main package that the patterns match, or, with tests included, a test binary. A package that no scanned program links, such as a library's exported API, has no such evidence.

- **crypto/rand.Reader.** Go reads a caller's random source in some services, and `crypto/rand.Reader` is the module's DRBG only while nothing replaces it. A program keeps it when no package it links outside the standard library assigns to it, takes its address, or names it in a `//go:linkname` or `//go:linknamestd` directive, an assembly file, or a header that one includes, and the program doesn't link `plugin`. A package with a `.syso` object, or an assembly header fipsy can't find, counts as replacing it.
- **The hash registry.** `(crypto.Hash).New` returns the implementation [`crypto.RegisterHash`](https://github.com/golang/go/blob/go1.27.5/src/crypto/crypto.go) registered last. A program keeps the standard library's SHA-2 or SHA-3 for a hash when no package it links outside the standard library calls `RegisterHash` for it, refers to `RegisterHash` any other way, such as a call whose hash fipsy can't name or a function value, or names a symbol of package `crypto` in a `//go:linkname` or `//go:linknamestd` directive, an assembly file, or a header that one includes, and the program doesn't link `plugin`. A `.syso` object, or an assembly header fipsy can't find, counts as registering every hash. The use's package must also import, directly or not, the standard library package that registers the hash, such as `crypto/sha256`, so it registers first.
- **cryptocustomrand.** With [`cryptocustomrand=1`](https://go.dev/doc/godebug#go-126) in `DefaultGODEBUG`, crypto APIs read the caller's random source instead of ignoring it. fipsy records, for each package, whether any program that links it has the setting. A package that no program links could be in either kind of program. There, a source other than `crypto/rand.Reader`, passed where Go reads it only with `cryptocustomrand=1`, is [`rand-unknown`](reference/rules.md#rand-unknown).
- **testing/cryptotest.** Its `SetGlobalRandom` replaces the DRBG's output for the rest of a test. A service whose output comes from the DRBG isn't approved in a package that a test binary links when that binary also links `testing/cryptotest`. These services are key generation, ECDSA and hedged ML-DSA signatures, ML-KEM encapsulation, and `cipher.NewGCMWithRandomNonce`. This doesn't apply with modules v1.0.0 and v1.0.1, where `SetGlobalRandom` [panics](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/rand/rand_fips140v1.0.go).
- **Build flags.** With `-overlay`, `-asmflags`, `-toolexec`, or `-linkshared`, the go command builds more than the files on disk show. With `-buildmode=plugin` or `-buildmode=shared`, the main package isn't the whole program. With any of these, from the flags or `go env GOFLAGS`, no program counts as keeping `crypto/rand.Reader` or any hash.
- **The exported API.** When the exported API is an entry point, an importer can set `cryptocustomrand=1`, replace `crypto/rand.Reader`, or register a hash in a program of its own. So in a package the API links, a use that these settings decide is classified twice: with the scanned programs' settings, and with only the fact that some program sets `cryptocustomrand=1`. When the two differ, the use's [reach](reachability.md) decides. A use that only main packages or tests reach, reachably or guarded, gets the programs' result. Any other gets the second one: a use the API reaches, and a use that nothing reaches or that only code fipsy can't follow may call, because nothing shows which programs run it. This holds for the scanned packages' uses too, by what reaches the function they're in.

`fipsy-vet` sees one package at a time and no programs, so it has none of these facts. It never approves a service whose approval depends on `crypto/rand.Reader`, `cryptocustomrand`, or the hash registry, such as RSA, ECDSA, Ed25519, and ECDH key generation, RSA and ECDSA signing, RSA-PSS, and `(crypto.Hash).New`. Services that read the module's DRBG directly, such as ML-DSA key generation and signing, can still be approved. A random source other than `crypto/rand.Reader` is `rand-unknown` where Go reads it only with `cryptocustomrand=1`, and `rand-custom` where Go always reads it, as in `rsa.SignPSS`. A package counts as linked with `testing/cryptotest` when it imports it, directly or not. fipsy-vet doesn't see the build's packages either, only the modules that go.mod requires. So `(crypto.Hash).New` on a SHA-3 constant gets [`hash-registered`](reference/rules.md#hash-registered) when the build requires `golang.org/x/crypto` before v0.44.0, even when nothing in the build imports `golang.org/x/crypto/sha3`. For a package in the main module, it doesn't when the build requires neither `golang.org/x/crypto` nor another module that could provide `golang.org/x/crypto/sha3`, unless fipsy-vet runs in a workspace, which can select dependency versions that need modules no go.mod lists, or with `GO111MODULE=off`, or a main module's go.mod is before go 1.17, which needn't list every module in the build. A dependency's go.mod lists only its own build's modules, which the main module's build can change. Each service's conditions are listed under it in the [approved services reference](reference/approved-services.md).

C code and code that a plugin loads aren't read ([limits](limits.md)).

## Approved services

`approved` needs a positive basis. A use is approved only when all of these hold:

- fipsy knows the target's module ([unknown module](#unknown-module));
- its function is in an approved-service rule for that module, which cites the algorithm in the Security Policy's Table 6, Approved Algorithms, and the service in its Approved Services table;
- no other rule flags the reference;
- every argument check that covers the function resolved its value and found it allowed ([argument checks](#argument-checks)), so a function with checks is never approved as a function value;
- any [program-wide state](#program-wide-state) the service depends on is known and kept;
- for a call through an interface, the checks traced the value that chose the algorithm;
- for a `golang.org/x/crypto` function, the version in the build forwards it to the standard library.

Anything else is `unassessed`, or a finding when a rule reports it. fipsy never approves a use by default.

Each module version has its own rules, with the certificate in the rule ID:

- Rules ending in `-5581` cover module v1.26.0, citing [Security Policy 5581](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) Table 6 and Table 14.
- Rules ending in `-5247` cover modules v1.0.0 and v1.0.1 together, which share [Security Policy 5247](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5247.pdf), citing its Table 6 and Table 12.

The two sets differ where the Security Policies do. ML-DSA is approved only with v1.26.0, and with v1.0.0 or v1.0.1 it's [`mldsa-unavailable`](reference/rules.md#mldsa-unavailable). 5247 has no ML-KEM row among its approved services, so [`mlkem-5247`](reference/approved-services.md#mlkem-5247) cites Table 6 and §2.10. The [approved services reference](reference/approved-services.md) lists each service's functions, argument checks, and the conditions that keep it from being approved, for [v1.26.0](reference/approved-services.md#module-v1260-cmvp-5581) and for [v1.0.0 and v1.0.1](reference/approved-services.md#modules-v100-and-v101-cmvp-5247). `fipsy rules --module <version>` lists the rules for one version.

The Security Policies also set requirements on the application that static analysis can't check. `fipsy scan` adds a note to its report when a scanned package imports one of these packages directly, and the target's module is one the Security Policy covers or isn't known. fipsy doesn't check any of them:

| Imported package | Requirement |
|---|---|
| `crypto/mlkem`, `crypto/hpke` | Security Policy 5581 (v1.26.0) §2.7: choose a parameter set strong enough for the use (SP 800-227 RM2), confirm that the other party owns a static ML-KEM encapsulation key obtained from it (RM3), use an ephemeral key pair for one key establishment only and destroy it after use (RS6), and protect the channel's integrity (RM5). Security Policy 5247 (v1.0.0 and v1.0.1) has no such requirements, so there's no note with those modules. |
| `crypto/pbkdf2`, `golang.org/x/crypto/pbkdf2` | Security Policies 5581 and 5247 §2.7: use keys derived from passwords only in storage applications (IG D.N). The password's length and character set are left to the application. |
| `crypto/mldsa` | Security Policy 5581 (v1.26.0) §2.7: an external μ (`crypto.MLDSAMu`) must come from a module whose SHAKE256 is CAVP certified, such as `crypto/sha3` in the Go Cryptographic Module. |

The notes don't come from imports in dependencies, and `fipsy-vet` and `fipsy binary` don't print them. Other unchecked requirements are in the approved services' descriptions:

- AES-GCM with random nonces allows no more than 2³² encryptions with one key (§2.7, [`aes-5581`](reference/approved-services.md#aes-5581)).
- Deriving keys from an ECDH shared secret is left to the application (§2.10, [`ecdh-5581`](reference/approved-services.md#ecdh-5581)).
- fipsy checks only two origins of an AES key, an HMAC key, an HKDF secret, or a PBKDF2 salt, `math/rand` and constants ([symmetric keys](#symmetric-keys-secrets-and-salts)), and the certificate gives no assurance for keys loaded from outside the module.
- fipsy doesn't check where an ML-KEM, Ed25519, or ML-DSA key comes from, and the certificate gives no assurance for keys loaded from outside the module ([`mlkem-5581`](reference/approved-services.md#mlkem-5581), [`ed25519-sig-5581`](reference/approved-services.md#ed25519-sig-5581), [`mldsa-sig-5581`](reference/approved-services.md#mldsa-sig-5581)).

## TLS and X.509

A use of `crypto/tls` is [`tls`](reference/rules.md#tls), class `unassessed`, never `approved`. crypto/tls isn't part of the module, and TLS isn't one of its approved services. Both Security Policies say so in §2.11, Industry Protocols: the module provides approved algorithms for TLS 1.2 and 1.3, and "No parts of the SSH or TLS protocol, other than the approved cryptographic algorithms and the KDFs, have been tested by the CAVP and CMVP." What the module provides for TLS:

- the KDFs in Table 6: TLS v1.2 KDF RFC7627 with SHA2-256, SHA2-384, or SHA2-512, and TLS v1.3 KDF with HMAC SHA2-256 or SHA2-384;
- AES-GCM's TLS 1.2 and TLS 1.3 nonce constructions (§2.7);
- the key agreement, signature, and hash services that the handshake calls.

In FIPS 140-3 mode, crypto/tls filters the versions, cipher suites, key exchanges, and signature algorithms it negotiates, whatever the `tls.Config` lists ([defaults_fips140.go](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults_fips140.go)):

- TLS 1.2 and 1.3 only, with Extended Master Secret required in TLS 1.2, which is the RFC 7627 KDF in Table 6. `fips140ems=0` in GODEBUG turns that requirement off while FIPS 140-3 mode stays on. The [`tls-ems-off`](reference/rules.md#tls-ems-off) build check fails when DefaultGODEBUG has it;
- AES-GCM cipher suites, and two AES-CBC with HMAC-SHA256 suites in TLS 1.2;
- the P-256, P-384, and P-521 curves, ML-KEM-1024, and the hybrids SecP256r1MLKEM768, SecP384r1MLKEM1024, and X25519MLKEM768. X25519MLKEM768 combines the module's ML-KEM with X25519, which neither Security Policy lists;
- RSA-PSS and PKCS #1 v1.5 signatures with SHA-256, SHA-384, or SHA-512, ECDSA with SHA-256, SHA-384, or SHA-512, which TLS 1.3 ties to the curve and TLS 1.2 doesn't, Ed25519, and ML-DSA, and, in a peer's chain that crypto/tls verifies, certificates with an RSA key of at least 2048 bits, a P-256, P-384, or P-521 ECDSA key, or an Ed25519 or ML-DSA key.

The filter doesn't cover everything a `tls.Config` can do. Encrypted Client Hello's HPKE isn't filtered, so it can use X25519 and ChaCha20-Poly1305. The program's own certificate keys aren't checked, and a peer's chain isn't checked when crypto/tls doesn't verify it. [Limits](limits.md#checks-fipsy-doesnt-have) lists these settings. Outside FIPS 140-3 mode, crypto/tls can negotiate anything it implements. So for TLS the evidence is the [build checks](evidence.md#build-checks): they show whether every program runs in FIPS 140-3 mode by default, from its DefaultGODEBUG, and whether it keeps Extended Master Secret. A `GODEBUG` in the program's environment can override that, with `fips140=off` or `fips140ems=0`, and `os.Setenv` can set `fips140ems=0`. fipsy can't see either, so a deployment needs its own check. A `tls` use fails a scan only when `fail_on` includes `unassessed`.

fipsy doesn't establish which algorithms or implementations `crypto/x509` runs inside its functions. Parsing can compute, as when `ParsePKCS8PrivateKey` derives an Ed25519 key from its seed. Signature checks use the algorithm the certificate or caller names, and `(*x509.Certificate).CheckSignature` accepts SHA-1. `CreateCertificate` signs with the caller's `crypto.Signer`, which can be outside the module. On darwin, ios, and windows, `(*x509.Certificate).Verify` with nil or system roots has the operating system check the chain's signatures, outside the module, and crypto/tls verifies chains that way when `RootCAs` or `ClientCAs` is nil. So X.509 uses are `unassessed`, except [`pem-encryption`](reference/rules.md#pem-encryption): `DecryptPEMBlock` and `EncryptPEMBlock` derive their key with MD5 and can encrypt with DES or 3DES ([pem_decrypt.go](https://github.com/golang/go/blob/go1.27.5/src/crypto/x509/pem_decrypt.go)), so they're `outside-module`. fipsy doesn't analyze the standard library's own calls, so this rule is what reports that MD5.

## Unknown module

fipsy doesn't know the target's module when:

- for `fipsy scan`, `GOFIPS140` is unset, `off`, `latest`, or a version fipsy doesn't know. `policy.module` doesn't choose the module for `fipsy scan`: it only adds the [`module-required`](reference/rules.md#module-required) build check;
- for `fipsy-vet`, `target.gofips140` in `fipsy.hcl` doesn't select a known module and `policy.module` isn't set ([fipsy-vet](commands.md#fipsy-vet)).

With the module unknown:

- Nothing is approved. Each approved-service rule gives way to `unassessed`.
- Each rule whose class depends on the module gives way to its unknown rule: [`mldsa-unavailable`](reference/rules.md#mldsa-unavailable) becomes [`mldsa-module-unknown`](reference/rules.md#mldsa-module-unknown), and [`hpke-gcm-nonce`](reference/rules.md#hpke-gcm-nonce) becomes [`hpke-gcm-module-unknown`](reference/rules.md#hpke-gcm-module-unknown).
- Every other rule applies, including those that cover only some module versions, such as [`pbkdf2-iterations`](reference/rules.md#pbkdf2-iterations).
- Report criteria are for an unknown module, and leave out the build checks that cite the module's Security Policy ([build checks](evidence.md#build-checks)).
