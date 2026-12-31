# fipsy design

Status: milestones 1 to 6 are built. This document records the design and why it was chosen. The [reference documentation](../index.md) describes what fipsy does now, and where the two differ, the reference is right. Some parts here are plans that aren't built: `tls.Config` classification, waivers for `fips140.WithoutEnforcement`, and shipped suggestions for known dependency uses. Decisions made since the first draft are under [Decisions](#decisions). [research.md](research.md) has the sources and measurements this design relies on.

## Problem

Since Go 1.24, building against the validated Go Cryptographic Module takes one setting: `GOFIPS140=v1.26.0 go build`. Everything after that is still manual:

1. Confirm the build used a validated module version and runs in FIPS mode. `GOFIPS140=certified` on Go 1.27.5 selects v1.0.0, not the newer certified v1.26.0, and a runtime `GODEBUG=fips140=off` turns FIPS mode off.
2. Find every cryptographic operation, in the program and in its dependencies. terraform-provider-aws has 2,217 non-standard packages from 388 modules.
3. Decide for each one whether it's inside the module, used with allowed parameters, or outside the module.
4. For each use outside the module, decide whether it's a security function. MD5 for an S3 checksum isn't. OpenPGP encryption of an IAM secret is.
5. Record those decisions so the next release doesn't repeat them, and show the evidence to whoever reviews the system.

Today that means gosec on first-party code, a test run under `GODEBUG=fips140=only`, and a spreadsheet. gosec doesn't see dependencies or the module's parameter rules. `only` sees only the paths tests exercise, and it panics on checksums as readily as on passwords.

## Goal

fipsy gathers the evidence for steps 1 to 3, records the decisions from steps 4 and 5, and reports both. A person decides. A good report reads like this (illustrative, not measured yet):

> terraform-provider-aws, linux/amd64 binary built with Go 1.27.5 and `GOFIPS140=v1.26.0-cd900eea` (CMVP #5581, Active, sunset 2031-11-12). `DefaultGODEBUG=fips140=on`. Linux on x86-64 is a vendor-affirmed environment.
>
> Outside the module, not waived: `iam.encryptValue` → `pgpkeys.EncryptShares` → `openpgp.Encrypt` in `github.com/ProtonMail/go-crypto` v1.5.2. Reachable and linked. Used by `aws_iam_access_key`, `aws_iam_user_login_profile`, and `aws_lightsail_key_pair`.
>
> Outside the module, waived as `non-security`: 11 MD5 and SHA-1 call sites in the AWS SDK checksum and SQS packages, `smithy-go`, and `google/uuid`.
>
> Unknown: 2 HMAC call sites whose key length isn't a constant.
>
> No calls to `fips140.WithoutEnforcement`.

Non-goals:

- Certifying or validating anything, or saying a program is compliant.
- Deciding whether a use is a security function. fipsy can show known patterns as suggestions, labeled as inferences.
- Rewriting code. It can name the approved replacement in a finding.
- Other languages. Other Go module backends (OpenSSL-based toolchains) only if a real use needs them.

## How it works

```
 build settings ──┐
 binary symbols ──┤
 call graph ──────┼──> inventory ──> classify ──> waivers ──> report
 only-mode run ───┘     (uses)        (rules)      (decisions)  (JSON, text, SARIF)
```

### Evidence

Each kind answers a different question. A finding lists every kind that supports it.

| Kind | Source | Answers |
|---|---|---|
| `declared` | `debug/buildinfo`, `go.mod` `godebug` lines, `//go:debug` directives | Which module version, FIPS mode default, platform, cgo, `GOEXPERIMENT` |
| `linked` | The binary's symbol table | Is this function in the shipped build for this platform and tag set? |
| `referenced` | A package's syntax and types (the `go/analysis` analyzer) | Does this package's source call this function or use it as a value, or declare a type that implements a cryptography interface? |
| `reachable` | Whole-program SSA call graph | Can `main` reach this call, by which path, with which arguments? |
| `observed` | `go test -json` under `GODEBUG=fips140=only` | Did a run perform a non-approved operation, and where? |
| `waived` | Waiver file or inline comment | Did someone decide about this use, and why? |

`declared` and `linked` come from one artifact and are exact for it. `referenced` is exact for the source but says nothing about whether `main` reaches the reference. `reachable` overapproximates: dynamic dispatch, function values, and reflection add edges that may never run. `observed` underapproximates. The report keeps them apart, so a reader can see that a use is linked and reachable but never observed, for example.

### Inventory

A use is one call site of a cryptographic function, in first-party code or a dependency. It records:

- the function, by its full name (`crypto/md5.Sum`, `(*crypto/rsa.PrivateKey).Sign`);
- the call site, package, and module version;
- the direction: encrypt or decrypt, sign or verify, generate or import;
- each argument that decides a rule, resolved to a constant, a known function (`sha256.New`), or `unknown`;
- the shortest call path from an entry point, with where each function, function literal, package-level variable, and guarded branch on it is declared, with the file named as the use's is: relative to the scanned directory, or within its module as `path@version/file`. A type, a package's initialization, and the standard library have no position;
- the evidence kinds that support it.

Entry points follow the module's structure (#46): `main` for each main package the patterns match, and the exported API for each other matching package that another module can import, or both. Test code is out of scope by default, because compliance is about the product and tests don't ship. `_test.go` files, test-only packages, and `testdata` aren't scanned, and a use reachable only from tests isn't a finding. `include_tests = true` adds them. `run` still uses tests, but only to exercise product code: a non-approved operation counts only when it happens in a non-test frame.

### Classification

| Class | Meaning |
|---|---|
| `approved` | An approved service of the selected module, with every deciding argument known and allowed. |
| `not-allowed` | A module algorithm used in a way the Security Policy forbids, such as GCM with caller nonces or a 1024-bit RSA key. |
| `outside-module` | An algorithm or implementation the module doesn't provide: MD5, SHA-1, DES, RC4, DSA, X25519, ChaCha20-Poly1305, third-party and cgo crypto. |
| `unknown` | A deciding value isn't known statically. The finding names it. |
| `unassessed` | A cryptography use that no rule flags and that fipsy has no basis to classify as approved. It isn't a finding: it lists what fipsy didn't judge. |

Every reference in scanned source to a function or method of `crypto`, a package below it, or a package of `golang.org/x/crypto` is a use with a class, and so is a reference to third-party cryptography that a rule covers. A call through an interface is a use only when a rule flags it, such as `cipher.Block.Encrypt` for ECB, or when it's approved, as below. Otherwise the call that made the value chose the algorithm, and that call is the use. `approved` needs a positive basis: the function is in the approved-services table for the target's module, citing the Security Policy's Approved Algorithms and Approved Services tables, and every argument check that covers it resolved and passed. Where a Security Policy sets no minimum that another one or the algorithm's publication does, such as PBKDF2's iteration count and key length with v1.0.0 (5247), an approval needs that minimum too: below it the use is `unassessed`, not a finding. A use without a basis is `unassessed`, never `approved` by default. The table covers digests, SHAKE and cSHAKE, HMAC, HKDF, PBKDF2, the `x/crypto` functions that forward to them, ML-KEM, AES modes, RSA, ECDSA, Ed25519, and ML-DSA key generation and signatures, and ECDH so far (#38, #40). An AES mode is approved only over a block that fipsy traces to `aes.NewCipher`, and `NewGCM` only when its AEAD only decrypts: a local variable holds it, `Open` uses it, and nothing else can. Key generation is approved only with every deciding argument traced: an RSA modulus of 2,048, 3,072, or 4,096 bits, the sizes CAVP tested, and two primes; an ECDSA curve from `elliptic.P224`, `P256`, `P384`, or `P521`; an ML-DSA parameter set from `mldsa.MLDSA44`, `MLDSA65`, or `MLDSA87`; and randomness from the module's DRBG: a program with cryptocustomrand off, where Go ignores the caller's source, and for Ed25519, which reads it anyway, a nil source, or a `crypto/rand.Reader` that the program keeps. `crypto/rand.Reader` is a package variable any code can replace, so a use that Go gives it is approved only when every program that links the use keeps it: no package in the program outside the standard library assigns to it, takes its address, or names it in a `//go:linkname` or `//go:linknamestd` directive, an assembly file, or a header that one includes, and the program doesn't link `plugin`. fipsy finds these by parsing each package's source before analysis. A `.syso` object or an assembly header fipsy can't find counts as a replacement, and with `-overlay`, `-asmflags`, `-toolexec`, or `-linkshared`, which build more than the files on disk show, or with `-buildmode=plugin` or `shared`, whose host programs fipsy doesn't see, no program counts as keeping it. It doesn't read C code. A service whose output comes from the module's DRBG, such as key generation, ECDSA and hedged ML-DSA signatures, ML-KEM encapsulation, and GCM with random nonces, isn't approved in a package that a test binary linking `testing/cryptotest` links: its `SetGlobalRandom` replaces the DRBG's output with a deterministic stream for the rest of a test. It panics outside a test binary, and with module v1.0.0 or v1.0.1. A signature is approved only with its key traced the same way: an RSA key from an approved key generation, signed or verified with PKCS #1 v1.5 and SHA2-224, SHA2-256, SHA2-384, or SHA2-512, the hashes CAVP tested; an ECDSA key from an approved key generation, with a digest traced to SHA-2 or SHA-3 in the module, since ECDSA doesn't name the digest's hash; pure Ed25519 or Ed25519ph, not Ed25519ctx; and ML-DSA with a message or an external μ. RSA-PSS and deterministic ECDSA hash with `(crypto.Hash).New`, so they also need the registry evidence below for their hash. RSA-PSS is approved with the same keys and hashes as PKCS #1 v1.5, and with a salt as long as the hash, the only length CAVP tested, set by `SaltLength` or `rsa.PSSSaltLengthEqualsHash`. `rsa.PSSSaltLengthAuto`, which nil options mean, isn't approved: with FIPS 140-3 mode off, signing uses the longest salt that fits, and verification accepts any. Go reads a PSS salt from the caller's source whatever cryptocustomrand is, so signing needs a `crypto/rand.Reader` that the program keeps. A deterministic ECDSA signature, `(*ecdsa.PrivateKey).Sign` with a nil source, is approved with an approved key, a traced digest, and options that are the SHA-2 or SHA-3 constant of the hash that made the digest, as Go requires. ECDH key generation is approved on a curve traced to `ecdh.P256`, `P384`, or `P521` with randomness from the module's DRBG, and a shared secret only from a private key made that way: Table 8 doesn't allow a shared secret from a key a non-approved DRBG made, so a key from `NewPrivateKey` isn't. A call through an interface is a use when it's an approved service whose checks traced the value that chose the algorithm, such as `(ecdh.Curve).GenerateKey` on a curve from `ecdh.P256`. SHAKE and cSHAKE are approved with an output of 2 to 8,192 bytes, the lengths CAVP tested: a constant length for `SumSHAKE128` and `SumSHAKE256`, or a single `Read` of a resolved length from a SHAKE in a local variable that nothing else reads, copies, or passes on, outside a loop or a function literal. Several Reads make the output their total, which fipsy doesn't add up. `(crypto.Hash).New` returns the implementation `crypto.RegisterHash` registered last for the hash, which is state the whole program can change too. The standard library registers its SHA-2 and SHA-3, from the module, so `(crypto.Hash).New` on one of those constants is approved, and so is a function that takes it as a hash constructor, such as `hmac.New(crypto.SHA256.New, key)`, only when every program that links the use keeps the hash, and the use's package imports, directly or not, the standard library package that registers it, such as `crypto/sha256`, so that package initializes first: until then `(crypto.Hash).New` panics. A program keeps the hash when no package in it outside the standard library calls `RegisterHash` for it, refers to `RegisterHash` in any other way, such as a call whose hash isn't a constant of `crypto` or a function value, or names a symbol of package `crypto` in a `//go:linkname` or `//go:linknamestd` directive, an assembly file, or a header that one includes, and the program doesn't link `plugin`. A `.syso` object or an assembly header fipsy can't find counts as registering every hash, and so do `-overlay`, `-asmflags`, `-toolexec`, `-linkshared`, `-buildmode=plugin`, and `-buildmode=shared`. fipsy finds these with the same parse as for `crypto/rand.Reader`.

`crypto/tls` is a special case. In FIPS mode the module drops non-approved versions, suites, and curves without an error. A `tls.Config` that lists non-approved options is `approved` with a note that they have no effect. A config that leaves nothing approved is `not-allowed`, because its handshakes will fail.

### Rules

Rules are a Go table compiled into the binary, one entry per check, each with the module versions it covers and its source. A Go table rather than an expression language in a config file: the checks need type information (is this argument `sha1.New`?), and a small language would be machinery with one user.

The first sources:

- Security Policy #5581 Table 8 (not-allowed uses) and §2.7 (PBKDF2, GCM, ML-KEM, ML-DSA rules);
- the approved algorithm list on certificate #5581;
- `crypto/internal/fips140only/fips140only_test.go` and `crypto/tls/defaults_fips140.go` at `go1.27.5`;
- the matching documents for v1.0.0 (#5247).

**Rules are checked against `only`.** Each rule has fixtures. A differential test builds every fixture with `GOFIPS140`, runs it under `GODEBUG=fips140=only`, and compares the runtime result with the static class. They must agree, except for documented differences where the Security Policy is stricter than `only` (PBKDF2 iteration count) or `only` is stricter than FIPS scope (non-security MD5). The test catches rule drift when a new Go release changes `only`.

### Dependencies

Dependencies get the same rules as first-party code, and a dependency use counts only when an entry point can reach it ([Reachability](#reachability)):

- **Fold FIPS branches.** Code such as `x/crypto/ssh` and the AWS SDK branches on `fips140.Enabled()`. When every main package runs in FIPS 140-3 mode by default (`fips140=on` or `only` in its `DefaultGODEBUG`), the analysis treats the call as `true`. The skipped branch, and the statements after a taken branch that returns or panics, go to a node of their own that only a "runs only outside FIPS 140-3 mode" edge reaches. A dependency's use reached only through one is `guarded`: it doesn't fail, and the report counts it by module and guard position. A guard is a call to `crypto/fips140.Enabled()`, a local variable set once from it and never assigned again or address-taken, or `!`, `&&`, and `||` of those whose value follows. When a main package isn't in FIPS 140-3 mode by default, both branches count, and the scan already fails a build check. A `GODEBUG` set at run time can change the mode, which the Scope section already lists as out of scope. On terraform-provider-aws, folding removes 28 of 57 failing dependency uses, all in `x/crypto/ssh`'s `init` functions (#48).
- **Forward through wrappers.** `x/crypto/hkdf`, `pbkdf2`, `sha3`, `ed25519`, and `curve25519` call the stdlib. The use is classified at the stdlib call, and the path shows the wrapper.
- **Find other implementations.** Known crypto modules (`ProtonMail/go-crypto`, `cloudflare/circl`) are `outside-module` directly (#47). Elsewhere, a type that implements `hash.Hash`, `cipher.Block`, `cipher.Stream`, `cipher.BlockMode`, or `cipher.AEAD`, through `*T` if not `T`, is `unknown` under `hash-implementation` or `cipher-implementation` (#49), because CRC-32 and xxHash implement `hash.Hash` too. The use is the first method that computes and that the type declares itself: `Sum`; `Encrypt`, then `Decrypt`; `XORKeyStream`; `CryptBlocks`; or `Seal`, then `Open`. So a wrapper that only embeds a hash or block, whose methods are promoted, has no use of its own, but one that declares its own `Encrypt`, `Decrypt`, or `Open` does. A `Write` of its own only feeds data to the embedded hash, whose `Sum` computes the digest. A generic type's methods can match only once it's instantiated, so for one it's enough to have a method of each name. The use's reachability is that method's, which a type's node reaches once code uses the type. Packages that a rule already covers, such as `x/crypto/blake2b` or `x/crypto/sha3`, are skipped: calls to the functions that make their types are uses already. So are standard library packages, which the patterns can name: their hashes and ciphers are the module's or have rules. A short list of exempt types, each with a cited reason, covers types that aren't cryptography or only wrap cryptography a rule classifies where it's made. `fipsy rules` and the Markdown report's Criteria list them. On terraform-provider-aws at `6a21c0b967c`, 18 types in the build implement one of the interfaces. 15 are in packages a rule already covers, in `ProtonMail/go-crypto`, `circl`, and `x/crypto`, and the exempt list covers the other 3: `xxhash.Digest`, which `go.opentelemetry.io/otel/attribute`'s `init` reaches, and `x/crypto/ssh`'s `truncatingMAC` and `noneCipher`. So the scan's findings don't change. Without the exemptions, `xxhash.Digest` would add one failing use. `truncatingMAC` is guarded, and `noneCipher` is unreachable.
- **Find cgo crypto.** `CGO_ENABLED`, `GOEXPERIMENT`, and linked C symbols such as OpenSSL's `EVP_` functions, which `fipsy binary` reports under `c-crypto`.
- **Report by module.** Findings group by `module@version` with a call path from the program, as govulncheck reports vulnerabilities, so the owner can see which of their calls brings each use in.

Common dependency uses recur across programs: AWS SDK checksums, UUID v3 and v5, WebSocket handshakes. fipsy can ship known uses as data keyed by module, version range, and function, each with a suggested category and a link to the dependency's source line. They appear as suggestions. A suggestion never waives a finding by itself.

### Reachability

Importing cryptography isn't using it. Of terraform-provider-aws's 2,217 non-standard packages, 179 outside the crypto modules import a crypto package, and 138 of those are AWS SDK service packages that import only `crypto/rand`. A binary's symbol table doesn't filter much either: `cloudflare/circl`, `ProtonMail/go-crypto`, `crypto/des`, `crypto/rc4`, and `x/crypto/cast5` are all linked into the provider, because algorithm tables and reflection keep them. So fipsy decides reachability from the [entry points](#inventory) with a call graph.

**Measured** on terraform-provider-aws at `559778358da`, with Go 1.27.5, `GOFIPS140=v1.26.0`, linux/amd64, and `CGO_ENABLED=0`, on a 16-core arm64 Mac (issue #45). The program has 1,118,648 SSA functions. "Flagged uses" are calls to MD5, SHA-1, DES, RC4, DSA, `x/crypto`, `ProtonMail/go-crypto`, or `circl`, a stand-in for the uses a rule fails, counted over first-party code and dependencies together.

| Approach | Time | Peak RSS | Flagged uses reachable | Known paths kept |
|---|---|---|---|---|
| CHA, whole program | 42 s | 23.8 GB | 25 | yes |
| RTA, whole program | 680 s | 25.2 GB | not counted | yes |
| VTA twice on CHA, whole program (govulncheck's approach) | 454 s | 25.4 GB | 22 | yes |
| VTA on the CHA functions that lie between an entry point and a crypto call | 292 s | 24.9 GB | not counted | **no** |
| SSA for the import subset, with the reference rule below | 17 s (192 s with a cold build cache) | 14.7 GB | 23 | yes |

Time includes loading and building SSA. Peak RSS is the process's maximum resident set size from `/usr/bin/time -l`. RTA ran in the same process as VTA, so its figure is that run's peak; RTA's live heap after its step was 24.9 GB.

- **SSA alone is the floor for a whole-program graph.** After a garbage collection, the live heap is 10 GB once every package is loaded with syntax, 11 GB for SSA once the syntax is freed, and 19 GB with CHA. Every whole-program approach peaked above 23 GB resident, more than a standard 16 GB CI runner has.
- **CHA is imprecise, and its paths mislead.** It reaches `pgpkeys` through `flag.Parse` and a sweeper function. It also reaches `ec2.openSSHPublicKeysEqual`, which only `exports_test.go` uses.
- **VTA is precise but too costly.** Its path to `pgpkeys` is the real one, through gRPC and `schema.Resource.create`, but it needs 25 GB and 7 minutes.
- **Running VTA only on the CHA functions between an entry point and a crypto call is unsound.** It dropped `lightsail.resourceKeyPair`, which never calls cryptography but stores `resourceKeyPairCreate` as a value, so it lost the path to `pgpkeys` and 33 of the 58 first-party crypto calls that whole-program VTA reaches.
- **The import subset matched VTA.** It found every flagged use that VTA found, plus one more: SQS's MD5 check on message bodies, which can't run because the provider never sends or receives SQS messages.

**Chosen in #45:** classify first, then build SSA only for the packages that can import a failing use, and follow references from the entry points. The steps that follow are what #47 built instead. The rule is the same, but it runs on summaries of each package's syntax, so it needs no SSA.

1. **Classify every package.** The scanned packages load as before. Then the dependency packages, every non-standard package in the build as `go list` reports it, including in GOPATH mode, load 250 at a time, with syntax, and with their imports' types from export data. The rules run on each batch.
2. **Summarize as each batch loads, then free its syntax.** For each declared function and function literal, the summary records the functions it calls or refers to, the package variables it reads, and the named types its expressions have. A type's node holds its methods, for both `T` and `*T`, the named types it contains (struct fields, elements, map keys and values, pointer targets, type arguments, and the types in an anonymous interface's method signatures), and the types in its methods' signatures. Reflection can reach all of them once a value is in an interface: `json.Marshal(struct{ X T }{...})` reaches `T.MarshalJSON`, and `json.Marshal([]T{T{}})` reaches `(*T).MarshalJSON`, because the encoder checks `PointerTo(T)`.
3. **A type counts when any expression has it, not only when it's converted to an interface.** That's coarser than the spike, but it's sound without SSA. A value gets into an interface only through an expression of its type, or of a type that contains it, and the standard library calls other code only through values that code gave it. So the standard library needs no summaries.
4. **Package variables hold what they refer to.** A call in an initializer runs during initialization, so it and its arguments are reachable from `init`. `copy`, `append`, `clear`, and `delete` count as calls, because they can write into storage that other code reads. The rest of an initializer, or of a value assigned to one of the package's own variables (`v = x`), only stores what it refers to, since a call can't use a value built after it returns. So does a store into an element (`v[k] = x`) of an unexported map, slice, or array when no other variable's storage can be `v`'s: every value given to it is a composite literal, `make`, or `nil`, and nothing takes its address, names it in a selector, or names it in a linkname (#95). Otherwise, code that reads another variable can read the store without referring to `v`, so the store counts where it's made. Other aliases, such as `&v[0]` or `w := v`, are in code that refers to `v`. What a variable stores is reachable once reachable code reads it, and neither a store into an element nor a read that only tests whether one is there counts as reading it. This keeps a table of functions that nothing reads from making them all reachable. A store into another package's variable, such as `http.DefaultTransport = t`, counts where it's made, because code fipsy has no summary of may read it.
5. **A use's state is its owner's.** The owner is the node that holds the reference: a function, a function literal, a package's initialization, or a package variable. So `var unused = md5.New`, which nothing reads, is unreachable. When `//line` directives put references in two owners at one position, in one package or two, the use is unproven. A type declared in a function has its own node, apart from a package-level type of the same name.
6. **Assembly can call what it names.** A function declared without a body is implemented in assembly, and it refers to every Go symbol the package's `.s` files name, such as `·checksum(SB)`.
7. **The entry points** follow the module's structure, unless `entry_points` or `--entry-points` chooses `main`, `exported`, or `both` (#46). With `auto`, the default:
   - each main package that matches the patterns gives `main` and the initialization of every package it links;
   - each other matching package that another module can import, outside the standard library and with no `internal` element in its path, gives its exported API: its exported functions and package-level variables, and the named types other than interfaces that an importer can use through them, with the initialization of every package it links. Those types are what an exported type or alias is or is made of, such as `T` in `type Public = *dep.T`, and those in an exported function's signature, a variable's or constant's declared type, the fields and method signatures of a type among them, interfaces included, or a type parameter's constraint, a generic alias's too, whose methods and type terms name what an importer gets from its type argument: `lib.New().M()` reaches `(dep.T).M` when `New` returns a `dep.T`, even if `New`'s body never names it. A type's root reaches its methods and the types it contains, as its node does once code uses it, because an importer can use the type, by reflection too. An importer's calls through an interface aren't in the source, so from the API, fipsy follows interfaces' method signatures too, as `p.X.Next().M()` would. Arguments from the importer are unknown values, as a parameter is now. The importer can also set `cryptocustomrand=1`, so for the packages the API links, a random source is unknown unless a scanned program that links them sets it.
   - a module with both gets both, and a library with no main package can be scanned. Its report has no build settings, because the importer chooses them. A choice that names a kind the patterns can't give, or patterns that give none, is an error rather than a clean result.

   From the exported API, guards aren't folded, because the importer chooses whether it runs in FIPS 140-3 mode: a guard's skipped code is reachable. With `--include-tests`, the entry points also include each test binary's tests, benchmarks, fuzz targets, and examples with output, by the go command's rules, and the packages it links. Each kind is searched apart and the results merged, so a reachable or guarded use records the kinds of entry point that reach it so (`entry_points`), and the scope lists the kinds and the packages whose API is one. Exported functions in `package main` aren't entry points, since nothing imports them. On terraform-provider-aws at `6a21c0b967c`, `auto` adds the exported API of `names`, `names/data`, `names/generate`, and `version`. They reach no dependency use that `main` doesn't, so the uses are the same as with `main`, and the scan takes 32 s and 6.8 GB.
8. **Drop a failing use only when it's proven unreachable.** Each module's unreachable uses are counted in the report. A use the rule can't rule out keeps its class and stays subject to `fail_on`, with its reachability recorded as unproven. That covers a function or variable named in a `//go:linkname` or a cgo `//export`, and a caller fipsy has no summary of. Uncertain reachability never moves a use to `unassessed`, because `unassessed` isn't in the default `fail_on`. Calls through `unsafe` still need a reference to the function, so the rule sees them.
9. **An implementation is one use per module and rule.** fipsy doesn't run the rules on a package that a rule classifies as outside the module in full, such as `github.com/ProtonMail/go-crypto/...`, `github.com/cloudflare/circl/...`, or `golang.org/x/crypto/cast5`. Its internal references would repeat one finding: they made 3,672 `outside-module` uses in a scan of terraform-provider-aws's main package. A call into it isn't enough either, because a program can use it through an interface, such as `crypto.Signer`, without naming one of its functions. So each function and function literal of such a package is a candidate, and so is its initialization when that calls something, because it runs whenever the program links the package. The report has one use per module, rule, and set of waiver blocks that match, at the reachable code nearest an entry point. It prefers a path from outside the module to one from the module's own initialization, and other code to an initialization. Grouping by blocks keeps a block that covers one package from waiving another's code. A package whose rule forwards some functions to the standard library, such as `x/crypto/hkdf`, keeps its uses.
10. **A dependency's `//fipsy:waive` comments don't apply.** A waiver records the program owner's decision. Waiver blocks in `fipsy.hcl` apply to dependency uses.
11. **Paths are shortest and say how each step is reached:** an entry point, then "calls", "refers to", "uses type", "has method", "contains", or "may call from assembly". For example: `main` → `sdkv2.NewProvider` → (uses type) `conns.AWSClient` → (contains) `sqs.Client` → (has method) `addOperationReceiveMessageMiddlewares` → `addValidateReceiveMessageChecksum` → (refers to) `validateReceiveMessageChecksum` → `validateMessageChecksum`.

**Measured** (#47) on terraform-provider-aws at `559778358da`, `./...`, with the same target as above:

| | Before #47 | After |
|---|---|---|
| Time, warm build cache | 6.2 s | 31 s |
| Peak RSS | 3.1 GB | 6.3 GB |
| Packages scanned | 404 | 404, plus 1,888 dependency packages from 399 modules |
| First-party findings | 18 `outside-module`, 4 `unknown` | the same |
| Dependency uses that fail | none scanned | 57 reachable: 38 `outside-module`, 19 `unknown` |
| Dependency uses that would fail but aren't reachable | none scanned | 39: 27 `outside-module`, 11 `unknown`, 1 `not-allowed` |

38 of the 57 are in `golang.org/x/crypto/ssh`. Its `init` functions register RC4, ChaCha20, 3DES, and SHA-1 MACs after an `if fips140.Enabled() { ...; return }`, and the provider reads the tables. #48 folds those guards, which leaves 29 at `6a21c0b967c`: the 10 that run in FIPS mode in `x/crypto/ssh` (X25519 in the ML-KEM hybrid, ECDH's hash, GCM, and the SHA-2 HMACs), the implementations, `x/crypto/hkdf`, and the SDK's. Outside `x/crypto`, the reachable findings are the ones the import-subset spike found: the SDK's MD5 and SHA-1 checksums (`smithy-go/transport/http.computeMD5Checksum`, `service/internal/checksum.NewAlgorithmHash`, `sqs.validateMessageChecksum`), `ssocreds.StandardCachedTokenFilepath`'s SHA-1 file name, and `uuid.NewSHA1`, plus four `hmac-unknown` uses in SigV4 signing whose key is a parameter. Nine are implementations: ProtonMail's OpenPGP, reached from `iam.resourceAccessKeyCreate` through `pgpkeys.FetchKeybasePubkeys`; circl, through OpenPGP's curves; Argon2 and BLAKE2b, through OpenPGP's S2K key derivation; CAST5, through OpenPGP's cipher table; and BLAKE2s, ChaCha20, X25519, and Poly1305. Whole-program VTA had found the SQS check unreachable, because the provider never sends or receives SQS messages. The summaries can't see that, because the provider's AWS client holds an `sqs.Client`.

Sinks come from the rules, not from package names. `x/crypto/cryptobyte` matched the spike's stand-in, but it's an ASN.1 parser, not cryptography.

### Waivers

A waiver records a decision. It lives in a config file or, for first-party code, in a comment at the call site.

```hcl
waiver "aws-checksums" {
  package  = "github.com/aws/aws-sdk-go-v2/service/internal/checksum"
  uses     = ["crypto/md5.New", "crypto/sha1.New"]
  category = "non-security"
  reason   = "Integrity checksums that the S3 API requires. No security is claimed."
  owner    = "@YakDriver"
  expires  = "2027-06-30"
}
```

```go
sum := md5.Sum(body) //fipsy:waive non-security Content-MD5 header required by the API
```

- Categories: `non-security` (checksum, cache key, identifier), `protocol` (an RFC requires the algorithm and it protects nothing, such as the WebSocket handshake), `legacy` (decrypting or verifying existing data), and `accepted-risk`.
- An inline waiver after code applies to the uses on its line. One on its own line applies to the uses on the next line.
- `fipsy-vet` gives a waived use no diagnostic, so `go vet` can pass. `fipsy scan` reports it as waived, and it doesn't fail the scan.
- A waiver can match a package, a function, or a call site. It can't turn a finding into `approved`. Waived findings keep their class and are reported as waived.
- Calls to `fips140.WithoutEnforcement` are waivers written in code. Each needs a matching waiver, or it's a finding.
- Waivers that match nothing, or have expired, are findings.

### Report

JSON by default, with a schema version. `--format text` for people. `--format markdown` for an audit summary: the result, scope, criteria, results, exceptions, limitations, and how to reproduce it, from the same data as the JSON. SARIF for GitHub code scanning, from `scan` only: a result is a failing build check at the line that decides it, an unwaived use that fails the scan, or a waiver problem, so the scan fails exactly when there's an error result. A dependency's use is at the last step of its path in the repository, with the path as a code flow. A waived use isn't a result, because code scanning doesn't read SARIF suppressions and would show it as an open alert. The exit code is 0 when no unwaived finding has a class in `fail_on`, 1 when one does, and 2 on error. `fail_on` defaults to `not-allowed`, `outside-module`, and `unknown`, so an unknown fails until someone resolves or waives it. Build-setting problems (no `GOFIPS140`, FIPS mode off by default, an unlisted platform) always fail.

Every finding carries its rule ID, its source citation, and its evidence kinds. Build settings come first in the report, because a wrong module version or a disabled FIPS mode makes every other finding moot.

Every report records its inputs (patterns, effective policy, and the SHA-256 of each config or waiver file read, or of the binary), its scope (what the checks covered and didn't, each with a reason), and its criteria (the build checks and rules for the target's module, with sources). A reader can then judge a result without knowing fipsy.

Above the build settings, every report names the fipsy that wrote it, from fipsy's own build info: its version, its Go version, the date its policy data was last checked, and any VCS revision, time, and modified flag. A saved report can be traced to a fipsy and rerun with it, and a report from a dirty local build says so.

## Interface

| Command | Purpose |
|---|---|
| `fipsy scan [packages]` | Build settings, inventory, classification, and waivers for source |
| `fipsy binary <file>` | Build settings and linked uses for a built program |
| `fipsy run -- go test ./...` | Run tests under `GODEBUG=fips140=only` and map failures to uses |
| `fipsy rules` | List rules with their module versions and sources |
| `fipsy explain <rule>` | Show one rule, its source, and an approved replacement |
| `fipsy-vet [packages]` | The first-party analyzer, standalone or as `go vet -vettool` |

### Configuration

A `fipsy.hcl` file at the module root holds the target build, the policy, and waivers. Flags override single settings (`--fail-on`, `--include-tests`). Every setting has a default, so a scan runs with no file.

```hcl
target {
  packages  = ["."]
  goos      = "linux"
  goarch    = "amd64"
  tags      = []
  gofips140 = "v1.26.0"
}

policy {
  module        = "v1.26.0"
  fail_on       = ["not-allowed", "outside-module", "unknown"]
  include_tests = false
  entry_points  = "auto"
}

waiver_files = ["fipsy-waivers.hcl"]

waiver "aws-checksums" {
  # as in Waivers
}
```

Waivers can grow long, so they can also live in separate files (`waiver_files`).

- The file is `fipsy.hcl` in the directory of `go.work`, or of `go.mod` outside a workspace. Outside a module, the defaults apply.
- `packages` are go command patterns. A relative directory pattern, such as `./cmd/...`, is relative to the file's directory. Patterns on the command line replace them.
- `--gofips140`, `--goos`, `--goarch`, `--tags`, `--fail-on`, `--include-tests`, and `--entry-points` override the file. Without either, `go env` decides the target.
- `module` is the module version the target has to select. A target that selects another, or none, fails with `module-required`. Unset, any module the build settings accept will do.
- `fail_on = []` fails on no class of use. Build-setting fails still fail.
- `tags`, when set, even to `[]`, replace any `-tags` in GOFLAGS. Unset, GOFLAGS' tags apply, and the report shows them.
- A waiver needs a category, a reason, and an owner, and it matches by `package`, `uses`, or both.
- Waiver files hold only `waiver` blocks and have to be inside the config file's directory. Waiver names are unique across files.
- Unknown attributes and blocks, wrong types, and invalid values are errors with a file and line.

### Analyzer

The first-party rules are also a `go/analysis` analyzer, for fast feedback in CI and editors. It runs per package, so it can't report reachability from `main` or call paths. `scan` stays the full check and the record of findings.

Proposed packaging, in this order:

1. **A `multichecker` binary, `cmd/fipsy-vet`.** `multichecker.Main` runs standalone (`fipsy-vet ./...`) and also speaks the `go vet -vettool` protocol: in x/tools v0.54.0 it hands off to `unitchecker` when given a `.cfg` file. Nothing else to install or build. It reads the same `fipsy.hcl`, honors `//fipsy:waive`, and reports waived findings as waived. Under `go vet`, analysis facts flow up from dependencies through the build cache, so a later version could carry summaries such as "this dependency function calls MD5" up to first-party call sites. terraform-provider-aws's `providerlint` uses the same `multichecker` packaging.
2. **A golangci-lint module plugin**, when a user needs it. It's a thin adapter over the same analyzer. A module plugin requires `golangci-lint custom` to build a separate golangci-lint binary pinned to one golangci-lint version, and the analyzer's settings would come from `.golangci.yml` rather than `fipsy.hcl`. golangci-lint's `//nolint` comments and exclusion rules also hide findings without counting them, which breaks the visible-waiver invariant. `scan` ignores `//nolint`, so the report stays complete either way.

## Implementation choices

| Area | Choice |
|---|---|
| Language | Go. A single binary, and the analysis libraries the Go team uses. |
| Loading | `golang.org/x/tools/go/packages` with the target's `GOOS`, `GOARCH`, tags, and `GOFIPS140`. |
| Call graph | Summaries of each package's syntax and types, built as `go/packages` loads it, with the reference rule under [Reachability](#reachability). Whole-program VTA, as govulncheck uses, peaked at 25.4 GB on terraform-provider-aws, and the summaries at 6.3 GB. |
| Binaries | `debug/buildinfo` and the symbol and pcln tables. |
| Rules | A compiled-in Go table with citations. |
| Config and waivers | HCL (`fipsy.hcl`), like the other YakDriver tools. |
| Policy data | Certificate status, sunset dates, and environments, shipped with a "last checked" date. No network calls. |

## Milestones

1. **Build settings and binaries** (built). Read build info and report the module version, the alias trap, `DefaultGODEBUG`, platform against the environment list, cgo, and `GOEXPERIMENT`. List linked crypto functions. This is cheap and exact. Measure it on a terraform-provider-aws binary.
2. **Rules and the first-party analyzer** (built). The rule table from the sources above, fixtures, the differential test against `only`, and `fipsy-vet`.
3. **Dependencies** (built). Reachability from the entry points, with FIPS branch folding, call paths, and detection of other implementations. Measure time and finding counts on terraform-provider-aws.
4. **Waivers and reports** (built). HCL and inline waivers, stale and expired checks, and JSON, text, Markdown, and SARIF output.
5. **Reference documentation** (built). Audit the code against the docs, and publish reference pages, with the rules generated from the policy data, on GitHub Pages.
6. **Runtime evidence** (built). `run`, mapping `only` stacks to inventory uses, and coverage of which uses tests reached.
7. **Other scans**, below, when a real use needs one.

## Other scans

Each reuses the inventory and adds a policy or a small input scanner. None adds a second pipeline.

- **Post-quantum readiness.** Mark quantum-vulnerable public-key uses (RSA, ECDSA, EdDSA, ECDH) with the NIST IR 8547 dates. Export the inventory as a CycloneDX CBOM.
- **Algorithm transitions.** Dated SP 800-131A rules: SHA-1 ends 2030-12-31, and Rev. 3 rules once it's final.
- **Deployment settings.** `GODEBUG=fips140=off` in Dockerfiles, Kubernetes manifests, or systemd units. Measured: it turns FIPS mode off in a `GOFIPS140` binary.
- **Key material in the tree.** PEM keys and certificates with weak RSA sizes or SHA-1 signatures.
- **Other module backends.** OpenSSL-based Go toolchains have their own Security Policies, and a policy per backend would cover them.

## Open questions

- **Known dependency uses.** How do we ship them so they read as suggestions, and who keeps them current?
- **Analyzer packaging.** Confirm the proposal under [Analyzer](#analyzer), and check whether golangci-lint carries analysis facts from dependencies the way `go vet` does.
- **Service indicator.** The Security Policy's approved-mode signal is internal to the stdlib. Go has asked for feedback on a policy enforcement framework ([blog][goblog]). Could fipsy's waiver model inform that, or could a public indicator replace the runtime layer?
- **Environment list.** The Security Policy lists 26 or more tested environments and broad vendor-affirmed ones. How much of that can a binary check?

## Decisions

- **2026-12-10: Name.** The tool and repository are `fipsy`, renamed from `fipsy1403`. "FIPS compliance" colloquially means FIPS 140, and the shorter name also covers the other scans, which aren't specific to 140-3. The only other "Fipsy" found is an FPGA breakout board.
- **2026-12-10: Unknown fails by default.** `unknown` is in the default `fail_on`, configurable in `fipsy.hcl` or with `--fail-on`.
- **2026-12-10: Test code is out of scope by default.** FIPS 140-3 applies to the shipped product. `include_tests` opts in.
- **2026-12-10: HCL configuration.** `fipsy.hcl` holds the target, policy, and waivers. No setting is required.
- **2026-12-14: Unassessed uses.** Reports list every cryptography use, including those no rule flags, as `unassessed`, so a clean result shows what fipsy didn't check. `unassessed` isn't in the default `fail_on`, and a strict policy can add it.
- **2026-12-14: Approved uses.** `approved` comes from a cited table of approved services per module and an explicit pass from every argument check, never from the absence of a finding. `approved` can't be in `fail_on`.
- **2026-12-14: Waiver blocks.** A block matches by import path, full function name, or both. A comment wins over a block, and the first matching block wins over later ones. An expired block is a finding at each use it matches and waives nothing. Only `fipsy scan`, which sees every scanned package, reports unused blocks, and a block for a dependency is unused until fipsy scans dependencies. The day expiry is checked against is an input, `--date`, so a report can be repeated.
- **2026-12-14: Dependency findings fail by default.** A reachable dependency use fails on the same `fail_on` as a first-party one. fipsy exists to find problems, and nothing suggests a large program is already compliant.
- **2026-12-14: Entry points follow the program's structure.** `main` and `init` for a program, the exported API for an importable package, and both for a module with both, with an override (#46).
- **2026-12-14: Reachability over the import subset.** fipsy classifies every use first, then builds SSA only for packages that can import a failing use and follows calls, function references, and interface conversions from the entry points. Whole-program CHA and VTA peak at 23.8 to 25.4 GB resident on terraform-provider-aws, and limiting VTA to the functions between entry points and crypto calls lost real paths (#45).
- **2026-12-14: Reachability from syntax summaries.** #47 applies the reference rule to per-package summaries of syntax instead of SSA, so dependency packages load in batches and their syntax is freed. A type counts when any expression has it. A package variable holds what a call-free initializer or assignment stores in it. On terraform-provider-aws, a scan takes 31 s and 6.3 GB, and finds the same reachable dependency findings outside `x/crypto` as the import-subset spike (#47).
- **2026-12-14: Fold `fips140.Enabled()` in FIPS mode only.** When every main package runs in FIPS 140-3 mode by default, a guard's skipped code is `guarded` and doesn't fail. Otherwise both branches count. fipsy doesn't fold to `false` when FIPS mode is off, because the build check fails then anyway, and the findings should show what would run once it's on (#48).
- **2026-12-18: Observed evidence from panics only.** `fipsy run` is a scan plus a run under `GODEBUG=fips140=only`, and exits as a scan does, with two run checks that always fail: `observed-approved` and `observed-unexplained`. Only a panic's call site gives a use `observed` evidence. Errors, which are most of the standard library's rejections, have no stack, so they get candidate uses and never evidence: rewriting the standard library's error sites with `-overlay` would change the build under test and break with each release. A use that coverage counted is `reached`, not passing, because code can swallow an error. Coverage never makes a use `not-reached` when a binary that could have counted it didn't finish. `observed` stays out of the classes and `summary`. `--from` reads a saved stream for CI, and says it can't verify the GODEBUG. The differential test's rejections of uses the Security Policy allows moved into the policy, so a run expects them (#72).

- **2026-12-30: Stores into a table's elements are the table's.** `x/crypto/ssh` v0.59.0 fills its algorithm maps with element stores in `init`, so they were reachable in every program that links it. A store into an element of an unexported map, slice, or array that only one variable can hold, and the part of any stored value outside its calls, is now reachable only once code reads the variable, and a test for whether an element is there doesn't read it. On terraform-provider-aws, failing uses went from 50 to 43: `ssh`'s ML-KEM, ECDH, and GCM code is unreachable, and its Curve25519 key exchange is guarded. Its 4 MACs stay reachable through a function literal that `streamCipherMode` returns. On Terraform core, which opens SSH connections, only an RSA verification that `cloud.google.com/go/auth`'s `defaultValidator` holds became unreachable (#95).
- **2026-12-31: A function literal that a function returns is the result's.** A literal that a declared function's own `return` gives as a result now belongs to a result node, which what gets the result reaches: the caller, the variable a store puts it in, or, for a function that code gets other than by a call fipsy sees (a function or method value, an interface method, an entry point, assembly, or a linkname), whatever gets the function. On terraform-provider-aws, failing uses went from 35 to 31: `ssh`'s 4 MACs, which `streamCipherMode`'s literal reads, are guarded, since only the RC4 ciphers' stores, which a guard skips, reach them. Terraform core opens SSH connections, so nothing changed there (#117, #95).

[goblog]: https://go.dev/blog/fips140
