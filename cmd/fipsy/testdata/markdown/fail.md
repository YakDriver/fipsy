# fipsy scan report

fipsy gathers evidence about how a Go program uses cryptography and compares it with a FIPS 140-3 policy. It doesn't certify or validate the program. The Go Cryptographic Module is what CMVP validates. A program can use it, and only the program's owner can claim that it uses it correctly. This report is evidence for that claim, within the scope and limitations it states.

## Summary

**Subject:** SUBJECT.

**Result: fail.** The scan fails because:

- 3 unwaived uses have a class the policy fails on (not-allowed, outside-module, unknown).
- 4 waivers have a problem.

| Class | Meaning | Uses | Waived | Verified | Unreachable | Guarded | Through an implementation | Fails unwaived |
|---|---|---|---|---|---|---|---|---|
| `not-allowed` | A module algorithm used in a way the Security Policy forbids. | 0 | 0 | 0 | 0 | 0 | 0 | yes |
| `outside-module` | Cryptography the module doesn't provide. | 5 | 1 | 0 | 1 | 1 | 0 | yes |
| `unknown` | A value that decides the class isn't known statically. | 1 | 0 | 0 | 0 | 0 | 0 | yes |
| `unassessed` | No rule flags the use, and fipsy has no basis to call it approved. | 0 | 0 | 0 | 0 | 0 | 0 | no |
| `approved` | An approved service of the module, with every deciding argument known and allowed. | 3 | 0 | 0 | 0 | 0 | 0 | never |

Verified uses are waived uses that the program's owner checked are approved services, which fipsy couldn't decide. Unreachable uses are a dependency's uses that no entry point reaches. Guarded uses, in the scanned packages or a dependency, run only outside FIPS 140-3 mode, behind a `crypto/fips140.Enabled()` guard. Neither fails. Uses through an implementation are a dependency's that the entry points reach only through a package that a rule classifies as outside the module in full, such as `github.com/ProtonMail/go-crypto`, and they fail with that package's use.

## Scope

### Target build

- **Go:** `go1.27.5`
- **Platform:** `linux/amd64`
- **GOAMD64:** `v1`
- **GOFIPS140:** `v1.26.0-cd900eea`
- **CGO_ENABLED:** `0`

### Module

- **Version:** `v1.26.0`, from snapshot `v1.26.0-cd900eea`
- **CMVP certificate:** [#5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581), Active, sunset 2031-11-12
- **CAVP certificates:** A8028
- **Security Policy:** [5581](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf)
- **Caveat:** When operated in approved mode. No assurance of minimum security of SSPs (e.g., keys, bit strings) that are externally loaded, or of SSPs established with externally loaded SSPs.

### Covered

- **Source of 1 package.** The packages matching the patterns. Uses are references in their source to functions of crypto, the packages below it, and golang.org/x/crypto, and to third-party cryptography that a rule covers. A use no rule flags is unassessed. A use here counts whether or not the program reaches it.
- **Source of 1 dependency package.** The other non-standard packages in the build, with the same rules. A dependency's use counts only when the entry points can reach it: main and the initialization of every package a main package links. A function is reachable when reachable code calls it or refers to it, or uses a type that has it as a method or contains one that does. A use only code fipsy can't follow reaches, such as a //go:linkname or cgo //export function, is unproven and counts.
- **Build settings of 1 main package.** DefaultGODEBUG, as the go command computes it from the go directive, godebug lines, and //go:debug directives, and the target's GOFIPS140, platform, cgo, tags, and GOEXPERIMENT.
- **FIPS 140-3 mode guards.** Every program, each main package and with tests each test binary, runs in FIPS 140-3 mode by default, so crypto/fips140.Enabled() is true. A use, in the scanned packages or a dependency, that only code its guards skip reaches, an if branch or the statements after a taken branch that returns, is guarded and doesn't fail. A use in the scanned packages that nothing reaches still counts. A guard is a call to fips140.Enabled(), a local variable set once from it, or !, &amp;&amp;, and || of those.
- **Replacements of crypto/rand.Reader.** crypto/rand.Reader is the module's DRBG unless code replaces it. A program keeps it when no package it links outside the standard library assigns to it, takes its address, or names it in a //go:linkname or //go:linknamestd directive, an assembly file, or a header that one includes, and it doesn't link plugin. A package with a .syso object, or an assembly header fipsy can't find, counts as replacing it. With -overlay, -asmflags, -toolexec, or -linkshared, which build more than the files on disk show, or with -buildmode=plugin or shared, whose host programs fipsy doesn't see, no program counts as keeping it. A use that Go gives crypto/rand.Reader is approved only when every program that links it keeps it.
- **Registrations of crypto.Hash implementations.** (crypto.Hash).New returns the implementation registered last for the hash, which for SHA-2 and SHA-3 is the standard library's, from the module, unless code registers another. A program keeps a hash when no package it links outside the standard library calls crypto.RegisterHash for it, refers to RegisterHash in any other way, such as a call whose hash fipsy can't name or a function value, or names a symbol of package crypto in a //go:linkname or //go:linknamestd directive, an assembly file, or a header that one includes, and it doesn't link plugin. A package with a .syso object, or an assembly header fipsy can't find, counts as registering every hash, and with the build flags that keep a program from counting as keeping crypto/rand.Reader, none counts as keeping one. A use that hashes through (crypto.Hash).New is approved only when every program that links it keeps the hash, and its package imports, directly or not, the standard library package that registers the hash, such as crypto/sha256, so that package initializes first. Until then (crypto.Hash).New panics.

### Not covered

- **Whether a use runs.** Reachable means a path exists in the source, not that the program takes it. The path can depend on input or configuration. A fips140.Enabled() guard is folded only as FIPS 140-3 mode guards says.
- **Test files.** Tests don't ship, so their uses aren't reported by default. --include-tests adds them.
- **//go:debug directives in test files.** They affect only test binaries.
- **Other ways to replace crypto/rand.Reader or a registered hash.** C code, and code that a plugin loads, isn't read. A package that fails to load stops the scan.
- **Runtime GODEBUG.** A GODEBUG=fips140=off in the program's environment turns FIPS 140-3 mode off, and fips140ems=0 there, or set with os.Setenv, lets TLS 1.2 skip Extended Master Secret in FIPS 140-3 mode. Build info doesn't show either, and fipsy doesn't look for os.Setenv.
- **Operating system versions and hardware.** fipsy checks GOOS and GOARCH only. The Security Policy also lists operating system versions and hardware.
- **1 reference to crypto/fips140's mode.** crypto/fips140.Enabled, Enforced, and Version report the mode and compute nothing, so references to them aren't uses. A guard on Enabled is folded as FIPS 140-3 mode guards says. WithoutEnforcement is a use.

<details>
<summary>1 package in 1 module</summary>

Modules:

- `fail`

Packages:

- `fail`

</details>

<details>
<summary>1 dependency package in 1 module</summary>

Modules. The JSON report lists the packages.

- `example.com/dep@v0.1.0 => ./dep`

</details>

## Criteria

fipsy applied 13 build checks, 81 rules, and 24 approved services for module `v1.26.0`. Each cites its primary source.

### Approved services

A use is approved only when its function is listed here for the target's module, and every argument check that covers it passed.

| ID | Package | Functions | Service | Source |
|---|---|---|---|---|
| `sha256-5581` | `crypto/sha256` | `New`, `New224`, `Sum224`, `Sum256` | SHA-2 (SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256): the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `sha512-5581` | `crypto/sha512` | `New`, `New384`, `New512_224`, `New512_256`, `Sum384`, `Sum512`, `Sum512_224`, `Sum512_256` | SHA-2 (SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256): the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `sha3-5581` | `crypto/sha3` | `New224`, `New256`, `New384`, `New512`, `Sum224`, `Sum256`, `Sum384`, `Sum512`, `(*SHA3).Write`, `(*SHA3).Sum`, `(*SHA3).Reset`, `(*SHA3).Size`, `(*SHA3).BlockSize` | SHA-3 (SHA3-224, SHA3-256, SHA3-384, SHA3-512): the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hash-new-5581` | `crypto` | `Hash.New` | SHA-2 or SHA-3 from (crypto.Hash).New, which returns the implementation registered last, from a package that imports the standard library package that registers the hash, so it's registered first, in programs where no package outside the standard library registers one for it or can change the registry otherwise: the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hmac-5581` | `crypto/hmac` | `New` | HMAC with SHA-2 or SHA-3 and a key of at least 112 bits: the Message Authentication service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). A key, secret, or salt that fipsy traces to math/rand or to a constant isn't approved (key-math-rand, key-constant). fipsy doesn't check where any other comes from, and the certificate gives no assurance for keys loaded from outside the module. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `shake-5581` | `crypto/sha3` | `SumSHAKE128`, `SumSHAKE256`, `(*SHAKE).Read` | SHAKE128, SHAKE256, cSHAKE128, and cSHAKE256 (FIPS 202, SP 800-185) with an output of 2 to 8,192 bytes, the lengths CAVP tested, from SumSHAKE128 or SumSHAKE256 or from a single Read of a SHAKE that nothing else reads or copies: the Extendable Output Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `x-shake-5581` | `golang.org/x/crypto/sha3` | `ShakeSum128`, `ShakeSum256` | SHAKE128 and SHAKE256 (FIPS 202) with an output of 2 to 8,192 bytes, the lengths CAVP tested: the Extendable Output Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). golang.org/x/crypto forwards to the standard library at this version. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hkdf-5581` | `crypto/hkdf` | `Key`, `Extract`, `Expand` | HKDF (KDA HKDF SP 800-56Cr1) with SHA-2 or SHA-3 and a secret of at least 112 bits: the Key Derivation Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). A key, secret, or salt that fipsy traces to math/rand or to a constant isn't approved (key-math-rand, key-constant). fipsy doesn't check where any other comes from, and the certificate gives no assurance for keys loaded from outside the module. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `pbkdf2-5581` | `crypto/pbkdf2` | `Key` | PBKDF2 (SP 800-132) with SHA-2 or SHA-3, a salt of at least 128 bits, at least 1,000 iterations, and a key of at least 112 bits: the Key Derivation Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6, Table 14, and §2.7). A key, secret, or salt that fipsy traces to math/rand or to a constant isn't approved (key-math-rand, key-constant). fipsy doesn't check where any other comes from, and the certificate gives no assurance for keys loaded from outside the module. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `x-hkdf-5581` | `golang.org/x/crypto/hkdf` | `Extract` | HKDF (KDA HKDF SP 800-56Cr1) with SHA-2 or SHA-3 and a secret of at least 112 bits: the Key Derivation Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). A key, secret, or salt that fipsy traces to math/rand or to a constant isn't approved (key-math-rand, key-constant). fipsy doesn't check where any other comes from, and the certificate gives no assurance for keys loaded from outside the module. golang.org/x/crypto forwards to the standard library at this version. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `x-pbkdf2-5581` | `golang.org/x/crypto/pbkdf2` | `Key` | PBKDF2 (SP 800-132) with SHA-2 or SHA-3, a salt of at least 128 bits, at least 1,000 iterations, and a key of at least 112 bits: the Key Derivation Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6, Table 14, and §2.7). A key, secret, or salt that fipsy traces to math/rand or to a constant isn't approved (key-math-rand, key-constant). fipsy doesn't check where any other comes from, and the certificate gives no assurance for keys loaded from outside the module. golang.org/x/crypto forwards to the standard library at this version. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `aes-5581` | `crypto/cipher` | `NewCBCEncrypter`, `NewCBCDecrypter`, `NewCTR`, `NewGCMWithRandomNonce`, `NewGCM` | AES-CBC and AES-CTR (SP 800-38A), and AES-GCM (SP 800-38D) with random nonces from the module or for decryption only, over a block from crypto/aes.NewCipher: the Data Encryption, Decryption service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6, Table 8, Table 14, and §2.7). §2.7 allows no more than 2³² encryptions with one key and random nonces, which fipsy doesn't check. A key, secret, or salt that fipsy traces to math/rand or to a constant isn't approved (key-math-rand, key-constant). fipsy doesn't check where any other comes from, and the certificate gives no assurance for keys loaded from outside the module. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rsa-keygen-5581` | `crypto/rsa` | `GenerateKey`, `GenerateMultiPrimeKey` | RSA key generation (FIPS 186-5) with a 2,048-, 3,072-, or 4,096-bit modulus, the sizes CAVP tested, and two primes, with randomness from the module's DRBG: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable: the Key Generation service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ecdsa-keygen-5581` | `crypto/ecdsa` | `GenerateKey` | ECDSA key generation (FIPS 186-5) on P-224, P-256, P-384, or P-521, with randomness from the module's DRBG: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable: the Key Generation service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ed25519-keygen-5581` | `crypto/ed25519` | `GenerateKey` | EdDSA key generation (FIPS 186-5) on Ed25519 with randomness from the module's DRBG: Go reads the caller's source, and nil is the DRBG with cryptocustomrand off, while crypto/rand.Reader, which nil means with cryptocustomrand=1, is the DRBG only in programs where nothing can replace that variable: the Key Generation service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `x-ed25519-keygen-5581` | `golang.org/x/crypto/ed25519` | `GenerateKey` | EdDSA key generation (FIPS 186-5) on Ed25519 with randomness from the module's DRBG: Go reads the caller's source, and nil is the DRBG with cryptocustomrand off, while crypto/rand.Reader, which nil means with cryptocustomrand=1, is the DRBG only in programs where nothing can replace that variable: the Key Generation service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). golang.org/x/crypto forwards to the standard library at this version. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `mldsa-keygen-5581` | `crypto/mldsa` | `GenerateKey` | ML-DSA key generation (FIPS 204) with ML-DSA-44, ML-DSA-65, or ML-DSA-87: the ML-DSA Key Generation service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rsa-sig-5581` | `crypto/rsa` | `SignPKCS1v15`, `VerifyPKCS1v15`, `SignPSS`, `VerifyPSS`, `(*PrivateKey).Sign` | RSA signature generation and verification (FIPS 186-5) with PKCS \#1 v1.5 or PSS padding, SHA2-224, SHA2-256, SHA2-384, or SHA2-512, and a key from RSA key generation with a 2,048-, 3,072-, or 4,096-bit modulus and two primes, the combinations CAVP tested, and, to sign, randomness from the module's DRBG, as that key generation's own approval needs. Table 6's hash-pair cell shows only SHA2-224, and Go's ACVP registration for the module lists all four. PSS also needs a salt as long as the hash, the only length CAVP tested, a hash from (crypto.Hash).New that every program keeps the standard library's registration for, and, for signing, a salt from the module's DRBG: crypto/rand.Reader in programs where nothing can replace that variable, which Go reads whatever cryptocustomrand is: the Digital Signature service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ecdsa-sig-5581` | `crypto/ecdsa` | `SignASN1`, `Sign`, `VerifyASN1`, `Verify`, `(*PrivateKey).Sign` | ECDSA signature generation and verification (FIPS 186-5) with a key from ECDSA key generation on P-224, P-256, P-384, or P-521 and a digest from SHA-2 or SHA-3 in the module. To sign, the key's generation needs randomness from the module's DRBG, as that key generation's own approval does, and so does the signature: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable. A deterministic signature (PrivateKey.Sign with a nil source) needs instead options that name the SHA-2 or SHA-3 hash that made the digest, as Go requires, and that every program keeps the standard library's registration for, because the signature uses that hash from (crypto.Hash).New: the Digital Signature service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ed25519-sig-5581` | `crypto/ed25519` | `Sign`, `Verify`, `VerifyWithOptions`, `PrivateKey.Sign` | EdDSA signature generation and verification (FIPS 186-5) on Ed25519, pure or prehashed (Ed25519ph). Ed25519ctx isn't approved (Table 8): the Digital Signature service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). fipsy doesn't check where the key comes from, and the certificate gives no assurance for keys loaded from outside the module. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `x-ed25519-sig-5581` | `golang.org/x/crypto/ed25519` | `Sign`, `Verify` | EdDSA signature generation and verification (FIPS 186-5) on Ed25519, pure or prehashed (Ed25519ph). Ed25519ctx isn't approved (Table 8): the Digital Signature service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). fipsy doesn't check where the key comes from, and the certificate gives no assurance for keys loaded from outside the module. golang.org/x/crypto forwards to the standard library at this version. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `mldsa-sig-5581` | `crypto/mldsa` | `(*PrivateKey).Sign`, `(*PrivateKey).SignDeterministic`, `Verify` | ML-DSA signature generation, hedged or deterministic, and verification (FIPS 204) with ML-DSA-44, ML-DSA-65, or ML-DSA-87, of a message with a context or of an external μ: the ML-DSA Hedged Sign, Deterministic Sign, and Signature Verification services of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). Signing uses the module's DRBG whatever io.Reader it's given. fipsy doesn't check where the key comes from, and the certificate gives no assurance for keys loaded from outside the module. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ecdh-5581` | `crypto/ecdh` | `Curve.GenerateKey`, `(*PrivateKey).ECDH` | ECDH key generation and shared secret computation (KAS-ECC-SSC, SP 800-56A Rev. 3) on P-256, P-384, or P-521, with the curve traced to crypto/ecdh.P256, P384, or P521 and the private key from GenerateKey on it, with randomness from the module's DRBG: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable: the Key Generation and Key Agreement services of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6, Table 14, and §2.10). Table 8 doesn't allow a shared secret from a key a non-approved DRBG made, so a key loaded with NewPrivateKey is unassessed. §2.10 leaves deriving keys from the shared secret to the application. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `mlkem-5581` | `crypto/mlkem` | `GenerateKey768`, `GenerateKey1024`, `NewEncapsulationKey768`, `NewEncapsulationKey1024`, `(*DecapsulationKey768).Decapsulate`, `(*DecapsulationKey1024).Decapsulate`, `(*EncapsulationKey768).Encapsulate`, `(*EncapsulationKey1024).Encapsulate` | ML-KEM-768 and ML-KEM-1024 (FIPS 203): the ML-KEM Key Generation, KEM Encap, and KEM Decap services of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). Key generation is approved only from the module's DRBG. fipsy doesn't check where an encapsulation or decapsulation key comes from, and the certificate gives no assurance for keys loaded from outside the module. | [Table 6](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |

<details>
<summary>13 build checks</summary>

| ID | Level | Check | Source |
|---|---|---|---|
| `gofips140-unset` | fail | GOFIPS140 selects a frozen module. | [§11.1](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `gofips140-latest` | fail | GOFIPS140 isn't latest, the in-tree module, which isn't validated. | [source](https://go.dev/doc/security/fips140) |
| `gofips140-unknown` | fail | GOFIPS140 names a module version fipsy knows. | [source](https://go.dev/doc/security/fips140) |
| `module-snapshot` | fail | GOFIPS140 is the module's validated snapshot. | [§11.1](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `module-status` | fail | The module's CMVP certificate is Active. | [source](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `module-not-newest` | warn | The module is the newest certified one for the platform. | [source](https://go.dev/doc/security/fips140) |
| `fips-mode-off` | fail | DefaultGODEBUG turns FIPS 140-3 mode on. | [source](https://go.dev/doc/security/fips140) |
| `fips-mode-only` | warn | DefaultGODEBUG doesn't set fips140=only, a testing mode. | [source](https://go.dev/doc/security/fips140) |
| `custom-rand` | warn | DefaultGODEBUG doesn't set cryptocustomrand=1, which makes crypto APIs use a caller's random source. | [source](https://go.dev/doc/godebug#go-126) |
| `tls-ems-off` | fail | DefaultGODEBUG doesn't set fips140ems=0, which lets TLS 1.2 connect without Extended Master Secret in FIPS 140-3 mode. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/handshake_client.go) |
| `boringcrypto` | fail | GOEXPERIMENT doesn't include boringcrypto, which replaces the module. | [source](https://go.dev/doc/security/fips140) |
| `platform` | fail | GOOS/GOARCH has a tested module binary in the Security Policy. | [Table 2](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `wasm-startup` | warn | js/wasm passes the module and its source to run() at startup. | [§11.1](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |

</details>

<details>
<summary>81 rules</summary>

| ID | Class | Reason | Source |
|---|---|---|---|
| `des` | outside-module | DES and Triple-DES: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `dsa` | outside-module | DSA: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `md5` | outside-module | MD5: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `rc4` | outside-module | RC4: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `sha1` | outside-module | SHA-1: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `ecdh-x25519` | outside-module | X25519: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `hpke-chacha20poly1305` | outside-module | ChaCha20-Poly1305: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `rand-prime` | outside-module | Prime generates primes outside the module, with no approved key generation method | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `pem-encryption` | outside-module | Legacy PEM encryption (RFC 1423) derives its key from the password with MD5, which is not an approved algorithm of the module, and can encrypt with DES or 3DES. Go deprecates it as insecure. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/x509/pem_decrypt.go) |
| `tls-chacha20poly1305` | outside-module | ChaCha20-Poly1305: not an approved algorithm of the module. crypto/tls links it. In FIPS 140-3 mode it doesn't negotiate it as a cipher suite, but Encrypted Client Hello's HPKE can still use it. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults_fips140.go) |
| `tls-chacha20` | outside-module | ChaCha20: not an approved algorithm of the module. crypto/tls links it. In FIPS 140-3 mode it doesn't negotiate it as a cipher suite, but Encrypted Client Hello's HPKE can still use it. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults_fips140.go) |
| `tls-poly1305` | outside-module | Poly1305: not an approved algorithm of the module. crypto/tls links it. In FIPS 140-3 mode it doesn't negotiate it as a cipher suite, but Encrypted Client Hello's HPKE can still use it. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults_fips140.go) |
| `argon2` | outside-module | Argon2: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `bcrypt` | outside-module | bcrypt: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `blake2b` | outside-module | BLAKE2b: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `blake2s` | outside-module | BLAKE2s: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `blowfish` | outside-module | Blowfish: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `bn256` | outside-module | BN256 pairings: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `cast5` | outside-module | CAST5: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `chacha20` | outside-module | ChaCha20: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `chacha20poly1305` | outside-module | ChaCha20-Poly1305: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `curve25519` | outside-module | X25519: not an approved algorithm of the module | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `x-poly1305-internal` | outside-module | Poly1305: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `md4` | outside-module | MD4: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `nacl` | outside-module | NaCl (XSalsa20, Poly1305, X25519): not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `x-openpgp` | outside-module | OpenPGP's own ciphers and modes: outside the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `pkcs12` | outside-module | PKCS \#12 with its own RC2 and SHA-1 key derivation: outside the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `poly1305` | outside-module | Poly1305: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `ripemd160` | outside-module | RIPEMD-160: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `salsa20` | outside-module | Salsa20: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `scrypt` | outside-module | scrypt: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `tea` | outside-module | TEA: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `twofish` | outside-module | Twofish: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `xtea` | outside-module | XTEA: not an approved algorithm of the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `xts` | outside-module | XTS: the module doesn't implement it | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `x-hkdf` | outside-module | HKDF implemented outside the module. From golang.org/x/crypto v0.51.0, Extract forwards to crypto/hkdf, but Expand and New still don't. | [source](https://github.com/golang/crypto/blob/v0.51.0/hkdf/hkdf.go) |
| `x-pbkdf2` | outside-module | PBKDF2 implemented outside the module. From golang.org/x/crypto v0.51.0, Key forwards to crypto/pbkdf2. | [source](https://github.com/golang/crypto/blob/v0.51.0/pbkdf2/pbkdf2.go) |
| `x-sha3` | outside-module | SHA-3 or Keccak implemented outside the module. From golang.org/x/crypto v0.44.0, the SHA-3 and SHAKE functions forward to crypto/sha3, but the legacy Keccak hashes don't. | [source](https://github.com/golang/crypto/blob/v0.44.0/sha3/legacy_hash.go) |
| `x-ed25519` | outside-module | Ed25519 implemented outside the module. From golang.org/x/crypto commit ea8f1a30c443 (June 2019), the package forwards to crypto/ed25519 on Go 1.13 and later. | [source](https://github.com/golang/crypto/commit/ea8f1a30c4438cc8b13f05538385ad8dc6049b43) |
| `protonmail-go-crypto` | outside-module | Part of a third-party cryptography module: outside the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `circl` | outside-module | Part of a third-party cryptography module: outside the module | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `hash-unknown` | unknown | The crypto.Hash isn't a known constant, so fipsy can't tell whether it's an approved hash. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |
| `register-hash` | unknown | RegisterHash replaces the implementation that (crypto.Hash).New returns for the hash, in the whole program, so fipsy can't tell which implementation those calls use. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/crypto.go) |
| `hash-registered` | unknown | (crypto.Hash).New returns the implementation registered last, and golang.org/x/crypto/sha3 before v0.44.0 may be in the build: its init registers its own SHA-3 for this hash. | [source](https://github.com/golang/crypto/blob/v0.43.0/sha3/hashes.go) |
| `gcm-nonce` | not-allowed | AES-GCM encryption with nonces the caller chooses isn't allowed. Use cipher.NewGCMWithRandomNonce, which generates them. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `gcm-unknown` | unknown | The AEAD has caller-chosen nonces, which aren't allowed for encryption. fipsy can't tell whether it only decrypts, because it leaves the function or is used other than by Seal and Open. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `cfb` | outside-module | CFB mode isn't an approved mode of the module. crypto/cipher implements it outside the module. | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `ofb` | outside-module | OFB mode isn't an approved mode of the module. crypto/cipher implements it outside the module. | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `mode-non-aes` | outside-module | The block isn't AES, so crypto/cipher runs the mode outside the module. The module provides CBC, CTR, and GCM only over AES. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/cipher) |
| `block-unknown` | unknown | fipsy can't tell whether the cipher.Block is AES from crypto/aes.NewCipher. Over another block, the mode runs outside the module, and Encrypt and Decrypt on an AES block are ECB. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ecb` | not-allowed | Calling Encrypt or Decrypt on an AES block directly is ECB, which isn't allowed for encryption or decryption. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hpke-id-unknown` | unknown | The HPKE algorithm ID isn't known statically, so fipsy can't tell whether it selects X25519 or ChaCha20-Poly1305, which aren't approved, or, with module v1.0.0 or v1.0.1, AES-GCM, which can't encrypt in approved mode. | [source](https://github.com/golang/go/tree/go1.27.5/src/crypto/hpke) |
| `hmac-key` | not-allowed | HMAC keys shorter than 112 bits (14 bytes) aren't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hmac-hash` | not-allowed | HMAC with a hash other than SHA-2 or SHA-3 isn't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hmac-unknown` | unknown | A value that decides whether this HMAC is allowed isn't known statically: the key length (at least 14 bytes) or the hash (SHA-2 or SHA-3). | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hkdf-secret` | not-allowed | HKDF secrets shorter than 112 bits (14 bytes) aren't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hkdf-hash` | not-allowed | HKDF with a hash other than SHA-2 or SHA-3 isn't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `hkdf-unknown` | unknown | A value that decides whether this HKDF is allowed isn't known statically: the secret length (at least 14 bytes) or the hash (SHA-2 or SHA-3). | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `pbkdf2-salt` | not-allowed | PBKDF2 salts shorter than 128 bits (16 bytes) aren't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `pbkdf2-hash` | not-allowed | PBKDF2 with a hash other than SHA-2 or SHA-3 isn't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `pbkdf2-key` | not-allowed | PBKDF2 derived keys shorter than 112 bits (14 bytes) aren't allowed. | [§2.7](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `pbkdf2-iterations` | not-allowed | PBKDF2 with fewer than 1,000 iterations isn't allowed. | [§2.7](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `pbkdf2-unknown` | unknown | A value that decides whether this PBKDF2 is allowed isn't known statically: the salt length (at least 16 bytes), the iteration count (at least 1,000), the key length (at least 14 bytes), or the hash (SHA-2 or SHA-3). | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rsa-key-size` | not-allowed | RSA keys shorter than 2048 bits or with an odd bit length aren't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rsa-multi-prime` | outside-module | RSA keys with other than two primes aren't FIPS 186-5 keys. crypto/rsa generates them outside the module. | [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/rsa/rsa.go) |
| `rsa-hash` | not-allowed | RSA signatures and OAEP with a hash other than SHA-2 or SHA-3, as the hash or as OAEP's mask (MGF1) hash, aren't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rsa-pss-salt` | not-allowed | RSA-PSS salts longer than the hash output aren't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rsa-pkcs1v15-encryption` | not-allowed | PKCS \#1 v1.5 encryption isn't an approved scheme. crypto/rsa pads outside the module and uses the module's RSA operation without its padding, which isn't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rsa-unknown` | unknown | A value that decides whether this RSA operation is allowed isn't known statically: the key size (at least 2048 bits, and even), the hash (SHA-2 or SHA-3), the PSS salt length (at most the hash size), or the padding. fipsy can't see the size of a key parsed or loaded at run time. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ecdsa-hash` | not-allowed | ECDSA signatures with a hash other than SHA-2 or SHA-3 aren't allowed. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ecdsa-unknown` | unknown | The signer options aren't known statically, so fipsy can't tell whether they name SHA-2 or SHA-3. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ed25519ctx` | not-allowed | Ed25519ctx, a context without Ed25519ph's SHA-512, isn't allowed for signing or verification. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `ed25519-unknown` | unknown | The options aren't known statically, so fipsy can't tell whether they select Ed25519ctx: a context without a hash. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rand-custom` | not-allowed | Keys and signatures need randomness from the module's DRBG, which only crypto/rand.Reader provides, and Go uses the caller's random source here. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `rand-unknown` | unknown | Keys and signatures need randomness from the module's DRBG, which only crypto/rand.Reader provides. fipsy can't tell whether this random source is crypto/rand.Reader, or, for a package that's in no scanned program, whether cryptocustomrand=1 makes Go use it. | [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `key-math-rand` | not-allowed | math/rand or math/rand/v2 wrote into this key, secret, or salt, and neither is an approved RBG. SP 800-133 Rev. 2 requires a key made from random bits to get them from an approved RBG, and SP 800-132 §5.1 requires a PBKDF2 salt at least partly from one. | [SP 800-133 Rev. 2 §4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-133r2.pdf) |
| `key-constant` | unknown | This key, secret, or salt is a constant in the source. SP 800-133 Rev. 2 requires a key made from random bits to get them from an approved RBG, and SP 800-132 §5.1 requires a PBKDF2 salt at least partly from one. fipsy can't tell how a constant was made, and the certificate gives no assurance for keys loaded from outside the module. | [SP 800-133 Rev. 2 §4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-133r2.pdf) |
| `hash-implementation` | unknown | A type outside the standard library implements hash.Hash. If it's a cryptographic hash or MAC, it runs outside the module. fipsy can't tell whether it is, because checksums such as CRC-32 and xxHash implement hash.Hash too. | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `cipher-implementation` | unknown | A type outside the standard library implements cipher.Block, cipher.Stream, cipher.BlockMode, or cipher.AEAD, so it may be a cipher or mode that runs outside the module. fipsy can't tell what it computes. | [source](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) |
| `tls` | unassessed | crypto/tls isn't part of the module, and TLS isn't one of its approved services. The module provides approved algorithms for TLS 1.2 and 1.3 and the TLS KDFs in Table 6, and the Security Policy says no other part of TLS was tested (§2.11). In FIPS 140-3 mode, crypto/tls negotiates only TLS 1.2 and 1.3, with the module's AES-GCM and AES-CBC cipher suites, key exchanges built on the module's ECDH and ML-KEM, one of which, X25519MLKEM768, also uses X25519, which the module doesn't provide, and the module's signatures, for certificate chains it verifies itself. In TLS 1.2 it requires Extended Master Secret, the TLS 1.2 KDF that Table 6 lists, unless GODEBUG has fips140ems=0. It doesn't filter Encrypted Client Hello, whose HPKE can use X25519 and ChaCha20-Poly1305, or the program's own certificate keys. Outside FIPS 140-3 mode, crypto/tls can negotiate anything it implements. | [§2.11](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |
| `unassessed` | unassessed | No rule flags this use, but fipsy has no basis to classify it as an approved service of the module, so it hasn't judged it. | [source](https://yakdriver.github.io/fipsy/uses.html#classes) |

</details>

<details>
<summary>8 exempt types</summary>

These types implement an interface that a rule covers, but they aren't cryptography, or they only wrap cryptography that a rule classifies where it's made.

| Type | Rule | Reason | Source |
|---|---|---|---|
| `github.com/cespare/xxhash/v2.Digest` | `hash-implementation` | xxHash (XXH64), which its authors describe as a non-cryptographic hash. | [source](https://github.com/Cyan4973/xxHash) |
| `github.com/klauspost/compress/zstd/internal/xxhash.Digest` | `hash-implementation` | A copy of github.com/cespare/xxhash's xxHash (XXH64), a non-cryptographic hash. | [source](https://github.com/klauspost/compress/blob/v1.20.2/zstd/internal/xxhash/xxhash.go) |
| `github.com/ulikunitz/xz.crc32Hash` | `hash-implementation` | Writes the CRC-32 that it wraps, which xz makes with hash/crc32.NewIEEE, in little-endian order. | [source](https://github.com/ulikunitz/xz/blob/v0.5.15/crc.go) |
| `github.com/ulikunitz/xz.crc64Hash` | `hash-implementation` | Writes the CRC-64 that it wraps, which xz makes with hash/crc64.New, in little-endian order. | [source](https://github.com/ulikunitz/xz/blob/v0.5.15/crc.go) |
| `github.com/ulikunitz/xz.noneHash` | `hash-implementation` | xz's "none" check, which computes nothing and returns its input unchanged. | [source](https://github.com/ulikunitz/xz/blob/v0.5.15/none-check.go) |
| `github.com/aliyun/aliyun-oss-go-sdk/oss.digest` | `hash-implementation` | CRC-64, computed with hash/crc64.Update. | [source](https://github.com/aliyun/aliyun-oss-go-sdk/blob/v2.2.7/oss/crc.go) |
| `golang.org/x/crypto/ssh.truncatingMAC` | `hash-implementation` | Truncates the output of an HMAC that ssh makes with crypto/hmac.New, a use fipsy classifies where it's made. | [source](https://github.com/golang/crypto/blob/v0.59.0/ssh/mac.go) |
| `golang.org/x/crypto/ssh.noneCipher` | `cipher-implementation` | SSH's "none" cipher, which copies its input unchanged. | [source](https://github.com/golang/crypto/blob/v0.59.0/ssh/cipher.go) |

</details>

## Results

### Build settings

#### `fail`

DefaultGODEBUG: `fips140=on`

No build findings.

### Findings

Every use whose class is a finding, or that the policy fails on, by position, the scanned packages' first. Evidence: referenced, and reachable for a dependency's use that an entry point reaches.

| Location | Class | Rule | Use | Finding | Reach | Waived |
|---|---|---|---|---|---|---|
| `main.go:21:7` | `unknown` | `hmac-unknown` | `crypto/hmac.New` with `key: key` | A value that decides whether this HMAC is allowed isn't known statically: the key length (at least 14 bytes) or the hash (SHA-2 or SHA-3). [Table 8](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) |  |  |
| `main.go:22:6` | `outside-module` | `md5` | `crypto/md5.Sum` | MD5: not an approved algorithm of the module [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |  |  |
| `main.go:23:7` | `outside-module` | `sha1` | `crypto/sha1.Sum` | SHA-1: not an approved algorithm of the module [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |  | protocol |
| `example.com/dep@v0.1.0/dep.go:13:47` | `outside-module` | `md5` | `crypto/md5.Sum` | MD5: not an approved algorithm of the module [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) | reachable |  |

### Findings by feature

The failing uses, by the package of the owner's code that brings each one in: a scanned package's own, or for a dependency's use, the last package of the owner's on its path, or the first package of a path that starts in a dependency. The JSON report gives each use's `feature`.

| Package | Failing | `not-allowed` | `outside-module` | `unknown` |
|---|---|---|---|---|
| `fail` | 3 | 0 | 2 | 1 |

### Dependency paths

A shortest path from an entry point to each dependency finding. An unproven use starts from code fipsy can't follow, or has no path when fipsy has no summary of its function.

- `example.com/dep@v0.1.0/dep.go:13:47`, `crypto/md5.Sum`: `fail.main` → `example.com/dep.Checksum`

### Unreachable dependency uses

A dependency's uses that no entry point reaches, by module. They don't fail. The JSON report gives each use's position.

| Module | Class | Function | Uses |
|---|---|---|---|
| `example.com/dep@v0.1.0 => ./dep` | `outside-module` | `crypto/sha1.Sum` | 1 |

### Uses through an implementation

None.

### Guarded uses

Uses, in the scanned packages or a dependency, that run only outside FIPS 140-3 mode, by module and the `crypto/fips140.Enabled()` guard that skips them. They don't fail. The JSON report gives each use's position and path.

| Module | Class | Function | Guard | Uses |
|---|---|---|---|---|
| `example.com/dep@v0.1.0 => ./dep` | `outside-module` | `crypto/sha1.New` | `example.com/dep.fips140.Enabled@dep.go:20:5` | 1 |

### Argument traces

Where each argument of a call that argument checks read came from: the argument at the call, then the value assigned to each local variable fipsy followed, to the expression that made it. Stopped says why fipsy didn't follow the last step, as for a parameter.

<details>
<summary>unknown: 2 arguments</summary>

| Location | Rule | Function | Argument | Trace | Stopped |
|---|---|---|---|---|---|
| `main.go:21:7` | `hmac-unknown` | `crypto/hmac.New` | hash | `sha256.New` at `main.go:21` |  |
| `main.go:21:7` | `hmac-unknown` | `crypto/hmac.New` | key | `key` at `main.go:21` ← `[]byte(os.Getenv("KEY"))` at `main.go:20` |  |

</details>

<details>
<summary>approved: 2 arguments</summary>

| Location | Rule | Function | Argument | Trace | Stopped |
|---|---|---|---|---|---|
| `main.go:27:7` | `shake-5581` | `crypto/sha3.SumSHAKE128` | data | `nil` at `main.go:27` |  |
| `main.go:27:7` | `shake-5581` | `crypto/sha3.SumSHAKE128` | length | `32` at `main.go:27` |  |

</details>

### Waiver problems

| Location | Rule | Problem |
|---|---|---|
| `example.com/dep@v0.1.0/dep.go:13:47` | `waiver-expired` | Waiver "old-md5" expired on 2026-06-30, so it doesn't waive crypto/md5.Sum. |
| `fipsy.hcl:3:1` | `waiver-unused` | Waiver "dependency-checksums" matches no use in the scanned packages or their dependencies. Its package, github.com/aws/aws-sdk-go-v2/service/internal/checksum, isn't in the build. |
| `main.go:22:6` | `waiver-expired` | Waiver "old-md5" expired on 2026-06-30, so it doesn't waive crypto/md5.Sum. |
| `main.go:24:2` | `waiver-unused` | The waiver matches no use: a waiver on its own line applies to the next line, and one after code to its line. |

### Approved uses

By package and function. The JSON report gives each use's position.

| Package | Rule | Function | Uses |
|---|---|---|---|
| `fail` | `sha256-5581` | `crypto/sha256.New` | 1 |
| `fail` | `sha256-5581` | `crypto/sha256.Sum256` | 1 |
| `fail` | `shake-5581` | `crypto/sha3.SumSHAKE128` | 1 |

### Unassessed uses

None.

## Exceptions

A waived use keeps its class and is listed under Results too. A waiver is a `//fipsy:waive` comment, which gives a category and a reason, or a waiver block in the config, which gives an owner and may expire. Expiry was checked against `2026-12-14`.

### Verified approved

None.

### Other waivers

Uses that aren't approved services, or that fipsy couldn't decide, which the program's owner accepts for the reason given.

| Waiver | Category | Reason | Owner | Expires | Use at | Use | Class |
|---|---|---|---|---|---|---|---|
| `main.go:23` | protocol | the \*peer\* needs SHA-1 \| &lt;b&gt;see&lt;/b&gt; \[ticket\](https://example.com) \`x\` | none: a comment |  | `main.go:23:7` | `crypto/sha1.Sum` | `outside-module` |

## Limitations

Each result names the kinds of evidence behind it. Each kind shows something different:

- **declared:** Build settings the go command records or computes: GOFIPS140, DefaultGODEBUG, the platform, cgo, tags, and GOEXPERIMENT. They don't show a GODEBUG set when the program runs.
- **referenced:** A reference to a cryptography function in the source of a scanned package or a dependency. By itself, it doesn't show whether the program reaches or calls it.
- **reachable:** A path in the source from an entry point to a dependency's use, through calls, function references, package variables, and the methods of the types the code uses. It overapproximates: the program may never take the path, for example because of its input or its configuration. A \`crypto/fips140.Enabled()\` guard is folded only as Scope says.

`approved` rests on the module's Security Policy and CAVP certificates. It says a use is an approved service of the module, not that the program runs in FIPS 140-3 mode: the build checks cover that. The certificate's caveat, under Scope, applies too.

Notes:

- GOFIPS140 can't be declared in source. The target's GOFIPS140 comes from --gofips140 or the go environment.
- Scans run the go command offline (GOPROXY=off, GONOPROXY=none, GOSUMDB=off, GOTOOLCHAIN=local), so modules and the toolchain must already be local.

## Reproduce

- **fipsy:** FIPSY
- **Go toolchain:** `go1.27.5`
- **Subject:** SUBJECT, `go.mod` sha256:`8acac60819a39d82d4573332ee9755d25b5148eed019d44b307012c8c7c5f2a7`; go.sum hashes for 0 of 1 dependency module, in the JSON report
- **Workspace:** `off`
- **Config:** `fipsy.hcl`, `fipsy.hcl` sha256:`cd3de6e07a20f18fb7e943e6930e778e41ff6a4a1f9d25264605153ac037ea82`
- **Policy:** fail on not-allowed, outside-module, unknown; test files excluded; required module `none`; entry points `auto` (main)

Run it in the directory the scan ran in, which is its `-C` directory if it had one: patterns and GOFLAGS paths are relative to it. Use the same source, config, and module cache. The scan runs offline, so the same inputs give the same report.

```sh
GOAMD64=v1 GOWORK=off CGO_ENABLED=0 GOEXPERIMENT='' GOFLAGS='' fipsy scan --format markdown --gofips140 v1.26.0-cd900eea --goos linux --goarch amd64 --tags '' --include-tests=false --entry-points auto --fail-on not-allowed,outside-module,unknown --date 2026-12-14 -- ./...
```

