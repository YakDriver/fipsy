# fipsy run report

fipsy gathers evidence about how a Go program uses cryptography and compares it with a FIPS 140-3 policy. It doesn't certify or validate the program. The Go Cryptographic Module is what CMVP validates. A program can use it, and only the program's owner can claim that it uses it correctly. This report is evidence for that claim, within the scope and limitations it states.

## Summary

**Subject:** SUBJECT.

**Result: fail.** The scan fails because:

- 2 failures under fips140=only fail a run check.

| Class | Meaning | Uses | Waived | Verified | Unreachable | Guarded | Through an implementation | Fails unwaived |
|---|---|---|---|---|---|---|---|---|
| `not-allowed` | A module algorithm used in a way the Security Policy forbids. | 0 | 0 | 0 | 0 | 0 | 0 | no |
| `outside-module` | Cryptography the module doesn't provide. | 4 | 0 | 0 | 0 | 0 | 0 | no |
| `unknown` | A value that decides the class isn't known statically. | 1 | 0 | 0 | 0 | 0 | 0 | no |
| `unassessed` | No rule flags the use, and fipsy has no basis to call it approved. | 1 | 0 | 0 | 0 | 0 | 0 | no |
| `approved` | An approved service of the module, with every deciding argument known and allowed. | 2 | 0 | 0 | 0 | 0 | 0 | never |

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

- **Source of 3 packages.** The packages matching the patterns. Uses are references in their source to functions of crypto, the packages below it, and golang.org/x/crypto, and to third-party cryptography that a rule covers. A use no rule flags is unassessed. A use here counts whether or not the program reaches it.
- **Source of 0 dependency packages.** The other non-standard packages in the build, with the same rules. A dependency's use counts only when the entry points can reach it: the exported functions, variables, and types of 3 packages that other modules can import, and the initialization of every package they link. A function is reachable when reachable code calls it or refers to it, or uses a type that has it as a method or contains one that does. A use only code fipsy can't follow reaches, such as a //go:linkname or cgo //export function, is unproven and counts.
- **Replacements of crypto/rand.Reader.** crypto/rand.Reader is the module's DRBG unless code replaces it. A program keeps it when no package it links outside the standard library assigns to it, takes its address, or names it in a //go:linkname or //go:linknamestd directive, an assembly file, or a header that one includes, and it doesn't link plugin. A package with a .syso object, or an assembly header fipsy can't find, counts as replacing it. With -overlay, -asmflags, -toolexec, or -linkshared, which build more than the files on disk show, or with -buildmode=plugin or shared, whose host programs fipsy doesn't see, no program counts as keeping it. A use that Go gives crypto/rand.Reader is approved only when every program that links it keeps it.
- **Registrations of crypto.Hash implementations.** (crypto.Hash).New returns the implementation registered last for the hash, which for SHA-2 and SHA-3 is the standard library's, from the module, unless code registers another. A program keeps a hash when no package it links outside the standard library calls crypto.RegisterHash for it, refers to RegisterHash in any other way, such as a call whose hash fipsy can't name or a function value, or names a symbol of package crypto in a //go:linkname or //go:linknamestd directive, an assembly file, or a header that one includes, and it doesn't link plugin. A package with a .syso object, or an assembly header fipsy can't find, counts as registering every hash, and with the build flags that keep a program from counting as keeping crypto/rand.Reader, none counts as keeping one. A use that hashes through (crypto.Hash).New is approved only when every program that links it keeps the hash, and its package imports, directly or not, the standard library package that registers the hash, such as crypto/sha256, so that package initializes first. Until then (crypto.Hash).New panics.

### Not covered

- **Whether a use runs.** Reachable means a path exists in the source, not that the program takes it. The path can depend on input or configuration. A fips140.Enabled() guard is folded only as FIPS 140-3 mode guards says.
- **Build settings.** No main package matches the patterns. A library's importer builds the program, so its build settings, such as DefaultGODEBUG, are the importer's to check.
- **Test files.** Tests don't ship, so their uses aren't reported by default. --include-tests adds them.
- **//go:debug directives in test files.** They affect only test binaries.
- **FIPS 140-3 mode guards.** A library's importer chooses whether it runs in FIPS 140-3 mode, so fipsy follows both branches of a crypto/fips140.Enabled() guard.
- **Other ways to replace crypto/rand.Reader or a registered hash.** C code, and code that a plugin loads, isn't read. A package that fails to load stops the scan.
- **Runtime GODEBUG.** A GODEBUG=fips140=off in the program's environment turns FIPS 140-3 mode off, and fips140ems=0 there, or set with os.Setenv, lets TLS 1.2 skip Extended Master Secret in FIPS 140-3 mode. Build info doesn't show either, and fipsy doesn't look for os.Setenv.
- **Operating system versions and hardware.** fipsy checks GOOS and GOARCH only. The Security Policy also lists operating system versions and hardware.

<details>
<summary>3 packages in 1 module</summary>

Modules:

- `example.com/run`

Packages:

- `example.com/run/app`
- `example.com/run/panics`
- `example.com/run/testonly`

</details>

## Criteria

fipsy applied 0 build checks, 81 rules, and 24 approved services for module `v1.26.0`. Each cites its primary source.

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
<summary>0 build checks</summary>

| ID | Level | Check | Source |
|---|---|---|---|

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
<summary>2 run checks</summary>

| ID | Level | Check | Source |
|---|---|---|---|
| `observed-approved` | fail | A panic under GODEBUG=fips140=only has its call site at an approved use, so the run rejected what fipsy approves. | [source](https://go.dev/doc/security/fips140#the-fips140-godebug-option) |
| `observed-unexplained` | fail | A failure under GODEBUG=fips140=only, outside test code, that no use explains: no use of the failing package, or of an algorithm it names, is anything but approved. | [source](https://go.dev/doc/security/fips140#the-fips140-godebug-option) |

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

No main package matches the patterns. A library's importer chooses its build settings.

### Findings

Every use whose class is a finding, or that the policy fails on, by position, the scanned packages' first. Evidence: referenced, and reachable for a dependency's use that an entry point reaches.

| Location | Class | Rule | Use | Finding | Reach | Waived |
|---|---|---|---|---|---|---|
| `app/app.go:13:17` | `outside-module` | `sha1` | `crypto/sha1.New` | SHA-1: not an approved algorithm of the module [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |  |  |
| `app/app.go:19:14` | `outside-module` | `sha1` | `crypto/sha1.New` | SHA-1: not an approved algorithm of the module [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |  |  |
| `app/app.go:30:12` | `outside-module` | `sha1` | `crypto/sha1.Sum` | SHA-1: not an approved algorithm of the module [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |  |  |
| `panics/panics.go:11:12` | `unknown` | `key-constant` | `crypto/hmac.New` with `key: a constant` | This key, secret, or salt is a constant in the source. SP 800-133 Rev. 2 requires a key made from random bits to get them from an approved RBG, and SP 800-132 §5.1 requires a PBKDF2 salt at least partly from one. fipsy can't tell how a constant was made, and the certificate gives no assurance for keys loaded from outside the module. [SP 800-133 Rev. 2 §4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-133r2.pdf) |  |  |
| `panics/panics.go:11:21` | `outside-module` | `sha1` | `crypto/sha1.New` | SHA-1: not an approved algorithm of the module [source](https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go) |  |  |

### Findings by feature

No use fails.

### Dependency paths

No dependency finding.

### Unreachable dependency uses

None.

### Uses through an implementation

None.

### Guarded uses

None.

### Argument traces

Where each argument of a call that argument checks read came from: the argument at the call, then the value assigned to each local variable fipsy followed, to the expression that made it. Stopped says why fipsy didn't follow the last step, as for a parameter.

<details>
<summary>unknown: 2 arguments</summary>

| Location | Rule | Function | Argument | Trace | Stopped |
|---|---|---|---|---|---|
| `panics/panics.go:11:12` | `key-constant` | `crypto/hmac.New` | hash | `sha1.New` at `panics/panics.go:11` |  |
| `panics/panics.go:11:12` | `key-constant` | `crypto/hmac.New` | key | `[]byte("0123456789abcdef")` at `panics/panics.go:11` |  |

</details>

<details>
<summary>unassessed: 1 argument</summary>

| Location | Rule | Function | Argument | Trace | Stopped |
|---|---|---|---|---|---|
| `app/app.go:37:20` | `unassessed` | `crypto/aes.NewCipher` | key | `make([]byte, 16)` at `app/app.go:37` |  |

</details>

<details>
<summary>approved: 1 argument</summary>

| Location | Rule | Function | Argument | Trace | Stopped |
|---|---|---|---|---|---|
| `app/app.go:41:22` | `aes-5581` | `crypto/cipher.NewGCM` | cipher | `block` at `app/app.go:41` ← `aes.NewCipher(make([]byte, 16))` at `app/app.go:37` |  |

</details>

### Run under fips140=only

fipsy read a saved run from `disagree.json`. **The stream doesn't record its environment, so GODEBUG=fips140=only is assumed, not verified.** Evidence: observed.

| Package | Result | Note |
|---|---|---|
| `example.com/run/app` | panic | Its later tests and its coverage are missing. |

Uses by class and what the run showed of them. A failed use is a panic's call site. A reached use ran, and no failure matched it, which doesn't show it passed: an error has no stack, so it matches no use.

| Class | Failed | Reached | Not reached | Unknown |
|---|---|---|---|---|
| `not-allowed` | 0 | 0 | 0 | 0 |
| `outside-module` | 0 | 2 | 0 | 2 |
| `unknown` | 0 | 0 | 0 | 1 |
| `unassessed` | 0 | 0 | 0 | 1 |
| `approved` | 1 | 0 | 0 | 1 |

| Kind | Package | Tests | At | Message | Use or candidates | Run check |
|---|---|---|---|---|---|---|
| error | `example.com/run/app` | TestSwallowed | `app/app_test.go:16` | crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode, use NewGCMWithRandomNonce | Candidates: app/app.go:41:22 aes-5581 (approved). Expected: fips140=only rejects this even where the Security Policy allows it (gcm-nonce). | none |
| error | `example.com/run/app` | TestErrors | `app/app_test.go:11` | crypto/dsa: use of DSA is not allowed in FIPS 140-only mode | Candidates: none. | **fail** `observed-unexplained` |
| panic | `example.com/run/app` | TestSum | `app/app.go:24` | crypto/sha256: use of SHA-256 is not allowed in FIPS 140-only mode | `app/app.go:24:14` `sha256-5581` (approved) | **fail** `observed-approved` |

1 test failed without a fips140=only message, which fipsy can't attribute.

### Waiver problems

None.

### Approved uses

By package and function. The JSON report gives each use's position.

| Package | Rule | Function | Uses |
|---|---|---|---|
| `example.com/run/app` | `aes-5581` | `crypto/cipher.NewGCM` | 1 |
| `example.com/run/app` | `sha256-5581` | `crypto/sha256.Sum256` | 1 |

### Unassessed uses

By package and function. The JSON report gives each use's position.

| Package | Rule | Function | Uses |
|---|---|---|---|
| `example.com/run/app` | `unassessed` | `crypto/aes.NewCipher` | 1 |

## Exceptions

No use is waived.

## Limitations

Each result names the kinds of evidence behind it. Each kind shows something different:

- **declared:** Build settings the go command records or computes: GOFIPS140, DefaultGODEBUG, the platform, cgo, tags, and GOEXPERIMENT. They don't show a GODEBUG set when the program runs.
- **referenced:** A reference to a cryptography function in the source of a scanned package or a dependency. By itself, it doesn't show whether the program reaches or calls it.
- **reachable:** A path in the source from an entry point to a dependency's use, through calls, function references, package variables, and the methods of the types the code uses. It overapproximates: the program may never take the path, for example because of its input or its configuration. A \`crypto/fips140.Enabled()\` guard is folded only as Scope says.
- **observed:** A panic under GODEBUG=fips140=only whose call site is the use. It underapproximates: a run shows only what its tests execute, an error has no stack, so it gives a use no evidence, and code can swallow an error. Go describes fips140=only as a best-effort testing mode that may have false positives or false negatives.

`approved` rests on the module's Security Policy and CAVP certificates. It says a use is an approved service of the module, not that the program runs in FIPS 140-3 mode: the build checks cover that. The certificate's caveat, under Scope, applies too.

Notes:

- GOFIPS140 can't be declared in source. The target's GOFIPS140 comes from --gofips140 or the go environment.
- Scans run the go command offline (GOPROXY=off, GONOPROXY=none, GOSUMDB=off, GOTOOLCHAIN=local), so modules and the toolchain must already be local.
- fips140=only rejects some operations with an error, which has no stack, so fipsy can't tell which use failed: it lists candidates, and only a panic's call site gives a use observed evidence.
- A run underapproximates: it shows only what its tests execute, a panic ends its test binary, and code can swallow an error.
- The run was read from a saved go test -json stream, which doesn't record its environment, so fipsy assumes it ran under GODEBUG=fips140=only. A run without it has no fips140=only failures.
- A test binary that panicked or didn't build wrote no coverage. A use in a block that no binary counted is unknown, not not-reached, when it's in that binary's package, or in any package when the tests ran with -coverpkg.
- Uses with findings that ran without a matched failure, which doesn't show they passed, since code can swallow an error: sha1 (2).

## Reproduce

- **fipsy:** FIPSY
- **Go toolchain:** `go1.27.5`
- **Subject:** SUBJECT, `go.mod` sha256:`298f00a8f9cc7b54c8d30ca14e383dbe1d70422acb9e793d7876efdb9009a49f`; go.sum hashes for 0 of 0 dependency modules, in the JSON report
- **Workspace:** `off`
- **Config:** `none`
- **Policy:** fail on no class; test files excluded; required module `none`; entry points `auto` (exported)

Run it in the directory the scan ran in, which is its `-C` directory if it had one: patterns, GOFLAGS paths, and the stream and profile paths are relative to it, and the tests run there. Use the same source, config, and module cache. The scan runs offline, so the same inputs, stream, and profile give the same report. Tests needn't give the same stream twice, so to repeat a report, save the stream with `--save` and read it with `--from`.

```sh
GOAMD64=v1 GOWORK=off CGO_ENABLED=0 GOEXPERIMENT='' GOFLAGS='' fipsy run --format markdown --gofips140 v1.26.0-cd900eea --goos linux --goarch amd64 --tags '' --include-tests=false --entry-points auto --fail-on '' --date 2026-12-14 --coverprofile disagree.cover --from disagree.json ./...
```

