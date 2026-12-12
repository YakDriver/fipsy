# Research: FIPS 140-3 and Go programs

Status: notes as of 2026-12-10, measured with Go 1.27.5 on darwin/arm64. Primary sources are linked inline. Claims from secondary sources are marked as such.

## Findings that drive the design

- **Installing Go 1.27.5 turns nothing on.** A program uses the validated module only when built with `GOFIPS140` set. The Security Policy's own check is that `go version -m` shows `build GOFIPS140=v1.26.0-cd900eea` ([SP 5581 §11.1][sp5581]).
- **`GOFIPS140=certified` on Go 1.27.5 selects v1.0.0, not v1.26.0.** Measured: `certified` resolves to `v1.0.0-c2097c7c` and `inprocess` to `v1.26.0-cd900eea`, from `$GOROOT/lib/fips140/*.txt`. Aliases change only in major Go releases ([go.dev][godoc]), so v1.26.0 can hold certificate #5581 while `certified` still means v1.0.0 (certificate #5247).
- **A runtime environment variable can switch FIPS mode off.** Measured: a `GOFIPS140=v1.26.0` binary reports `fips140.Enabled() == true`, and `false` when run with `GODEBUG=fips140=off`. Build settings alone don't prove the deployed program runs in FIPS mode.
- **The module allows no non-approved algorithms in approved mode.** Both "Non-Approved, Allowed" categories are N/A in the Security Policy ([SP 5581 §2.5][sp5581]). MD5, SHA-1, DES, RC4, DSA, X25519, ChaCha20-Poly1305, and every third-party implementation are outside the validation boundary.
- **An approved algorithm can still be used in a way that isn't allowed.** Table 8 of the Security Policy lists them: AES through raw `Block.Encrypt`/`Decrypt` (ECB), GCM with caller-chosen nonces, HMAC keys under 112 bits, PBKDF2 salts under 128 bits, RSA under 2048 bits or with odd lengths, a non-approved DRBG for key or signature generation, and others. Static analysis can see many of these when the values are constants.
- **`GODEBUG=fips140=only` is useful evidence, not proof.** Go calls it best effort, for testing only, with possible false positives and negatives ([go.dev][godoc]). It panics on non-security uses such as checksums, and it misses rules: it accepts PBKDF2 with 1 iteration although the Security Policy requires at least 1,000.
- **Dependencies hold most of the crypto.** In terraform-provider-aws, 13 non-module crypto packages are imported by packages in 9 modules, the provider included. The one security use found so far is third-party: OpenPGP encryption of IAM and Lightsail secrets through `github.com/ProtonMail/go-crypto`.
- **No existing tool combines module-version-aware rules, dependency reachability, and recorded waivers.** gosec, depguard, CodeQL, and Semgrep check first-party code against weak-crypto lists. CBOMkit inventories crypto. Go's runtime mode checks only the paths a run exercises.

## 1. What FIPS 140-3 is

[FIPS 140-3][fips1403] (effective 2019-09-22) sets security requirements for cryptographic modules. It defers to ISO/IEC 19790:2012 for the requirements and ISO/IEC 24759 for the test methods, with changes from NIST SP 800-140A through 140F:

| Publication | Covers |
|---|---|
| SP 800-140A | Documentation requirements |
| SP 800-140B | Security Policy requirements |
| SP 800-140C | Approved security functions (algorithms) |
| SP 800-140D | Approved sensitive security parameter (SSP) generation and establishment |
| SP 800-140E | Approved authentication mechanisms |
| SP 800-140F | Approved non-invasive attack mitigation test metrics |

The requirements cover 11 areas, and every Security Policy follows them: module specification, interfaces, roles and services, software security, operational environment, physical security, non-invasive security, SSP management, self-tests, life-cycle assurance, and mitigation of other attacks. Modules are validated at security levels 1 to 4.

Two programs do the testing. CAVP tests algorithm implementations. CMVP validates whole modules through accredited labs and issues a certificate with a status (Active, Historical, Revoked) and a sunset date ([CMVP][cmvp]). FIPS 140-2 certificates moved to the Historical list on 2026-09-21 ([CMVP][cmvp]).

Programs aren't validated. Federal systems, and FedRAMP through NIST SP 800-53 control SC-13 (not yet checked against the control text), require that cryptography protecting sensitive data come from a validated module operated in its approved mode. "FIPS compliant" in practice means "uses a validated module, as its Security Policy says, for every security function." A tool can gather evidence for that claim but can't make it.

## 2. What a Go program has to do

| Obligation | Source | Can a tool check it? |
|---|---|---|
| Build against an unmodified validated module version | [SP 5581 §11.1][sp5581] | Yes. `debug/buildinfo` records `GOFIPS140=<version>-<hash>`. |
| Use a module whose certificate is Active | [Cert #5581][cert5581]: Active, sunset 2031-11-12 | Yes, with shipped data that records when it was checked. |
| Run on a tested or vendor-affirmed operational environment | [SP 5581 §2.2, §6.1][sp5581] | Partly. `GOOS`/`GOARCH` are in build info. The OS version and hypervisor aren't. FIPS mode isn't supported on OpenBSD, Wasm, AIX, or 32-bit Windows ([go.dev][godoc]). |
| Run in FIPS mode | [go.dev][godoc] | Partly. `DefaultGODEBUG=fips140=on` is in build info, but the runtime `GODEBUG` can override it (measured). Deployment manifests would have to be scanned too. |
| Use approved services with allowed parameters | [SP 5581 §2.5 Table 8, §2.7][sp5581] | Partly. Constants and known functions statically; other values are `unknown`. |
| Use no algorithm outside the module for a security function | [SP 5581 §2.5][sp5581] | Inventory yes. Whether a use is a security function needs a person. |
| Ensure the quality of externally loaded keys | Certificate caveat: "No assurance of minimum security of SSPs ... that are externally loaded" ([cert #5581][cert5581]) | No. A tool can list the key import call sites. |
| Follow algorithm transitions (minimum 112-bit strength, retirement dates) | [SP 800-131A Rev. 2][sp131ar2] | Yes, as policy data with dates. |
| Self-tests and integrity checks | [SP 5581 §10][sp5581] | Nothing to check. The module runs them when FIPS mode is on. |

### Legacy use and direction

SP 800-131A Rev. 2 allows some algorithms for "legacy use" only: processing data that was already protected, such as Triple-DES decryption or SHA-1 signature verification ([SP 800-131A Rev. 2][sp131ar2]). Direction matters for policy. In a Go program the question is narrower, because the Go module doesn't implement Triple-DES or SHA-1 at all. Legacy decryption with `crypto/des` runs outside the module whatever its direction. Direction still matters inside the module (RSA and ECDSA verification) and for future retirement dates.

## 3. The Go Cryptographic Module

The module is the `crypto/internal/fips140/...` tree of the standard library. Public packages such as `crypto/ecdsa` and `crypto/rand` call into it ([go.dev][godoc]).

| Version | Frozen from | Available in | Certificates |
|---|---|---|---|
| v1.0.0 | Go 1.24 | Go 1.24.8, 1.25.2, 1.26 | CMVP #5247, CAVP A6650 and A8668 |
| v1.0.1 | v1.0.0, for js/wasm | [geomys.org/fips140-wasm](https://geomys.org/fips140-wasm) | CMVP #5247 |
| v1.26.0 | Go 1.26 | Go 1.26.12, 1.27.5, 1.28 | CMVP #5581, CAVP A8028, ESV E318 |

Each Security Policy names the exact `GOFIPS140` value build info must show: `v1.0.0-c2097c7c`, `v1.0.1`, and `v1.26.0-cd900eea` ([SP 5247 §11.1][sp5247], [SP 5581 §11.1][sp5581]). Earlier Go releases ship earlier iterations of the same version with a different suffix, and those aren't the validated source. Table 2 of each policy lists the platforms with a tested module binary: darwin/arm64, freebsd/amd64, linux/amd64, arm, arm64, mips64, ppc64le, and s390x, and windows/amd64 and arm64. v1.0.1 adds js/wasm, which needs the module and its source passed to `run()` at startup. That is narrower than go.dev's statement that FIPS mode doesn't support Wasm. Building with `GOFIPS140` also adds a build tag, such as `fips140v1.26`, to `-tags` in build info.

`debug/buildinfo` can't read a Wasm module. The Go linker puts the build info blob in its own section, and the Wasm linker copies only the rodata, types, function descriptor, module data, pclntab, noptrdata, and data sections into the module, so the blob never reaches it ([`cmd/link/internal/wasm/asm.go`, `asmb`](https://github.com/golang/go/blob/go1.27.5/src/cmd/link/internal/wasm/asm.go), [go.dev/issue/73741](https://go.dev/issue/73741), open with an unmerged CL). The module info string that `runtime/debug.ReadBuildInfo` returns is still in the data section, framed by the sentinels in [`cmd/go/internal/modload/build.go`](https://github.com/golang/go/blob/go1.27.5/src/cmd/go/internal/modload/build.go), and the Go version is in the `producers` custom section. Measured with Go 1.27.5 on a hello program for `js/wasm` and `wasip1/wasm`, with and without `-ldflags=-s -w`: the module info string appears once, with `GOFIPS140`, `GOOS`, and `GOARCH`, and the pclntab parses once the data segments are placed at their memory offsets.

Older versions stay available until a newer version is certified, and are removed after that ([go.dev][godoc]). v1.26.0 is now certified, so v1.0.0 is due for removal.

**Build and run settings** ([go.dev][godoc], measured):

- `GOFIPS140` selects the module at build time: `off` (default), `latest`, `v1.0.0`, `v1.26.0`, `inprocess`, `certified`. Any value but `off` sets `DefaultGODEBUG=fips140=on`.
- The runtime `GODEBUG=fips140` setting is `off`, `on`, or `only`.
- `crypto/fips140` exposes `Enabled`, `Enforced`, `Version`, and, since Go 1.26, `WithoutEnforcement(f)`, which turns off `only` enforcement while `f` runs. The service indicator that the Security Policy defines as the approved-mode signal is internal (`crypto/internal/fips140.ServiceIndicator`). Programs and tools can't read it.
- Go+BoringCrypto (`GOEXPERIMENT=boringcrypto`) is incompatible with the native module and is meant to be removed ([go.dev][godoc]).

**Approved algorithms** in v1.26.0 ([cert #5581][cert5581]): AES-CBC, AES-CMAC, AES-CTR, AES-GCM, Counter and HMAC DRBG, SHA-2 and SHA-3 (all sizes), SHAKE and cSHAKE, HMAC with SHA-2 and SHA-3, ECDSA and deterministic ECDSA (FIPS 186-5), EdDSA, RSA key generation and signatures (FIPS 186-5), KAS-ECC-SSC, KTS-IFC, HKDF and other SP 800-56C and SP 800-108 KDFs, PBKDF, SSH KDF, TLS 1.2 and 1.3 KDFs, ML-KEM, and ML-DSA. SHA-1 isn't on the list.

**Not allowed** ([SP 5581 Table 8][sp5581], summarized):

| Algorithm | Not allowed when |
|---|---|
| AES ECB | `Block.Encrypt` or `Block.Decrypt` is used directly for encryption or decryption |
| AES GCM | The caller chooses the nonce for encryption |
| GHASH | Used for MAC generation |
| Ed25519ctx | Any use |
| HKDF | The secret is shorter than 112 bits, or the hash isn't approved |
| HMAC | The key is shorter than 112 bits, or the hash isn't approved |
| PBKDF | The salt is shorter than 128 bits, or the hash isn't approved |
| TLS KDF, SSH KDF | The hash isn't approved |
| RSA | Keys under 2048 bits or of odd length; a non-approved hash; public exponent under 65537; no padding; a non-approved DRBG; primes of different lengths; a PSS salt longer than the hash |
| ECDH | A non-approved DRBG |
| ECDSA | A non-approved DRBG, or a non-approved hash |

**Algorithm-specific rules** ([SP 5581 §2.7][sp5581]):

- PBKDF2 needs a salt of at least 128 bits, a derived key of at least 112 bits, and at least 1,000 iterations. Keys derived from passwords may be used only for storage.
- AES-GCM encryption is approved only through nonce-generating APIs: `SealWithRandomNonce` (`cipher.NewGCMWithRandomNonce`), and the TLS, SSH, QUIC, HPKE, and counter-nonce constructions. A key may encrypt at most 2^32 messages with random nonces.
- ML-KEM callers must confirm ownership of static public keys, use ephemeral keys once, and pick a parameter set suited to the security strength.

**TLS in FIPS mode** (`crypto/tls/defaults_fips140.go`, Go 1.27.5): `crypto/tls` drops anything not approved, without an error. It allows TLS 1.2 and 1.3; the curves P-256, P-384, P-521, the hybrids X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024, and MLKEM1024; four AES-GCM and two AES-CBC-SHA256 suites for TLS 1.2; AES-GCM for TLS 1.3; and certificates with RSA keys of at least 2048 bits, NIST-curve ECDSA, Ed25519, or ML-DSA. A config that lists only non-approved options fails at handshake time.

## 4. Runtime enforcement: `fips140=only`

Under `only`, non-approved operations return an error or panic. In Go 1.27.5, 23 non-test stdlib files call `fips140only.Enforced()`. `crypto/internal/fips140only/fips140only_test.go` is the most precise list of what `only` rejects:

- **Panics:** MD5 and SHA-1 (`Sum`, and `Sum` on a hash from `New`), CFB and OFB, CBC or CTR over a non-AES block, HMAC with a key under 112 bits or a non-approved hash, and DSA verification.
- **Errors:** DES, Triple-DES, RC4, ChaCha20-Poly1305 (from `x/crypto`), `cipher.NewGCM` and the other caller-nonce GCM constructors, X25519 (including in HPKE), DSA generation and signing, RSA multi-prime keys, RSA under 2048 bits or with odd sizes, SHA-1 in RSA signatures and OAEP, PBKDF2 with a salt under 16 bytes or a key under 14 bytes, HKDF with a secret under 14 bytes, any `rand.Prime` call, Ed25519ctx, and a custom `io.Reader` as the random source for RSA-PSS signing and OAEP encryption.
- **Depends on `cryptocustomrand`:** since Go 1.26, most crypto APIs ignore a caller's random `io.Reader` and use the system source, unless `GODEBUG=cryptocustomrand=1` ([godebug history](https://go.dev/doc/godebug)). With the default, a custom reader for RSA or ECDSA key generation, ECDSA signing, and ECDH key generation is ignored and allowed. With `cryptocustomrand=1`, it's an error. A static rule about non-approved DRBGs has to depend on the Go version and this setting.
- **Allowed:** `cipher.NewGCMWithRandomNonce`, the NIST curves, Ed25519 and Ed25519ph, ML-KEM, and the hybrid `MLKEM768X25519` in HPKE.
- **Post-quantum, by module** (measured with Go 1.27.5, under both `fips140=on` and `only`):
  - ML-KEM-768 and ML-KEM-1024 (`crypto/mlkem`) run with v1.0.0 and v1.26.0. Both Security Policies approve them.
  - ML-DSA (`crypto/mldsa`) runs with v1.26.0. With v1.0.0, `crypto/mldsa` is a stub (`mldsa_fips140v1.0.go`, build tag `fips140v1.0`): `GenerateKey`, `NewPrivateKey`, `NewPublicKey`, and `Verify` return `mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0` in every mode. No key can be made, so the stub's key methods, which panic, never run. Security Policy 5247 doesn't list ML-DSA.
  - HPKE by ID, under `only` with both modules: every KEM runs but DHKEM(X25519) (`0x0020`), and every KDF runs (HKDF-SHA256, -SHA384, -SHA512, SHAKE128, SHAKE256).
  - HPKE's hybrid `MLKEM768X25519` runs under `only` with both modules, though X25519 alone doesn't. With v1.0.0, HPKE's AES-GCM AEADs fail under `only` for sealing and opening alike, because `aead_fips140v1.0.go` builds them with `cipher.NewGCM`. From v1.26.0 they use the module's `NewGCMForHPKE`, which Security Policy 5581 lists (IG C.H scenario 5) and 5247 doesn't.

Measured: a probe program panics with `crypto/md5: use of MD5 is not allowed in FIPS 140-only mode`.

What `only` can't tell you:

- **Unexercised paths.** Only code that tests or runs reach is checked.
- **Security or not.** MD5 for an S3 checksum panics the same way as MD5 for a password.
- **Some rules.** It accepts PBKDF2 with 1 iteration. The Security Policy minimum is 1,000.
- **Code that opts out.** `fips140.WithoutEnforcement` disables `only`. Every call to it is a waiver written in code, and a tool should list them.

The ecosystem has adapted to `only`, and the adaptations are evidence a tool has to model:

- `golang.org/x/crypto` v0.59.0 `ssh/cipher.go`: SSH AES-GCM uses caller-chosen nonces, so it works under `on` but not `only`. When `fips140.Enabled()`, the package removes ChaCha20-Poly1305, RC4, and SHA-1 `ssh-rsa` from its defaults.
- `github.com/aws/aws-sdk-go-v2` v1.48.0 `aws/transport/http/client.go`: the SDK says Go's default curve preferences lead with X25519, which fails every handshake under `only`. When `fips140.Enabled()`, it restricts the default transport to the NIST curves.

## 5. Dependencies

### How crypto reaches a dependency

1. **Stdlib APIs backed by the module.** Classify by the stdlib function and its arguments.
2. **`x/crypto` wrappers.** In v0.59.0, `sha3`, `hkdf`, `pbkdf2`, `ed25519`, and `curve25519` import their stdlib counterparts. Classify by the stdlib function they forward to. `curve25519` forwards to X25519, which is outside the module.
3. **FIPS-aware code.** `x/crypto/ssh` and the AWS SDK branch on `fips140.Enabled()`. Scanning both branches overreports. A static scan should treat `fips140.Enabled()` as a constant for the target build and prune the other branch.
4. **Non-security uses of non-module algorithms.** Checksums, cache keys, and identifiers. They're outside FIPS scope, but `only` still panics on them. They need a recorded decision, not a fix.
5. **Third-party implementations.** Pure-Go libraries that implement their own primitives or modes. They are outside the module even when they implement AES.
6. **cgo crypto.** OpenSSL or BoringSSL through cgo is a different module. Build info records `CGO_ENABLED` and `GOEXPERIMENT`, and the binary's C symbols show what's linked.
7. **Forked stdlib crypto.** Copies of `crypto/tls` or of primitives inside a dependency. Detection: a type outside the stdlib that implements `cipher.Block`, `cipher.AEAD`, `cipher.Stream`, or `hash.Hash`. Non-crypto hashes such as CRC32 and xxhash also implement `hash.Hash`, so these are `unknown` until someone classifies them.

### Measurement: terraform-provider-aws

Method: `go list -deps` on the provider's main package at the current `main`, matching each package's imports against a list of non-module crypto packages. An import isn't a call, so this overapproximates.

The main package depends on 2,217 non-standard packages from 388 modules. Its standard-library dependencies include `crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `crypto/dsa`, `crypto/ecdh`, and `crypto/fips140`.

| Import | Packages | Modules |
|---|---|---|
| `crypto/sha1` | 9 | 6: `ProtonMail/go-crypto`, `aws-sdk-go-v2/credentials` (`ssocreds`), `aws-sdk-go-v2/service/internal/checksum`, `google/uuid`, the provider (acm, autoscaling, ec2, iam), `x/crypto/ssh` |
| `crypto/md5` | 7 | 6: `aws-sdk-go-v2/service/internal/checksum`, `aws-sdk-go-v2/service/sqs`, `smithy-go/transport/http`, `google/uuid`, the provider (dataexchange, lambda), `x/crypto/ssh` |
| `crypto/des`, `crypto/dsa` | 2 each | `ProtonMail/go-crypto`, `x/crypto` |
| `x/crypto/blake2b` | 2 | `cloudflare/circl`, `x/crypto` |
| `x/crypto/cast5`, `argon2` | 1 each | `ProtonMail/go-crypto` |
| `x/crypto/blake2s` | 1 | `cloudflare/circl` |
| `x/crypto/blowfish`, `chacha20`, `curve25519`, `crypto/rc4` | 1 each | `x/crypto` |
| `x/crypto/ssh` | 1 | the provider |

What this shows:

- Most MD5 and SHA-1 imports look like non-security uses: AWS checksums, SQS message digests, `Content-MD5`, UUID v3 and v5, and likely the SSO token cache file name. Each still needs a decision, and each would panic under `only` if reached.
- `internal/vault/helper/pgpkeys` calls `openpgp.Encrypt` from `ProtonMail/go-crypto`, which pulls in CAST5, DSA, EAX, OCB, Brainpool curves, Argon2, and `cloudflare/circl`. IAM (`internal/service/iam/encryption.go`) and Lightsail key pairs use it to encrypt secrets for users. That's a security function outside the module, and a waiver can't fix it.
- The import graph alone can't tell these cases apart. Reachability and call-site arguments can narrow them down. The security question stays with a person.

## 6. Timelines that change the policy

- **2026-09-21:** FIPS 140-2 certificates moved to Historical ([CMVP][cmvp]).
- **2030-12-31:** NIST ends SHA-1 for applying cryptographic protection. After that date, validated modules that offer SHA-1 as approved move to Historical ([NIST hash policy][hashpolicy]).
- **SP 800-131A Rev. 3** is still an initial public draft from 2024-10-21. It proposes retiring ECB for confidentiality and DSA for signature generation, plus a schedule for SHA-1 and the 224-bit hashes ([SP 800-131A Rev. 3 ipd][sp131ar3]).
- **NIST IR 8547** ([PDF][ir8547]) schedules the move to post-quantum cryptography. Secondary sources report that the final version (October 2026) deprecates RSA, ECDSA, EdDSA, and Diffie-Hellman at every approved strength after 2030 and disallows them after 2035. Confirm against the PDF before writing rules from it.

## 7. Existing tools

| Tool | What it does | Gap for this problem |
|---|---|---|
| [gosec][gosec] | Blocklist rules for weak algorithms, weak imports, TLS settings, RSA key size, `math/rand` (G4xx, G5xx). terraform-provider-aws enables G401 to G408 and G501 to G504. | First-party only. Not module-version aware. Misses X25519, ChaCha20-Poly1305, GCM nonces, custom DRBGs, and parameter rules. |
| depguard, forbidigo (golangci-lint) | Package and identifier allow and deny lists | Package or name granularity. `crypto/ecdh` holds both P-256 and X25519. No arguments. |
| CodeQL, Semgrep | Weak-algorithm and key-size queries | First-party focus and weak-crypto lists, not the module's rules. |
| [CBOMkit][cbomkit] | Crypto inventory as a CycloneDX CBOM; Go support since April 2026 ([PQCA][cbomkitgo]) | Inventory for quantum readiness, not FIPS 140-3 module rules. A useful output format. |
| [go-fips-toolkit][gofipstoolkit] | Scans crypto imports, first-party and vendored, and sorts them by risk | Import and text level, with no reachability or arguments. Not evaluated. |
| `GODEBUG=fips140=only` | Runtime enforcement in the stdlib | See section 4. |
| [govulncheck][govulncheck] | Symbol-level reachability for vulnerabilities in source or binaries | Not a crypto tool, but the closest model for how to report dependency findings: a call path from the program into the module. |

## 8. How a tool could do its job

Each technique proves something different. No single one is enough.

| Technique | Covers dependencies | What it proves | What it misses | Cost |
|---|---|---|---|---|
| Build settings (`debug/buildinfo`, `go.mod` `godebug`, `//go:debug`) | n/a | Module version, `DefaultGODEBUG`, `GOOS`/`GOARCH`, cgo, `GOEXPERIMENT`, dependency versions | The runtime `GODEBUG` | Milliseconds |
| Import graph (`go list -deps`) | Yes | Which packages can use which crypto | Calls and arguments; overapproximates | Seconds |
| Typed call sites (`go/analysis`) | First-party, or each package separately | The call, constant arguments, direction | Values that cross functions; dependencies unless loaded | Seconds; fits golangci-lint |
| Whole-program SSA and call graph (VTA), with `fips140.Enabled()` folded to a constant | Yes | Reachable call sites and a call path from `main` | Reflection, `unsafe`, plugins; dynamic dispatch overapproximates | Tens of seconds to minutes for a 2,000-package program |
| Binary symbols (`go tool nm`, `debug/gosym`) | Yes, for the exact build | What's linked for that `GOOS`, `GOARCH`, and tag set | Linked isn't executed. Measured: MD5 behind a runtime condition is still linked. | Seconds |
| Runtime under `fips140=only` (`go test -json`) | Yes, for exercised paths | A non-approved operation happened, with its stack | Unexercised paths; security intent | One test run |
| CBOM output | n/a | An exchange format | Nothing on its own | Small |

The design combines them. Build settings and binary symbols are cheap and exact for one artifact. The call graph supplies paths and arguments. The runtime run confirms what tests reach. Waivers record decisions that no technique can make.

## 9. Open research questions

- How long does a VTA call graph take on terraform-provider-aws, and how much does folding `fips140.Enabled()` shrink it?
- What share of reachable call sites have arguments that resolve statically (hash functions, key sizes, nonce APIs)?
- Can `go test -json` output, with the stacks from `only` panics, be mapped back to call graph sites reliably?
- Which waivers recur across programs (UUID v3 and v5, AWS checksums, WebSocket handshakes), and could they ship as shared, versioned data?
- Does the Security Policy for v1.0.0 (#5247) differ from v1.26.0 in ways that change rules, beyond ML-DSA and the GCM APIs?

[cbomkit]: https://github.com/cbomkit/cbomkit
[cbomkitgo]: https://pqca.org/blog/2026/cbomkit-now-supports-go/
[cert5581]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581
[cmvp]: https://csrc.nist.gov/projects/cryptographic-module-validation-program
[fips1403]: https://csrc.nist.gov/pubs/fips/140-3/final
[godoc]: https://go.dev/doc/security/fips140
[gofipstoolkit]: https://github.com/TGPSKI/go-fips-toolkit
[gosec]: https://github.com/securego/gosec
[govulncheck]: https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck
[hashpolicy]: https://csrc.nist.gov/projects/hash-functions/nist-policy-on-hash-functions
[ir8547]: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
[sp131ar2]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf
[sp131ar3]: https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd
[sp5247]: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5247.pdf
[sp5581]: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf
