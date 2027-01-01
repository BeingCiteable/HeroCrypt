# Production Readiness Guide

HeroCrypt releases are qualified by API and deployment profile. A passing test
suite or a release number does not certify every algorithm, protocol composition
or application. No completed independent professional security audit or FIPS 140
validation is claimed.

Read [SECURITY.md](SECURITY.md) and the [migration guide](docs/migration-guide.md)
before upgrading. Security patches can intentionally reject previously accepted
keys, signatures or ciphertext. Pin the tested package version in production.

## Release qualification

The release process must establish these gates for the exact source commit:

- Release builds and tests on Windows, Linux and macOS for `.NET 8`, `9`, `10` and `11`;
  compile both `.NET Standard 2.0` and `2.1` library targets and run standalone
  `.NET Standard 2.0/2.1` consumer verification checks
- Standards-vector, independent-implementation and tamper/negative regressions
  for the supported cryptographic paths (all 36/36 `Operations/*` algorithms implemented)
- Dependency vulnerability checks, warnings-as-errors, XML documentation checks, and formatting checks
- Package identity, source commit, 6-TFM target-framework contents, Native AOT / trim checks (`net8.0`–`net11.0`), license and notices
- Package consumer smoke tests and repeated-build payload comparisons on Ubuntu
  and Windows across the supported .NET runtimes
- An immutable new version, prepared migration notes and a verified publication

These are engineering release gates, not evidence that every execution path,
side channel or downstream application has been audited. See the linked workflow
results for each release; do not use an earlier commit's green checks as evidence.

## OpenPGP profile

OpenPGP support is a subset of RFC 9580. Applications must choose and test a
specific profile rather than infer interoperability from the library name.

| Path | Supported scope | Important limit |
|------|-----------------|-----------------|
| Signatures | Supported v4/v6 RSA and Ed25519 paths, RFC framing and salted v6 hashing | Trust in the actual signing key remains application policy |
| Ring encryption recipients | Current authenticated encryption flags, exact bindings, expiration and revocation | Caller authenticates primary identity and metadata freshness |
| Ring signature verification | Authenticated current Sign flags, exact subkey bindings and signing cross-certification; expiration/revocation checks | Metadata freshness, stripped evidence and historical acceptance require application policy |
| Encrypted envelopes | RSA/X25519, AES/Twofish/Camellia/policy-gated legacy session ciphers; ZIP/ZLIB/BZip2 compression; SEIPD v1 and SEIPD v2 (AES-GCM, EAX, OCB) | ECDH v6 sessions remain unsupported; see RSA decryption exposure limit below |
| SEIPD v2 | All 6 TFMs (`netstandard2.0`–`net11.0`): AES-GCM (BCL on `.NET 8+`, `ManagedAesGcm` on `.NET Standard 2.0/2.1`), EAX, and OCB with authenticated chunks and final length tag | Pure-managed AEAD on `.NET Standard` carries the CLR/JIT timing caveat below |
| Message encryption/decryption | Literal-data payloads and integrated Sign-and-Encrypt packet streams with integrity validation | Plain decryption without signature verification does not authenticate sender identity; always validate signing-key trust policy |
| Key preferences | Authenticated preference getters and object association | Getters do not negotiate ciphers or establish external identity trust |

### RSA decryption exposure limit

RSA PKCS#1 v1.5 session unwrapping is retained for interoperable local/offline or
otherwise trusted-input use. Its native-provider and complete candidate-processing
timing has not been qualified against remote decryption oracles. Do not expose it
as an unauthenticated remotely observable decryption endpoint. Uniform public error
messages are not proof of constant-time decryption or implicit rejection. See
[RFC 9580 section 13.5](https://www.rfc-editor.org/rfc/rfc9580.html#section-13.5).

### Interoperability evidence

The repository includes RFC 9580 Appendix A.11 passphrase/GCM fixtures,
independently constructed RSA/X25519 envelope checks, independently computed v4/v6
signature framing, v4 RSA signature/message interoperability with Bouncy Castle, and
live bidirectional GnuPG interoperability tests (`PgpGnuPgInteropTests`, executed
live in CI on `ubuntu-26.04` GnuPG 2.4.8 and verified locally against GnuPG 2.5.16)
plus multi-key ring collection regression tests (`PgpKeyRingCollectionMultiKeyTests`).
These fixtures are test data, not operational keys.

This evidence does not establish complete v6 signed-and-encrypted interoperability
with OpenPGP.js, GnuPG or every RFC 9580 implementation. Such a deployment needs
pinned-version, bidirectional integration tests for its complete wire profile.

Relevant regression suites include:

- `PgpGnuPgInteropTests`
- `PgpKeyRingCollectionMultiKeyTests`
- `PgpEnvelopeInteropSecurityTests`
- `PgpSignatureInteroperabilityTests`
- `PgpAeadIntegritySecurityTests`
- `PgpSigningKeyPolicySecurityTests`
- `PgpEncryptionKeyPolicySecurityTests`
- `PgpMessageInteroperabilityTests`
- `PgpDecryptionFailureSecurityTests`

Before using a received public ring, authenticate its primary-key identity through
an independent trusted channel. Preserve known revocations and enforce metadata
freshness. A mathematically valid key is not necessarily an authorized recipient.

## Primitive and platform scope

All **36/36 `Operations/*` algorithms** are implemented in v1.6.0 and exposed via the unified `Crypto.*` root SDK (`Crypto.*`, `HeroCryptBuilder`, and `HeroCrypt.Operations.*`). Implementation completeness does not equate to independent audit or constant-time certification:

| Category | Implementation scope | Deployment requirement |
|----------|----------------------|------------------------|
| Hashes and KDFs | SHA-2 (`224/256/384/512/512-256`), SHA-3/SHAKE (`KeccakCore`), BLAKE2b, BLAKE2s, BLAKE3, RIPEMD-160, Argon2, bcrypt, PBKDF2, HKDF, Scrypt, Balloon | Use the intended variant and resource limits; `SHA-224`, `RIPEMD-160`, `bcrypt`, `Argon2d`, and `HMAC-SHA1` are policy-gated under `Strict`/`Compliance` |
| AEAD & Streaming | AES-GCM (BCL on `.NET 8+`, `ManagedAesGcm` on `.NET Standard 2.0/2.1`), AES-GCM-SIV, AES-EAX, AES-CCM, AES-SIV, AES-OCB, AES-CBC+HMAC-SHA256, Ascon-128/128a, ChaCha20-Poly1305, XChaCha20-Poly1305, and chunked `StreamingAead` | Unique nonces where required; verify associated context and handle authentication failure; see [`ManagedAesGcm` constant-time note](#managedaesgcm-constant-time-note) |
| Ed25519 / Ed448 / X25519 / X448 | Pure-managed implementations (`0 B/op` signing/verification/derivation for Ed25519/Ed448/X25519) with RFC 8032 / RFC 7748 / RFC 8410 vectors, strict canonical decoding, anti-malleability, and small-order rejection | Pure-managed CLR/JIT code carries no hardware-verified constant-time or independent-audit certification |
| RSA / NIST ECDSA / Secp256k1 / Key Handles | Runtime cryptography with reusable `EcdsaKeyHandle` & `RsaKeyHandle`; stack-only `NistCurveMath` enforces FIPS 186-4 mathematical on-curve checks (`P-256`/`P-384`/`P-521`) and portable `P-256`/`P-384` ECDH; `Secp256k1Core` uses fixed-width stack limbs (`0 B/op` `TrySign`/`TryDerivePublicKey`) | Validate runtime support, key sizes (≥ 2048-bit RSA), and `KeyFormatException` failure reasons; pure-managed scalar arithmetic is not certified against hardware/JIT timing or cache side channels |
| Hybrid Encryption (HPKE & ECIES) | RFC 9180 HPKE Base mode (`DHKEM(X25519)` & `DHKEM(P-256)`) and ECIES (`P-256`/`P-384` with `NistCurveMath`) across all 6 TFMs (including AES-GCM suites via `ManagedAesGcm` on `.NET Standard`); distinct from legacy custom compositions | Validate recipient identity and application context |
| ML-KEM / ML-DSA / SLH-DSA | Native `.NET 10+` OS providers when supported; pure-managed fallbacks (`ManagedMLKem`, `ManagedMLDsa`, `ManagedSLHDsa`) across all 6 TFMs and macOS/older OSes (all FIPS 203, 204, and 12 FIPS 205 SHA2/SHAKE parameter sets) | Prefer `.NET 10+` native OS providers for high-assurance signing/decapsulation; see [ML-DSA & ML-KEM](#ml-dsa-and-ml-kem-native-and-managed-readiness) and [SLH-DSA](#slh-dsa-native-and-managed-readiness) readiness sections below |
| FROST Threshold Signatures | RFC 9591 §6.1 `FROST(Ed25519, SHA-512)` 2-round signing with Feldman VSS share verification (`FrostEd25519`, `ThresholdSignatures` EdDSA) on `netstandard2.1` and `.NET 8–11` | Trusted-dealer keygen only (no DKG); single-use nonces must never be reused; see [FROST scope](#frost-rfc-9591-trusted-dealer-scope) |
| BIP39 / BIP32 | Official English mnemonic list; checksum validation; private-parent and public-parent (`CKDpub`) HD derivation; Base58Check `xprv`/`xpub`/`tprv`/`tpub` import/export on `netstandard2.1` and `.NET 8–11` | Protect extended public keys (with any non-hardened child private key, an `xpub` reveals the parent private key per BIP32); review historical recovery guidance |
| Shamir sharing | Trusted-dealer confidentiality primitive on `netstandard2.1` and `.NET 8–11` | Authenticate shares and session metadata separately; enforce the original threshold |

### ML-DSA and ML-KEM native and managed readiness

`MLDsaOperations`, `MLDsaKeyHandle`, `MLKemCore`, `XWing`, and `HybridPqc` operate across all six target frameworks (`netstandard2.0`, `netstandard2.1`, `net8.0`, `net9.0`, `net10.0`, `net11.0`) and all operating systems:

- **Native backend (`.NET 10+` when `System.Security.Cryptography.MLDsa.IsSupported` / `MLKem.IsSupported` is true):** Delegates directly to OS-backed native PQC (Windows CNG / OpenSSL 3.5+). Reusable handles (`MLDsaKeyHandle.TrySign`, `MLDsaKeyHandle.Verify`, `MLDsaBinaryKeyPair.TrySign`, `MLDsaBinaryKeyPair.Verify`) allocate `0 B/op` in steady state on `.NET 11` `win-x64`.
- **Managed fallback (`ManagedMLDsa` / `ManagedMLKem` on `netstandard2.0`–`net9.0`, and `.NET 10+` platforms without native OS PQC such as macOS):** Implements NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) and FIPS 203 (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) in pure managed C#.
- **Interoperability & vector verification:** `ManagedMLDsa` and `ManagedMLKem` are verified byte-for-byte for key generation, deterministic signing, hedged signing/verification, external-mu signing/verification, implicit rejection, and RFC 9881/9935 DER SPKI/PKCS#8 encodings against BouncyCastle 2.7.0, native `.NET 10+` / `.NET 11` BCL implementations, and FIPS 203/204 known-answer vectors, alongside negative canonical-hint, norm-bound, and raw private-key validation checks. No independent NIST ACVP lab certification or third-party security audit is claimed.
- **Constant-time and timing-channel caveat below `.NET 10`:** Although `ManagedMLDsa` uses fixed-point reciprocals in `Decompose` to avoid variable-time integer division and `ManagedMLKem` uses constant-time Barrett NTT and implicit rejection, pure-managed C# running under the CLR/JIT on `netstandard2.0`–`net9.0` (or macOS without native PQC) does **not** carry a hardware-verified constant-time guarantee against JIT codegen differences, cache-timing, branch-prediction, garbage-collector pauses, or microarchitectural side channels during signing or decapsulation. For remotely observable or high-assurance production workloads, deploy on `.NET 10+` with native OS PQC (`MLDsa.IsSupported == true` / `MLKem.IsSupported == true`) or isolate private keys in an HSM/KMS. Public-key signature verification operates on public inputs only and does not expose secret signing material.

### SLH-DSA native and managed readiness

`SlhDsaCore`, `SlhDsaBuilder` (`Crypto.SlhDsa()`), and `SignatureBuilder`/`VerificationBuilder` SLH-DSA modes operate across all six target frameworks (`netstandard2.0`, `netstandard2.1`, `net8.0`, `net9.0`, `net10.0`, `net11.0`) and all operating systems:

- **Native backend (`.NET 10+` when `System.Security.Cryptography.SlhDsa.IsSupported` is true):** Delegates directly to OS-backed native FIPS 205 SLH-DSA (Windows CNG / OpenSSL 3.5+).
- **Managed fallback (`ManagedSLHDsa` on `netstandard2.0`–`net9.0`, and `.NET 10+` platforms without native OS SLH-DSA such as macOS):** Implements all 12 official NIST FIPS 205 parameter sets (`SLH-DSA-SHA2-128s/f`, `192s/f`, `256s/f` and `SLH-DSA-SHAKE-128s/f`, `192s/f`, `256s/f`) and RFC 9909 SPKI/PKCS#8 DER encodings in pure managed C#.
- **Interoperability & vector verification:** `ManagedSLHDsa` is cross-verified byte-for-byte against BouncyCastle 2.7.0 across all 12 parameter sets (and against native `.NET 10+` BCL when available) for key generation, deterministic & hedged signing, context domain separation, raw and PEM/DER import/export, and negative signature/key tampering checks. No independent NIST ACVP lab certification or third-party security audit is claimed.
- **Constant-time and timing-channel caveat:** Pure-managed C# execution of `ManagedSLHDsa` under the CLR/JIT does **not** carry hardware-verified constant-time guarantees against JIT codegen differences, cache timing, GC pauses, or microarchitectural side channels during secret-key signing (WOTS+ / FORS / XMSS traversal). For remotely observable or high-assurance signing services, prefer `.NET 10+` with native OS SLH-DSA support (`SlhDsa.IsSupported == true`) or an HSM/KMS boundary. Signature verification operates exclusively on public inputs.

### `ManagedAesGcm` constant-time note

On `.NET 8.0`–`.NET 11.0`, `AesGcmCore` delegates to hardware-accelerated BCL `System.Security.Cryptography.AesGcm`. On `.NET Standard 2.0/2.1`, HeroCrypt falls back transparently to `ManagedAesGcm`:

- **Algorithmic protections:** `ManagedAesGcm` implements NIST SP 800-38D GHASH over GF(2^128) using hardware carryless multiplication (`X86.Pclmulqdq.CarrylessMultiply` / `Arm.Aes.PolynomialMultiplyWideningLower`) with Karatsuba decomposition and constant-time reflected reduction on `.NET 8+`, and branchless bitwise carryless multiplication scalar fallback on `.NET Standard 2.0/2.1`, with **zero secret-dependent lookup tables or branches**, runs GCTR counter mode via a single reused zero-IV CBC transform (never `CipherMode.ECB`), verifies the authentication tag in constant time before writing decrypted plaintext, and clears sensitive buffers in `finally` blocks.
- **Managed-runtime caveat:** Because `ManagedAesGcm` executes managed C# under the CLR/JIT (and invokes the runtime's `Aes` block cipher on `.NET Standard`), it does **not** carry hardware-verified constant-time certification or full native AES-NI/CLMUL throughput parity. For high-throughput or side-channel-critical deployments, prefer `.NET 8+` native BCL `AesGcm` (or `ChaCha20-Poly1305` where AES hardware acceleration is unavailable).

### FROST RFC 9591 trusted-dealer scope

`FrostEd25519` and `ThresholdSignatures` (`SignatureScheme.EdDSA`) implement **RFC 9591 §6.1 `FROST(Ed25519, SHA-512)`**, producing standard 64-byte RFC 8032 Ed25519 signatures verifiable by `Crypto.VerifyEd25519`:

- **Trusted-dealer key generation only:** `FrostEd25519.GenerateKeys` uses trusted-dealer Shamir secret sharing with Feldman VSS polynomial commitments (`VerifyKeyShare`). The dealer momentarily holds the group secret during key generation and must securely erase the returned `FrostKeyPackage` after distributing shares. HeroCrypt does **not** yet implement interactive Distributed Key Generation (DKG); do not claim dealer-free key generation.
- **Single-use nonce discipline:** Round 1 `FrostSigningNonces` are strictly single-use (`SignShare` consumes and zeroizes them in memory). Never serialize, clone, checkpoint, or reuse Round 1 nonces across signing attempts or process restarts — nonce reuse across distinct messages enables immediate private key share recovery.
- **Transport & participant authentication:** Callers must authenticate participant channels, bind signing sessions against replay/equivocation, and protect participant shares at rest. Pure-managed CLR/JIT scalar arithmetic carries no hardware-verified constant-time certification.
- **Unsupported schemes:** `ThresholdSignatures.SignatureScheme.Schnorr`, `ECDSA`, and `BLS` remain unimplemented and throw `NotSupportedException`.

### .NET Standard 2.0/2.1 consumer caveat

.NET Standard 2.0/2.1 compatibility does not guarantee that every API works on every
.NET Standard consumer. Protocol builders explicitly gated out of `netstandard2.0`
(`HdWallet`, `SecretSharing`, `ThresholdSignatures`) require `netstandard2.1` or `.NET 8+`,
and `HybridEncryptionBuilder` requires `.NET 8+`. The `.NET 8/9/10/11` test matrix
does not execute a `.NET Framework` consumer or every OS crypto provider.

## Custom encryption compositions

`HybridEncryptionBuilder` (RSA-OAEP + AEAD envelopes) and the legacy X25519 + AEAD and
ML-KEM + AEAD operation suites are custom compositions distinct from RFC 9180 HPKE (`Crypto.Hpke()`)
and ECIES (`Crypto.Ecies()`). Custom X25519 suites are not HPKE, and standalone ML-KEM suites
do not combine classical and post-quantum key agreement (use `Crypto.XWing()` / `Crypto.HybridPqc()`
for hybrid classical+PQC). They provide no sender authentication or replay prevention. Applications
must independently validate expected associated context, sender identity and freshness. See the
[security model](SECURITY.md#hybrid-encryption-security-model).

## Educational, disabled and external features

- The [Double Ratchet profile](docs/double-ratchet.md) implements classical X25519
  DH/symmetric ratchets, ChaCha20-Poly1305 messages, bounded skipped keys and replay
  rejection. It requires authenticated bootstrap inputs, established externally
  or through the [X3DH identity handshake](docs/x3dh.md), which requires verified
  expected identities and uses signed/optional one-time prekeys. These in-memory
  profiles have no independent professional audit, persistent-state support or Signal wire interoperability; they are not
  qualified production messaging protocols. Underlying managed-primitives timing
  and zeroization limitations still apply.
- Noise, OTR, OPAQUE, commitments and blind-signature demonstrations are
  educational/reference implementations and are not qualified production protocols
- MPC sum/multiplication, private set intersection and Beaver triple generation
  remain disabled; policy changes cannot enable them
- Non-EdDSA threshold signature schemes (`Schnorr`, `ECDSA`, `BLS`) remain unsupported
  (see [FROST RFC 9591 trusted-dealer scope](#frost-rfc-9591-trusted-dealer-scope) for EdDSA)
- Ring signatures and zk-SNARKs are not implemented
- HSM, Key Vault, TPM, TEE and enterprise compliance abstractions need external
  implementations and their own security review; API names do not confer certification

Do not protect real user secrets with educational or disabled features. A future
production protocol implementation requires its own threat model, design review,
interop and negative tests, and independent security review.

## Upgrade and rollback

Keep a protected backup and test migrations against representative data before
changing a production dependency. Do not overwrite an existing package or release
tag. A corrective release uses a new version.

A rollback to an older vulnerable package can reintroduce forgery, policy bypass
or confidentiality defects. Prefer disabling the affected feature while preparing
a corrected release. Historical nonstandard ciphertext or signatures need the
trusted recovery process in the migration guide; do not add automatic insecure
fallbacks or silently relabel old data.
