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
  for the supported cryptographic paths (all 36/36 `Operations/*` algorithms implemented as of v1.4.0)
- Dependency vulnerability checks, warnings-as-errors, XML documentation checks, and formatting checks
- Package identity, source commit, 6-TFM target-framework contents, license and notices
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
| Encrypted envelopes | RSA/X25519, AES/Twofish/Camellia/policy-gated legacy session ciphers; ZIP/ZLIB/BZip2 compression; SEIPD v1 and AES-GCM SEIPD v2 | ECDH v6 sessions and OpenPGP EAX/OCB are unsupported; see RSA decryption exposure limit below |
| SEIPD v2 | `.NET 8/9/10/11` AES-GCM with authenticated chunks and final length tag | `.NET Standard 2.0/2.1` throws in v1.4.0 (portable fallback tracked for v1.5.0); general AES-OCB primitive availability does not enable OpenPGP OCB |
| Message encryption/decryption | Literal-data payloads with integrity validation | Decryption does not verify an embedded sender signature or authenticate sender identity |
| Integrated signed-and-encrypted messages | No high-level combined API | Encrypting serialized signed-message bytes creates a nested literal payload, not a standard integrated packet stream |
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
signature framing, and v4 RSA signature/message interoperability with Bouncy Castle. These fixtures
are test data, not operational keys.

This evidence does not establish complete v6 signed-and-encrypted interoperability
with OpenPGP.js, GnuPG or every RFC 9580 implementation. Such a deployment needs
pinned-version, bidirectional integration tests for its complete wire profile.

Relevant regression suites include:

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

All **36/36 `Operations/*` algorithms** are implemented in v1.4.0 and exposed via the unified `Crypto.*` root SDK (`Crypto.*`, `HeroCryptBuilder`, and `HeroCrypt.Operations.*`). Implementation completeness does not equate to independent audit or constant-time certification:

| Category | Implementation scope | Deployment requirement |
|----------|----------------------|------------------------|
| Hashes and KDFs | SHA-2 (`224/256/384/512/512-256`), SHA-3/SHAKE (`KeccakCore`), BLAKE2b, BLAKE2s, BLAKE3, RIPEMD-160, Argon2, bcrypt, PBKDF2, HKDF, Scrypt, Balloon | Use the intended variant and resource limits; `SHA-224`, `RIPEMD-160`, `bcrypt`, `Argon2d`, and `HMAC-SHA1` are policy-gated under `Strict`/`Compliance` |
| AEAD | AES-GCM, AES-GCM-SIV, AES-EAX, AES-CCM, AES-SIV, AES-OCB, AES-CBC+HMAC-SHA256, Ascon-128/128a, ChaCha20-Poly1305, XChaCha20-Poly1305 | Unique nonces where required; verify associated context and handle authentication failure; AES-GCM requires `.NET 8+` in v1.4.0 (portable `.NET Standard` support tracked for v1.5.0) |
| Ed25519 / Ed448 / X25519 | Pure-managed stack-only implementations (`0 B/op` signing/verification/derivation) with RFC 8032 / RFC 7748 / RFC 8410 vectors, strict canonical decoding, anti-malleability, and small-order rejection | Pure-managed CLR/JIT code carries no hardware-verified constant-time or independent-audit certification |
| RSA / NIST ECDSA / Key Handles | Runtime cryptography with reusable `EcdsaKeyHandle` & `RsaKeyHandle`; stack-only `NistCurveMath` enforces FIPS 186-4 mathematical on-curve checks (`P-256`/`P-384`/`P-521`); secp256k1 uses HeroCrypt's managed SEC 2/RFC 6979 implementation | Validate runtime support, key sizes (≥ 2048-bit RSA), and `KeyFormatException` failure reasons; managed secp256k1 uses variable-time `BigInteger` and is not qualified against timing/cache side channels |
| Hybrid Encryption (HPKE & ECIES) | RFC 9180 HPKE Base mode (`DHKEM(X25519)` & `DHKEM(P-256)`) and ECIES (`P-256`/`P-384` with `NistCurveMath`); distinct from legacy custom compositions | Validate recipient identity and application context; HPKE AES-GCM suites require `.NET 8+` in v1.4.0 (ChaCha20-Poly1305 works on all 6 TFMs) |
| ML-KEM / ML-DSA / SLH-DSA | Native `.NET 10+` OS providers when supported; ML-KEM (FIPS 203) and ML-DSA (FIPS 204) include pure-managed fallbacks (`ManagedMLKem`, `ManagedMLDsa`) across all 6 TFMs and macOS/older OSes; SLH-DSA (FIPS 205) uses native `.NET 10+` BCL in v1.4.0 (managed fallback in v1.5.0) | Prefer `.NET 10+` native OS providers for high-assurance signing/decapsulation; see ML-DSA & ML-KEM native and managed readiness below |
| BIP39/BIP32 | Official English mnemonic list; checksum validation; private-parent HD derivation | No public-parent derivation or xprv/xpub import/export in v1.4.0; review historical recovery guidance |
| Shamir sharing | Trusted-dealer confidentiality primitive | Authenticate shares and session metadata separately; enforce the original threshold |

### ML-DSA and ML-KEM native and managed readiness

`MLDsaOperations`, `MLDsaKeyHandle`, `MLKemCore`, `XWing`, and `HybridPqc` operate across all six target frameworks (`netstandard2.0`, `netstandard2.1`, `net8.0`, `net9.0`, `net10.0`, `net11.0`) and all operating systems:

- **Native backend (`.NET 10+` when `System.Security.Cryptography.MLDsa.IsSupported` / `MLKem.IsSupported` is true):** Delegates directly to OS-backed native PQC (Windows CNG / OpenSSL 3.5+). Reusable handles (`MLDsaKeyHandle.TrySign`, `MLDsaKeyHandle.Verify`, `MLDsaBinaryKeyPair.TrySign`, `MLDsaBinaryKeyPair.Verify`) allocate `0 B/op` in steady state on `.NET 11` `win-x64`.
- **Managed fallback (`ManagedMLDsa` / `ManagedMLKem` on `netstandard2.0`–`net9.0`, and `.NET 10+` platforms without native OS PQC such as macOS):** Implements NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) and FIPS 203 (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) in pure managed C#.
- **Interoperability & vector verification:** `ManagedMLDsa` and `ManagedMLKem` are verified byte-for-byte for key generation, deterministic signing, hedged signing/verification, external-mu signing/verification, implicit rejection, and RFC 9881/9935 DER SPKI/PKCS#8 encodings against BouncyCastle 2.7.0, native `.NET 10+` / `.NET 11` BCL implementations, and FIPS 203/204 known-answer vectors, alongside negative canonical-hint, norm-bound, and raw private-key validation checks. No independent NIST ACVP lab certification or third-party security audit is claimed.
- **Constant-time and timing-channel caveat below `.NET 10`:** Although `ManagedMLDsa` uses fixed-point reciprocals in `Decompose` to avoid variable-time integer division and `ManagedMLKem` uses constant-time Barrett NTT and implicit rejection, pure-managed C# running under the CLR/JIT on `netstandard2.0`–`net9.0` (or macOS without native PQC) does **not** carry a hardware-verified constant-time guarantee against JIT codegen differences, cache-timing, branch-prediction, garbage-collector pauses, or microarchitectural side channels during signing or decapsulation. For remotely observable or high-assurance production workloads, deploy on `.NET 10+` with native OS PQC (`MLDsa.IsSupported == true` / `MLKem.IsSupported == true`) or isolate private keys in an HSM/KMS. Public-key signature verification operates on public inputs only and does not expose secret signing material.

.NET Standard 2.0/2.1 compatibility does not guarantee that every API works on every
.NET Standard consumer. Native and newer-runtime features (such as AES-GCM and SLH-DSA
in v1.4.0) may throw `PlatformNotSupportedException`. The `.NET 8/9/10/11` test matrix
does not execute a `.NET Framework` consumer or every OS crypto provider.

## Custom encryption compositions

`HybridEncryptionBuilder` (RSA-OAEP + AEAD envelopes) and the legacy X25519 + AEAD and
ML-KEM + AEAD operation suites are custom compositions distinct from RFC 9180 HPKE (`Crypto.Hpke()`)
and ECIES (`Crypto.Ecies()`). Custom X25519 suites are not HPKE, and standalone ML-KEM suites
do not combine classical and post-quantum key agreement (use `Crypto.XWing()` / `Crypto.HybridPqc()`
for hybrid classical+PQC). They provide no sender authentication or replay prevention. Applications
must independently validate expected associated context, sender identity and freshness. See the
[security model](SECURITY.md#hybrid-encryption-security-model).

## Educational disabled and external features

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
- Threshold signatures, MPC sum/multiplication, private set intersection and Beaver
  triple generation remain disabled; policy changes cannot enable them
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
