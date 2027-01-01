# Changelog

## [Unreleased]

## [1.6.0] - 2027-01-01

### Added

- **`Span` `TryEncrypt`/`TryDecrypt` Parity for AES-OCB, AES-CCM, and AES-SIV ([#290](https://github.com/KoalaFacts/HeroCrypt/pull/290)):** Add Span-based `TryEncrypt`/`TryDecrypt` (plus `TryEncryptStatic`/`TryDecryptStatic`) to `AesOcbCore`, `AesCcmCore`, and `AesSivCore`, exposed via `CryptoAead` and `[AggressiveInlining]` forwarders on `Crypto` (`TryEncryptAesOcb`/`TryDecryptAesOcb`, `TryEncryptAesCcm`/`TryDecryptAesCcm`, `TryEncryptAesSiv`/`TryDecryptAesSiv`, plus default nonce size constants). Reuse stateful zero-IV `SingleBlockCipher` CBC (zero `CipherMode.ECB`), pooled scratch/key buffers with `SecureMemoryOperations.SecureClear` in `finally`, streaming `S2V` `ComputeCmacXorEnd` in `AesSivCore`, in-place partial-block safety in `AesOcbCore`, constant-time GF(2^128) doubling, and strict `0x00` destination zeroization on auth/tag failure. Cuts 1 KiB + 64 B AAD median steady-state allocations on `net8.0` from `1,512–1,784 B/op` down to `408–688 B/op`.
- **`HeroCrypt.Benchmarks` BenchmarkDotNet Suite & Baseline Docs ([#289](https://github.com/KoalaFacts/HeroCrypt/pull/289)):** Add `benchmarks/HeroCrypt.Benchmarks` under `/03 - Benchmarks/` in `HeroCrypt.slnx` (pinning `BenchmarkDotNet 0.15.8` with zero NuGetAudit advisories and untouched existing lockfiles) containing 56 `[MemoryDiagnoser]` benchmarks across `AeadBenchmarks`, `HashAndKdfBenchmarks`, `SignatureBenchmarks`, and `PqcBenchmarks`, plus `#if NET11_0_OR_GREATER` `--inProcess` fallback for BDN `0.15.8` and baseline/CLI documentation in `docs/benchmarks.md`.

### Performance

- **SIMD Acceleration & Pooled Buffers for Managed PQC & `ManagedAesGcm` ([#292](https://github.com/KoalaFacts/HeroCrypt/pull/292)):** All intrinsics are strictly guarded under `#if NET8_0_OR_GREATER` with `netstandard2.0/2.1` scalar fallbacks, zero secret-dependent branches/tables, and `SecureMemoryOperations.SecureClear` in `finally` on every pooled/stack secret buffer (`net8.0` Release, x64 AVX2 + PCLMULQDQ):
  - **`ManagedAesGcm`:** Hardware CLMUL GHASH (`X86.Pclmulqdq.CarrylessMultiply` and `Arm.Aes.PolynomialMultiplyWideningLower`) with Karatsuba decomposition and constant-time reflected GF(2^128) reduction plus unified single reused zero-IV CBC `ICryptoTransform` and `Vector128<byte>` XOR (`16 KiB + 64 B AAD`: Enc `4,429.9 µs / 189,102 B` → `938.5 µs / 624 B`, **4.7× faster, −99.7% alloc**; Dec `3,440.6 µs / 189,100 B` → `792.4 µs / 624 B`, **4.3× faster, −99.7% alloc**).
  - **`ManagedMLKem`:** Compact `short` polynomial representation with `Vector256<short>` (AVX2) / `Vector128<short>` (SSE2/AdvSimd) NTT and arithmetic, pooled scratch arrays, and `KeccakStackSponge` (`ML-KEM-768`: KeyGen **1.8×**, Encaps **2.6×**, Decaps **2.3×**, **`0 B/op`** median steady-state allocation).
  - **`ManagedMLDsa`:** `Vector256<int>` (AVX2) / `Vector128<int>` (SSE4.1/AdvSimd.Arm64) NTT, pointwise multiply, and reduction with single pooled scratch buffers and `KeccakStackSponge` (`ML-DSA-65`: KeyGen **1.9×**, Sign **2.4×**, Verify **1.4×**, **`0 B/op`** median steady-state allocation).
  - **`ManagedSLHDsa`:** Reused `IncrementalHash` (`TryGetHashAndReset`), pooled scratch buffers, and bounds-check-free `BitOperations.RotateRight` SHA-256/512 block compression (`SLH-DSA-SHA2-128f`: Sign **1.4×**, Verify **3.3×**).

### Fixed

- **OpenPGP RSA Secret Prime Order (`p < q`):** Normalize generated RSA secret primes in `PgpKeyGenerator` (`GenerateRsa`, `AddRsaEncryptionSubkey`, `AddRsaSigningSubkey`) so `p < q` before computing `u = p^-1 mod q` per RFC 4880/9580 §5.5.3, fixing `GPG_ERR_BAD_SECKEY` rejections caught by live GnuPG 2.5.x interop.
- **OpenPGP Multi-Key Ring Collection Parsing ([#291](https://github.com/KoalaFacts/HeroCrypt/pull/291)):** Fix `PgpPublicKeyRingCollection.TryRead(Stream, ...)` and `PgpSecretKeyRingCollection.TryRead(Stream, ...)` to share one `PgpPacketReader(stream, leaveOpen: true)` and forward the peeked `PublicKey`/`SecretKey` master key packet across iterations instead of dropping ring 2+ when concatenating multiple key rings (also enabling non-seekable streams with `CanSeek == false`). Add regression tests in `PgpKeyRingCollectionMultiKeyTests`.

### Testing

- **Live Bidirectional GnuPG Interop & Extended State-Machine Chaos ([#293](https://github.com/KoalaFacts/HeroCrypt/pull/293)):** Add `PgpGnuPgInteropTests` (hermetic temp `GNUPGHOME` with `gpg-agent.conf`/`gpg.conf`, non-redirected `gpgconf`, 15 s per-process timeout, clean `Assert.Skip` when `gpg` is absent; covers bidirectional AES-256 symmetric encrypt/decrypt, binary & armored RSA-2048 import/encrypt/sign/verify, and 6 negative tamper checks; verified live against GnuPG 2.5.16 locally and executed in CI on `ubuntu-26.04`) and `ChaosExtendedStateMachineTests` (deterministic hostile-stream `StreamingAead`, `JwkCodec` mutation/fuzzing across EC/RSA/OKP/AKP, and OpenPGP multi-packet state-machine chaos).

## [1.5.1] - 2027-01-01

### Security

- **Zero `CipherMode.ECB` Across `src/` ([#285](https://github.com/KoalaFacts/HeroCrypt/pull/285)):** Add unified stateful zero-IV single-block CBC helper `SingleBlockCipher` (`CreateSingleBlockAes`, `CreateSingleBlockTripleDes`, `EncryptSingleBlock16`, `DecryptSingleBlock16`, `EncryptSingleBlock8`, `ZeroIv16`, `ZeroIv8`, caller-owned scratch cleared in `finally`) and eliminate all 11 remaining `CipherMode.ECB` usages across `AesCcmCore`, `AesCfbCore`, `AesCmacCore`, `AesOcbCore`, `AesSivCore`, and `PgpSecretKeyPacket`. Add `NoEcbSourcePolicyTests` enforcing zero `CipherMode.ECB` under `src/HeroCrypt/**/*.cs` plus NIST FIPS 197 AES-128, multi-block AES-128/192/256, and TripleDES single-block round-trip tests.

### Fixed

- **Lock-Free Reference-Counted `Dispose()` for Key Handles ([#287](https://github.com/KoalaFacts/HeroCrypt/pull/287)):** Add internal zero-allocation (`0 B/op`) `HandleRefCount` struct and wire deferred reference-counted disposal plus atomic `Interlocked.Exchange` one-shot resource cleanup into `EcdsaKeyHandle`, `RsaKeyHandle`, `MLDsaKeyHandle`, and `MLDsaBinaryKeyPair` (including `Pkcs8PrivateKey`/`PrivateSeed` getters), preventing concurrent `Sign`/`TrySign`/`Verify` vs. `Dispose()` races. Add unit and multi-threaded stress tests in `KeyHandleConcurrencyTests`.

### Changed

- **Nightly Multi-Seed Chaos Security Workflow & `HEROCRYPT_CHAOS_SCALE` ([#286](https://github.com/KoalaFacts/HeroCrypt/pull/286)):** Add `.github/workflows/chaos-security.yml` (nightly `0 3 * * *` and `workflow_dispatch` with validated `seed`/`scale`, `contents: read`, `ubuntu-26.04`, SHA-pinned actions, locked restore, `net11.0` Release build with `TreatWarningsAsErrors=true`, and local reproduction summary), add `HEROCRYPT_CHAOS_SCALE` (`1..50`, default `1`) with `seed`/`scale` diagnostics across all four chaos test suites, document the workflow in `.github/workflows/README.md`, and add a workflow contract test in `scripts/test_release_validation.ts`. Also tighten the OpenPGP RFC 9580 §5.2.3.1 unhashed non-critical subpacket mutation assertion uncovered at `scale=3`.
- **Dependency & Issue Hygiene ([#254](https://github.com/KoalaFacts/HeroCrypt/pull/254)):** Bump `Polyfill` from `12.1.0` to `12.2.0` (keeping `System.Formats.Asn1` and `net8.0`/`net9.0` `Microsoft.Extensions.DependencyInjection` pinned on `10.0.16` per `Directory.Packages.props`). Close resolved issues [#191](https://github.com/KoalaFacts/HeroCrypt/issues/191) (AES-CCM, fixed in [#194](https://github.com/KoalaFacts/HeroCrypt/pull/194)) and [#196](https://github.com/KoalaFacts/HeroCrypt/issues/196) (AES-OCB, fixed in [#197](https://github.com/KoalaFacts/HeroCrypt/pull/197)).

## [1.5.0] - 2026-12-30

### Added

- **Portable Pure-Managed FIPS 205 `ManagedSLHDsa` Across All 6 TFMs ([#269](https://github.com/KoalaFacts/HeroCrypt/pull/269)):** Implement all 12 official NIST FIPS 205 parameter sets (`SLH-DSA-SHA2-{128s,128f,192s,192f,256s,256f}` and `SLH-DSA-SHAKE-{128s,128f,192s,192f,256s,256f}`) reusing zero-alloc `KeccakCore` and stack-only SHA-256/512 midstate + MGF1 + HMAC, with RFC 9909 SPKI/PKCS#8 DER + PEM encoding via `PqcPemHelper` and `Dispose()`/`finally` secret zeroization. Enable `SlhDsaCore`, `SlhDsaBuilder`, `Crypto.SlhDsa()`, `SignatureAlgorithm.SlhDsaSha2_*` (exact enum ABI `23..28` preserved), `SignatureBuilder`, and `VerificationBuilder` across all 6 TFMs (`netstandard2.0`..`net11.0` + macOS), delegating to native `.NET 10+` when supported and falling back to `ManagedSLHDsa` everywhere else. Cross-verified byte-for-byte against BouncyCastle 2.7.0 across all 12 sets.
- **Portable Constant-Time `ManagedAesGcm` & `netstandard` HPKE / ECIES / OpenPGP SEIPD v2 ([#266](https://github.com/KoalaFacts/HeroCrypt/pull/266)):** Add constant-time pure-managed NIST SP 800-38D `ManagedAesGcm` (128/192/256-bit keys, 12B & variable non-empty IVs, 12–16B tags, bitwise constant-time GF(2^128) GHASH, single-block zero-IV CBC GCTR with zero `CipherMode.ECB`, constant-time tag verify before decrypt, and `finally` zeroization). Add constant-time Renes-Costello-Batina projective scalar multiplication / ECDH for P-256 and P-384 in `NistCurveMath`. Eliminate all `PlatformNotSupportedException` gaps on `netstandard2.0`/`netstandard2.1` across `AesGcmCore`, all 4 HPKE suites (`X25519` & `P-256` + `ChaCha20-Poly1305`/`AES-128/256-GCM`), ECIES (`P-256`/`P-384`), and OpenPGP SEIPD v2 / SKESK v6 / AEAD secret keys (verified on exact `netstandard2.1` DLL via `HeroCrypt.Netstandard21Consumer`).
- **FROST RFC 9591 Ed25519, BIP32 `xprv`/`xpub` + `CKDpub`, & Streaming Chunked AEAD ([#268](https://github.com/KoalaFacts/HeroCrypt/pull/268)):**
  - **FROST(Ed25519, SHA-512) (RFC 9591 §6.1):** Implement trusted-dealer Shamir/Feldman VSS key generation, Round 1 hedged nonce commitment with atomic single-use guard, Round 2 binding factors/Lagrange/share signing, and per-share verification before aggregating into standard 64-byte RFC 8032 Ed25519 signatures verified by `Crypto.VerifyEd25519` (byte-for-byte match against RFC 9591 Appendix E.1).
  - **BIP32 Extended Keys & `CKDpub`:** Add Double-SHA256 Base58Check `xprv`/`xpub`/`tprv`/`tpub` serialization/parsing, `Neuter`, and public-parent normal child derivation (`CKDpub`) via `Secp256k1Core`/`Secp256k1Math` (preserving `NotSupportedException` for hardened public-parent derivation; verified against BIP32 Test Vectors 1–4).
  - **Streaming Chunked AEAD:** Add constant-memory pooled-buffer `StreamingAead` and `Crypto.EncryptStream`/`DecryptStream`/`Async` supporting `Aes256Gcm`, `ChaCha20Poly1305`, and `XChaCha20Poly1305` across all 6 TFMs with `"HCSA"` v1 header, per-chunk `baseNonce XOR chunkIndex`, and chunk AAD binding preventing reorder, drop, duplicate, and truncation attacks.
- **OpenPGP RFC 9580 EAX/OCB AEAD, Pure-Managed RFC 7748 `X448`, & Integrated Sign-and-Encrypt ([#272](https://github.com/KoalaFacts/HeroCrypt/pull/272)):**
  - Wire `AeadAlgorithm.Eax` (16B nonce, 16B tag via `AesEaxCore`) and `AeadAlgorithm.Ocb` (15B nonce, 16B tag via `AesOcbCore`) alongside `Gcm` across `PgpSeipdAead`, SKESK v6, AEAD v6 secret keys, `PgpMessageEncryptor`, and `PgpMessageDecryptor` (RFC 9580 §5.13.2 HKDF/nonce/AD framing, `Compliance` FIPS policy gates).
  - Add pure-managed constant-time RFC 7748 `X448` (`Curve448Core`, `Curve448Builder`, `Crypto.Curve448.cs`, `HeroCryptBuilder.Curve448Extras.cs`) with all-zero shared secret rejection and `finally` zeroization (verified against RFC 7748 §5.2/§6.2 and BouncyCastle `X448`); remove `[NotImplemented]` from `PgpCurveOid.Ed448` and `PgpCurveOid.X448`.
  - Add integrated Sign-and-Encrypt / Decrypt-and-Verify on `PgpMessageEncryptor` (`WithSigningKey`/`WithSigningKeyRing`/`WithSigningPassphrase`/`WithSigningHashAlgorithm`) and `PgpMessageDecryptor` (`WithVerificationKeyRing`/`WithVerificationPublicKey`) emitting/verifying `[OnePassSignature][LiteralData][Signature]` (RSA v4/v6 & Ed25519 v6) and exposing verification metadata on `PgpDecryptedMessage`.
- **0 B/op Ed448 Facade Helpers & `AesGcmSiv`/`AesEax` Allocation Reductions ([#267](https://github.com/KoalaFacts/HeroCrypt/pull/267)):** Add stateless zero-alloc `Ed448Core.TryDerivePublicKey`, single-decode `Ed448Impl.VerifyStrict`, and `[MethodImpl(MethodImplOptions.AggressiveInlining)]` wrappers on `CryptoSignatures`, `CryptoKeyConverter`, and `Crypto` (`SignEd448`/`TrySignEd448`/`VerifyEd448`, `DeriveEd448PublicKey`/`TryDeriveEd448PublicKey`, `ExportEd448Pkcs8PrivateKey`/`ExportEd448ExpandedPrivateKey`/`ExportEd448SubjectPublicKeyInfo`), verified strict `0 B/op` on `net8.0` and `net11.0`. Cut `AesGcmSivCore` and `AesEaxCore` heap allocations by **37–55%** (constant across 128/192/256-bit keys, zero `CipherMode.ECB`).

### Security

- **OpenPGP & S2K Chaos Hardening ([#280](https://github.com/KoalaFacts/HeroCrypt/pull/280), [#281](https://github.com/KoalaFacts/HeroCrypt/pull/281)):**
  - `PgpPacketReader.ReadExactly`: reject oversized lengths immediately on seekable streams and read in bounded 64 KiB `ArrayPool<byte>.Shared` chunks (cleared in `finally`) on non-seekable streams or `length > 64 KiB`, eliminating a 6-byte → 256 MiB LOH DoS.
  - `PgpSecretKeyPacket`, `PgpUserAttributePacket`, and `PgpSignaturePacket`: enforce `MaxKeyLength = 65536`, 64-bit bounds checks preventing signed `int` overflow, `TryReadV4` cipher validation catching unsupported ciphers, and `subpacketLength` bounds checks in `TryGetImageData`.
  - `PgpAeadEncryptedDataPacket`: enforce `chunkSize <= 16` preventing `GetChunkSizeBytes()` shift wrap/negative sizes; `PgpMessageDecryptor`: add `MaxSkeskPackets = 64` cap to bound attacker-driven S2K work.
  - `S2KCore.DeriveIteratedKey`: tile iterated+salted hashing into a pooled 16 KiB buffer (~10×–11.4× speedup: 1,026 ms → 90–108 ms for max OpenPGP S2K count `0xFF`), and harden `Ed25519` allocation test warmup to 64 iterations for both 32 B and 16 KiB paths.
- **Deterministic Chaos Security Test Suite ([#282](https://github.com/KoalaFacts/HeroCrypt/pull/282), [#283](https://github.com/KoalaFacts/HeroCrypt/pull/283)):** Add 9,095 adversarial checks across `ChaosFormatParsersTests`, `ChaosCompressionAndStreamTests` (6,041 checks, seed `0x5EED_1501`), `ChaosAeadAndSignaturesTests`, and `ChaosKemAndProtocolsTests` (3,054 checks, seed `0x5EED_1502`), plus 28 OpenPGP regression tests (`PgpChaosHardeningRegressionTests`) and S2K parity tests (`S2KIteratedHardeningTests`).

### Changed

- **Pinned CI Actions, Runner Images & Toolchains:** Pin every external GitHub Action across all 5 workflows and `.github/actions/setup-dotnet-sdks/action.yml` to 40-char commit SHAs, replace floating runner labels with `ubuntu-26.04`, `windows-2025`, and `macos-26` (synced in `scripts/release_ci.ts`), pin Node `24.24.0` and `.NET 6.0.428` (MSDO), replace unpinned `apt-get install xmlstarlet` in `documentation-check.yml` with `node scripts/check_xml_docs.ts --validate-xml` (zero-dep `xml_util.ts`), and add automated `PinningPolicyTests` in `scripts/test_release_validation.ts` covering CI actions, runner images, toolchains, `Directory.Packages.props`, `Directory.Build.props`, and `global.json`.
- **Zero-Dependency Node 24 TypeScript Repository Scripts ([#271](https://github.com/KoalaFacts/HeroCrypt/pull/271)):** Migrate **all** repository scripts (`.py` and `.sh`) and inline Python workflow heredocs to zero-dependency Node 24 native erasable TypeScript (including `scripts/check_xml_docs.ts`, `scripts/quick_doc_check.ts`, `tests/HeroCrypt.Tests/Fixtures/XEdDsa/generate_vectors.ts`, pure stdlib ZIP/XML validators, and `node:test` regressions; zero `package.json`/`node_modules`); update `ci.yml`, `create-release.yml`, `publish-nuget.yml`, `documentation-check.yml`, `scripts/README.md`, and `.github/workflows/README.md`.
- **Documentation Overhaul ([#267](https://github.com/KoalaFacts/HeroCrypt/pull/267), [#270](https://github.com/KoalaFacts/HeroCrypt/pull/270)):** Overhaul `README.md`, `DEVELOPMENT_ROADMAP.md`, `PRODUCTION_READINESS.md`, and 10 `docs/*.md` guides for `HeroCrypt 1.5.0` (single-`using HeroCrypt;` `Crypto.*` Quick Start, 6-TFM + Native AOT dependency matrix, `0 B/op` hot-path table, `SLH-DSA`/`ManagedAesGcm`/`FROST` readiness notes, and fixed broken anchor links).
- **Repository Cleanup ([#265](https://github.com/KoalaFacts/HeroCrypt/pull/265)):** Remove unused `video/` Remotion project, its Dependabot npm config, and the `npm-audit` job from `scan-security.yml` (supersedes Dependabot PR #233).

## [1.4.0] - 2026-12-29

### Added

- **HeroSD-JWT 1.3.1 Feedback & Reusable Key Handles ([#259](https://github.com/KoalaFacts/HeroCrypt/pull/259)):**
  - Add disposable, pre-validated `EcdsaKeyHandle`, `RsaKeyHandle`, and `MLDsaKeyHandle` (with `Crypto.Import*KeyHandle` factories), `MLDsaBinaryKeyPair.Verify`, and pre-imported `ECDsa`/`RSA` overloads on `CryptoSignatures` and `Crypto` (`0 B/op` RSA/ML-DSA handle, `208 B/op` ECDSA P-256 handle). Optimize stateless `EcdsaCore`/`RsaCore` on `net8.0+` with stack-hash + `TrySignHash`/`VerifyHash`.
  - Add internal stack-only `NistCurveMath` (4/6/9 `ulong` limbs, zero `BigInteger`) enforcing FIPS 186-4 mathematical on-curve validation (`0 <= x,y < p`, `(x,y) != (0,0)`, `y^2 ≡ x^3 - 3x + b (mod p)`) throwing `KeyFormatException(KeyValidationFailureReason.NonCanonicalPoint)`, plus `0 B/op` `TryExtractEcdsaPublicKeyCoordinates` and `TryEncodeEcdsaSubjectPublicKeyInfo` span overloads on `CryptoKeyConverter` and `Crypto`.
  - Add structured `ActualKeySizeBits` and `ExpectedKeySizeBits` metadata (and backwards-compatible 5-arg constructor) to `KeyFormatException` across `Asn1KeyCodec`, `EcdsaCore`, `RsaCore`, `CryptoSignatures`, and `JwkCodec`.
  - Document `ManagedMLDsa` production readiness and constant-time timing-channel caveats below `.NET 10` in `PRODUCTION_READINESS.md` and `MLDsaOperations` XML docs.
- **All 36/36 `[NotImplemented]` Operations Algorithms Implemented ([#256](https://github.com/KoalaFacts/HeroCrypt/pull/256), [#257](https://github.com/KoalaFacts/HeroCrypt/pull/257), [#258](https://github.com/KoalaFacts/HeroCrypt/pull/258), [#260](https://github.com/KoalaFacts/HeroCrypt/pull/260), [#261](https://github.com/KoalaFacts/HeroCrypt/pull/261), [#262](https://github.com/KoalaFacts/HeroCrypt/pull/262)):**
  - **Hashes ([#256](https://github.com/KoalaFacts/HeroCrypt/pull/256)):** `BLAKE3` (Merkle tree, 32B keyed MAC, derive-key, arbitrary XOF, `0 B/op`), `BLAKE2s-256` (RFC 7693, `0 B/op`), `SHA-224` (FIPS 180-4, `0 B/op`, blocked in `Strict`), `SHA-512/256` (FIPS 180-4, `0 B/op`), and finalized `RIPEMD-160`.
  - **AEAD ([#258](https://github.com/KoalaFacts/HeroCrypt/pull/258)):** `AES-GCM-SIV` (RFC 8452, constant-time POLYVAL, zero `CipherMode.ECB`), `Ascon-128` & `Ascon-128a` (v1.2, `0 B/op`), `AES-CBC + HMAC-SHA256` (RFC 7518 §5.2.2 Encrypt-then-MAC, constant-time verify-before-decrypt, blocked in `Strict`/`Compliance`), and `AES-EAX` (BRW EAX, zero `CipherMode.ECB`, variable nonce/tag).
  - **KDF & Signatures ([#257](https://github.com/KoalaFacts/HeroCrypt/pull/257)):** `bcrypt` (OpenBSD Eksblowfish `$2b$` default, verifies `$2a$`/`$2b$`/`$2y$`, constant-time verify, `SecurityPolicy` gated), `Ed448` (RFC 8032 §5.2 over Edwards448-Goldilocks reusing stack-only `KeccakCore` SHAKE256, RFC 8410 DER PKCS#8/SPKI), `HMAC-SHA1` (legacy policy-gated with constant-time verify), and all 6 `SLH-DSA SHA2` parameter sets (`128f/128s/192f/192s/256f/256s`) wired into `SignatureBuilder`/`VerificationBuilder`.
  - **Hybrid Encryption ([#261](https://github.com/KoalaFacts/HeroCrypt/pull/261)):** `HPKE` (RFC 9180 Base mode, single-shot `Seal`/`Open`, stateful contexts, and `Export` for `DHKEM(X25519, HKDF-SHA256)` and `DHKEM(P-256, HKDF-SHA256)` with `ChaCha20-Poly1305` on all 6 TFMs and `AES-128-GCM`/`AES-256-GCM` on `net8.0+`) and `ECIES` (`P-256` and `P-384` with `NistCurveMath` validation).
  - **OpenPGP Compression ([#260](https://github.com/KoalaFacts/HeroCrypt/pull/260)):** `Zip` (RFC 1951 raw DEFLATE), `Zlib` (RFC 1950 `ZLibStream` on `net8.0+`, pure-managed Adler-32 on `netstandard2.0`/`2.1`), and pure-managed zero-dependency `Bzip2` encoder/decoder with decompression-bomb protection and canonical empty RFC 1951/1950 streams; wired into `PgpCompressedDataPacket`.
  - **OpenPGP Symmetric Ciphers ([#262](https://github.com/KoalaFacts/HeroCrypt/pull/262)):** Modern 128-bit `Twofish` and `Camellia128/192/256`, plus legacy policy-gated RFC 4880 64-bit ciphers (`TripleDes`, `CAST5`, `Blowfish`, `IDEA`; `[Obsolete]` preserved, rejected in RFC 9580 AEAD), removing 6 pre-existing `CipherMode.ECB` usages via shared `PgpSymmetricCipherHelper`.

### Fixed

- **Zero-Allocation & Random-Length CI Test Flakes ([#260](https://github.com/KoalaFacts/HeroCrypt/pull/260)):** Harden Tier-1 / DynamicPGO warmups (64 iterations + 25-sample steady-state assertions) across zero-allocation regression tests (`CryptoFacadeTests`, `ZeroAllocAeadHashTests`, `ZeroAllocLockMemoryHashingTests`, `WaveAAeadTests`) and make `Ed25519CoreTests.DerivePublicKey_InvalidSize_ThrowsArgumentException` deterministic against accidental `0x30` ASN.1 DER prefixes.

## [1.3.0] - 2026-12-28

### Added

- **Unified Single-Root `Crypto` Facade ([#251](https://github.com/KoalaFacts/HeroCrypt/pull/251)):** Add `public static partial class Crypto` in `namespace HeroCrypt;` (`Crypto.cs`, `Crypto.Aead.cs`, `Crypto.Hashing.cs`, `Crypto.Signatures.cs`, `Crypto.Keys.cs`, `Crypto.Memory.cs`) with `[MethodImpl(MethodImplOptions.AggressiveInlining)]` forwarding (0 B/op wrapper overhead) across fluent builders, AEAD, hashing (including `TryHashBlake2b`), signatures, keys/JWK, and pooled secure memory/RNG. 100% backwards-compatible with `HeroCryptBuilder` and `HeroCrypt.Operations.*`.
- **Portable Pure-Managed PQC Across All 6 TFMs & macOS ([#246](https://github.com/KoalaFacts/HeroCrypt/pull/246)):** Add pure-managed FIPS 202 `KeccakCore` (SHA3-256/384/512, SHAKE128/256 + incremental sponge), FIPS 203 `ManagedMLKem` (ML-KEM-512/768/1024 with constant-time Barrett NTT and implicit rejection), FIPS 204 `ManagedMLDsa` (ML-DSA-44/65/87 with `0x00 || len(ctx) || ctx`, external-mu, canonical hint/norm checks), and portable RFC 9881/9935 PEM/DER `PqcPemHelper`, `XWing`, and `HybridPqc()`. Native `.NET 10/11` BCL is used when supported; pure-managed implementations execute transparently on `netstandard2.0`, `netstandard2.1`, `net8.0`, `net9.0`, macOS, and older OSes. Route `DecryptionBuilder` ML-KEM decryption through `MLKemCore`.
- **Strict Zero-Dependency JWK Codec ([#244](https://github.com/KoalaFacts/HeroCrypt/pull/244), [#251](https://github.com/KoalaFacts/HeroCrypt/pull/251)):** Add `JwkCodec` and `JwkJsonCodec` (`Utf8JsonReader`/`Utf8JsonWriter` AOT-safe on `net8.0+`, strict managed RFC 8259 parser/writer on `netstandard2.0`/`2.1`) supporting `EC` (`P-256`, `P-384`, `P-521`), `OKP` (`Ed25519`, RFC 8037/8410), `RSA` (`>= 2048`-bit full CRT), `AKP` (`ML-DSA-44/65/87`, RFC 9864/9881 with `ManagedMLDsa` public-key derivation fallback), and RFC 7638 SHA-256 JWK thumbprints. Rejects duplicate keys (literal & `\uXXXX`-escaped), non-canonical Base64Url, trailing data, invalid surrogates, and off-curve/inconsistent keys.
- **Zero-Allocation & AOT Core ([#248](https://github.com/KoalaFacts/HeroCrypt/pull/248), [#249](https://github.com/KoalaFacts/HeroCrypt/pull/249), [#250](https://github.com/KoalaFacts/HeroCrypt/pull/250)):**
  - **AEAD & Hash ([#248](https://github.com/KoalaFacts/HeroCrypt/pull/248)):** Add stateless `CryptoAead` facade, stack-only `Blake2bCore`/`Blake2bBuilder.TryComputeHash`, `ChaCha20Core` stackalloc transform, streaming `Poly1305Accumulator`, and zero-alloc `TryEncrypt`/`TryDecrypt` on `ChaCha20Poly1305Core`, `XChaCha20Poly1305Core`, and `AesGcmCore` (0 B/op for BLAKE2b, ChaCha20, ChaCha20-Poly1305, and XChaCha20-Poly1305; 72–80 B/op handle-only for AES-GCM).
  - **Curves & Signatures ([#249](https://github.com/KoalaFacts/HeroCrypt/pull/249)):** Rewrite `Ed25519Impl` with stack-only `struct Gf16`/`Point4` and `SHA512.TryHashData` (dropping `Ed25519` sign/verify from **4.35 MB/op to 0 B/op**!), convert `Curve25519Core.Long10` to a `struct` (0 B/op), and add zero-alloc `CryptoSignatures.TryComputeHmacSha256/384/512`, `TrySignEd25519`, `TrySignEcdsa`, and `TrySignRsa`.
  - **Locks, Memory, Hashing & SIMD ([#250](https://github.com/KoalaFacts/HeroCrypt/pull/250)):** Convert `SyncLock` to `readonly struct` (0 B/op enter/dispose, `Lock.EnterScope()` on `net10.0+`), add pooled `SecureMemoryOwner` (`IMemoryOwner<byte>`) and stack-only `ref struct SecureSpanScope` (`SecureMemoryOperations.Rent`/`RentSpan`), add stateless `CryptoHashing` (0 B/op SHA-2, SHA-3, SHAKE, RIPEMD-160), zero-alloc `Secp256k1Core.TryDerivePublicKey`/`TrySign` (RFC 6979 low-S), and SIMD `SearchValues` scanning in `JwkJsonCodec` and `ArmorCore`.
- **Operations `Span`/`Try*`/`Stream` Parity & Hygiene ([#245](https://github.com/KoalaFacts/HeroCrypt/pull/245)):** Wire `HashingAlgorithm.Ripemd160` in `HashBuilder` (with `.IsSupported` SHA-3/SHAKE guards and `SecureClear` on pooled stream buffers); add `ReadOnlySpan<byte>`/`Try*`/`Stream` overloads across `HashBuilder`, `EncryptionBuilder`, `DecryptionBuilder`, `SignatureBuilder`, `VerificationBuilder`, and `KeyDerivationBuilder`; refactor `AesSivCore` S2V to reuse a single `Aes` + `ICryptoTransform` via single-block CBC (zero added `CipherMode.ECB`); replace 27 remaining `RandomNumberGenerator.Create()` sites with `SecureRandomNumberGenerator.Fill`; replace 5–10 KiB `stackalloc` in `Hc128Core`/`Hc256Core` with cleared `ArrayPool<uint>`; clean dead `c_old` in `RabbitCore`; preserve empty `ReadOnlySpan<byte>` in `Ed25519Builder`/`EcdsaBuilder`/`RsaBuilder`; implement `IDisposable` on `Bip32HdWallet.ExtendedKey`.
- **HeroSD-JWT 1.2.0 Integration Improvements ([#247](https://github.com/KoalaFacts/HeroCrypt/pull/247), [#251](https://github.com/KoalaFacts/HeroCrypt/pull/251)):** Replace `AsnReader`/OID string allocations in `Asn1KeyCodec` with zero-alloc `AsnDecoder` span parsers and static DER OID tables (0 B/op across all 5 validators; `SignEcdsa` allocates 248–848 B/op less than bare BCL); add `CryptoKeyConverter` (ECDSA SPKI ↔ `(X, Y)` for P-256/P-384/P-521 plus Ed25519 derivation/export wrappers); add typed `KeyFormatException : CryptographicException` and `KeyValidationFailureReason`; switch `Ed25519Impl.Sign`/`Verify` to shared stateless instance and `ReadOnlySpan<byte>` messages; update `CryptoSignatures` XML docs and `JwkCodecTests` 1024-bit RSA typed exception checks.

### Changed

- **CI, Packaging & Docs ([#243](https://github.com/KoalaFacts/HeroCrypt/pull/243)):** Add standalone `tests/HeroCrypt.Netstandard21Consumer/` and `netstandard21-consumer` CI gate in `.github/workflows/ci.yml` and `scripts/release_ci.py` (24 required jobs), rename `rc2-*` job IDs to `net11-*`, add `--locked-mode` to `scan-security.yml`, support dotted SemVer 2.0 prereleases (e.g. `1.3.0-rc.1`) in release workflows and `scripts/release_validation.py`, and align `README.md`, `DEVELOPMENT_ROADMAP.md`, and `docs/*.md` with current 6-TFM APIs.

## [1.2.0] - 2026-12-27

Review [security scope](SECURITY.md), [production readiness](PRODUCTION_READINESS.md), and [migration guidance](docs/migration-guide.md) before upgrading. This release includes breaking correctness and security policy fixes across KDFs, AES-OCB, AES-SIV, Secp256k1, Ed25519, OpenPGP, and JOSE key parsing.

### Platform & Packaging

- Add `netstandard2.1` and `net11.0` (.NET 11 GA, SDK `11.0.100`) targets alongside `netstandard2.0`, `net8.0`, `net9.0`, and `net10.0` (`.NET 8` and `.NET 9` left Microsoft support on 2026-11-10).
- Enable `IsAotCompatible`, `EnableAOTAnalyzer`, `IsTrimmable`, and `EnableTrimAnalyzer` across `net8.0`–`net11.0`.
- Migrate to NuGet Central Package Management with transitive pinning (`Directory.Packages.props`), remove unused `System.Text.Json` from `HeroCrypt.csproj`, and add `System.Formats.Asn1 10.0.16` strictly for `netstandard2.0`/`netstandard2.1` (`net8.0`–`net11.0` remain zero extra runtime dependencies).
- Enable managed HDWallet, SecretSharing, MPC, and Threshold protocols on `netstandard2.1`, and gate `netstandard2.0` memory-clear consumer validation in `scripts/release_ci.py`.

### Security

- **PBKDF2 & Scrypt (`netstandard2.0`/`2.1` and all TFMs):** Fix silent HMAC-SHA1 downgrade in `Pbkdf2Core` on `netstandard2.0`/`2.1` (4-arg `Rfc2898DeriveBytes` for salt ≥ 8 bytes on `netstandard2.1`, RFC 2898 §5.2 PBKDF2-HMAC fallback otherwise, clearing all intermediates). Fix `ScryptCore` `BlockMix` missing RFC 7914 §4 even/odd interleaving (affected all `r > 1`, including default `r = 8`) and cap `ScryptBuilder.WithSensitivePreset()` at `DEFAULT_MAX_MEMORY` (128 MiB).
- **Argon2:** Fix RFC 9106 §3.4.1.2 `addressIndex` calculation and §3.1 `m'` block-count rounding for Argon2i/Argon2id across all segment lengths and address-block boundaries; cross-checked against BouncyCastle.
- **OpenPGP & ASCII Armor:** Fix V6 RSA secret key passphrase encryption truncating CRT parameter `u` (no 2-byte V4 checksum on V6); fix RFC 9580 §3.7.1.4 Argon2 S2K 20-byte encoding; fix all 4 V6 AEAD secret key packet bugs (preserve `aeadAlgorithm`, Table 6 nonce sizes, encoding, HKDF-SHA256 + AAD decryption); embed `0x19` primary key binding cross-certification on generated RSA signing subkeys; enforce `PgpSigningKeyPolicy.TryAuthorize` in `PgpSignatureSigner.WithSecretKeyRing`; remove `SecurityPolicyOptions.Testing` override in `DeriveS2KKey`; replace non-constant-time checks with `ConstantTimeEquals` and zeroize secrets in `finally`; make `ArmorCore` fail closed on missing/mismatched headers, malformed/duplicate CRC24, and trailing data.
- **Argon2 S2K Resource Limits:** Validate OpenPGP Argon2 S2K passes, parallelism, and the full memory-exponent range before shifting or deriving keys; reject exponent aliases and explicitly report the implementation limit for exponent 31. Enforce configurable per-derivation memory and work budgets across S2K, message decryption, secret-key decryption, and key generation. See [compatibility and usage](docs/argon2-s2k-resource-limits.md).
- **SecurityPolicy & AEAD Enforcement:** Implement real `SecurityLevel.Strict` (AEAD-only, ≥ 256-bit symmetric keys, ≥ 3072-bit RSA) and tighten FIPS `SecurityLevel.Compliance` (block non-FIPS ciphers, KDFs, hashes, curves, and `RSA-PKCS1v15`). Replace per-call `HashSet` allocations with static sets, resolve policy dynamically via `SecurityPolicy.GetEffective`, scope `HashBuilder.AllowLegacyAlgorithms()` so it cannot bypass `Strict`/`Compliance`, enforce `AllowDeterministicNonSiv` across all AEAD cores, reject explicitly empty nonces in `AesGcmBuilder`/`AesOcbBuilder`/`ChaCha20Poly1305Builder`/`XChaCha20Poly1305Builder`, and verify the `XChaCha20Poly1305Core` tag before allocating the plaintext buffer.
- **AES-OCB RFC 7253 correction (breaking stored ciphertext compatibility):** Fix offset derivation and all-zero MAC/HASH initialization; add 16 independent RFC ciphertext vectors. Pre-fix OCB records can fail authentication after upgrade, including empty-message tags. See [required OCB migration and release gate](docs/migration-guide.md#aes-ocb-rfc-7253-ciphertext-format-correction-proposed-not-yet-released).
- **AES-SIV builder missing/empty nonce:** Missing/empty nonce now selects RFC 5297 deterministic mode for both encryption and decryption; a zero-length request for a *random* nonce is rejected. See [issue #198](https://github.com/KoalaFacts/HeroCrypt/issues/198).
- **Curves, Poly1305, BalloonHashing & Lifecycle:** Enforce Ed25519 canonical `y < p`, `0 <= S < L`, and small-order rejection; enforce Secp256k1 low-S verification, safe malformed-key rejection, and branchless constant-time Montgomery ladder with complete projective formulas; replace Curve25519 secret-indexed swaps with branchless `CSwap` and clear `Long10` temporaries; replace Poly1305 `BigInteger % P` with constant-time 26-bit limb `poly1305-donna-32` (zero heap allocs); defensively clone caller buffers in `EcdsaBuilder`/PQC builders; fix `BalloonHashing` `Math.Abs(int.MinValue)` overflow, endianness, BCGS `delta = 3`, and DoS bounds; fix `ObjectDisposedException.ThrowIf(disposed, this)`, `SecureRandomNumberGenerator` dispose/timer races, and `KeyDerivationTree`/`KeyRotationManager` post-dispose derivation guards; gate `System.Threading.Lock` to `net10.0+` and convert `LockReleaser` to a zero-alloc `readonly struct`.

### Added

- **PQC Hardening & Hybrid Encryption:** Harden `ML-KEM`, `ML-DSA`, and `SLH-DSA` with parameter-set downgrade rejection, strict single-block `PemEncoding.TryFind` label validation, lazy `SecretKeyPem`, handle-safe constructors, `CiphertextSizeInBytes`, raw/DER/seed `Span`/`Try*` parity, and all 6 FIPS 205 SLH-DSA SHAKE variants. Add X-Wing (`draft-connolly-cfrg-xwing-kem`: X25519 + ML-KEM-768) KEM (`HeroCryptBuilder.XWing()`) and `HybridPqcEncryptionBuilder` (`HeroCryptBuilder.HybridPqc()`). Add stateless binary `MLDsaOperations` and `MLDsaBinaryKeyPair` (`net10.0`/`net11.0`, zero `SYSLIB5006` warnings from HeroCrypt public APIs).
- **JOSE / ASN.1 & `netstandard2.0`/`2.1` RSA + ECDSA:** Add pure-managed `Asn1KeyCodec` (`System.Formats.Asn1`) enabling full RSA (`RS256/384/512`, `PS256/384/512`) and ECDSA (`P-256/384/521`, PKCS#8 + SEC1 private keys, SPKI public keys) support on `netstandard2.0`/`2.1` with strict trailing-byte rejection, strict named-curve OID validation, explicit IEEE P1363 format, and ≥ 2048-bit RSA enforcement across all 6 TFMs. Add Ed25519 32-byte seed, 64-byte expanded key (always re-deriving solely from the first 32-byte seed), and strict RFC 8410 PKCS#8 (48B) / SPKI (44B) support with full RFC 8032 vectors.
- **Stateless Hot-Path APIs & Exception Separation:** Add lock-free `CryptoSignatures` (`HS256/384/512`, `RS/PS`, `ES256/384/512`, `Ed25519`) and unified `CryptoKeyGenerator`, strictly separating invalid key formats (throw `ArgumentException`/`CryptographicException`) from invalid/mismatched signatures (return `false`). Add cross-`AssemblyLoadContext` `netstandard2.0` ↔ host bidirectional interop tests, `AesCfbCoreTests`, and `ShaCoreTests`.

### Changed

- Add `HeroCryptBuilder.AesGcm()` and `HeroCryptBuilder.XEdDsa()` facade methods; allow legitimate empty data/password/salt inputs in `HashBuilder`, `SignatureBuilder`, `VerificationBuilder`, and `KeyDerivationBuilder`.
- Add zero-allocation `Span<byte>`/`Try*` APIs to `HkdfCore`/`HkdfBuilder`, eliminate `DoubleRatchetSession` skipped-key deep cloning, replace reflection in `ExtensionsToPgpAlgorithmId` with AOT-safe switches, fix `HardwareAccelerationDetector` CPUID/ARM checks and `ConstantTimeOperations.ValidatePkcs1Padding`, and remove dead `RsaOaep.cs`/`CryptographyPolyfills.cs`.

## [1.1.0] - 2026-10-14

### Fixed

- Map all six SLH-DSA security levels to .NET 10's native SHA2 parameter sets
  instead of unconditionally rejecting key generation. Reject unknown levels;
  verify native PEM identity, signature sizes and bidirectional signing with context.

### Added

- Add normalized XEdDSA signatures and classical X3DH identity/prekey handshake
  APIs with explicit expected-identity checks, bounded prekey/replay storage and
  atomic first-message acceptance into Double Ratchet. Consume OPKs only after
  authentication; document directory-withholding and in-memory lifecycle limits.
- Add in-memory `DoubleRatchetSession` and immutable `DoubleRatchetMessage` APIs
  using HeroCrypt X25519/HKDF/ChaCha20-Poly1305 and .NET HMAC-SHA256. Support DH
  turns, bounded out-of-order delivery and replay rejection, with no state changes
  on authentication failure. Document authenticated bootstrap requirements and
  the separate X3DH bootstrap API, absent Signal wire compatibility and persistent-state support.

### Changed

- Align HeroCrypt's license text, package metadata, documentation and release
  validation with Apache-2.0. Preserve third-party license notices.
- Refresh stable .NET packages and SDK patches, test infrastructure, Remotion
  and frontend dependency lockfiles. Preserve the test telemetry provider's
  upstream-selected Application Insights 2.x dependency and the SDK-owned .NET Standard
  compatibility package.
- Remove Bouncy Castle from the production library and NuGet dependency graph;
  retain it only as a private test dependency for independent comparisons.
- Implement portable managed SEC 2 secp256k1 arithmetic, RFC 6979 deterministic
  ECDSA with low-S signatures, and RIPEMD-160 for BIP32 HASH160 fingerprints.
  Preserve public key/signature formats and BIP32 vectors. Managed secp256k1
  remains variable-time and does not guarantee complete secret zeroization.
- Reject noncanonical SEC public-key encodings and gate release packages against
  accidental Bouncy Castle dependencies or embedded assemblies.

### Validation and usage

- Qualify XEdDSA, X3DH and Double Ratchet with independent vectors/reference
  decryption, adversarial delivery, concurrency and lifecycle checks. Full runtime
  results and packaged consumers are recorded in [X3DH qualification](docs/x3dh-validation.md).
- Peer identity authentication remains the caller's responsibility; session/prekey
  state is in memory. This HeroCrypt wire profile does not provide Signal wire
  compatibility or PQXDH. See [X3DH usage](docs/x3dh.md),
  [Double Ratchet usage](docs/double-ratchet.md) and
  [cryptographic validation limits](docs/cryptographic-validation.md).

## [1.0.5] - 2026-10-04

This security patch intentionally rejects unsafe or nonstandard inputs accepted by
earlier versions. Review the migration guidance before upgrading stored data or
key rings. Supported profiles and remaining limits are in
[production readiness](PRODUCTION_READINESS.md); no completed independent
professional security audit is claimed.

### Security

- Authenticate current recipient-ring encryption permission, primary/subkey
  binding, expiration and revocation before selecting a key. Reject appended
  unbound keys and prevent separately configured raw keys from bypassing a
  matching ring's policy. Raw packet-only use remains explicitly caller-managed.
- Reject short SEIPD v1 ciphertext before CFB indexing, normalize public session-key
  and integrity failures, compute the full MDC before rejecting framing, and clear
  rejected temporary plaintext. This does not qualify RSA PKCS#1 v1.5 decryption
  against remotely observable timing oracles; see the production scope.
- Restrict high-level message encryption to implemented AES-128/192/256 ciphers.
  Previously selected Twofish/Camellia labels could describe an AES-CFB payload.
  Such mislabeled historical output needs trusted recovery, not automatic fallback.
- Derive recipient metadata from the actual PKESK packet. V6 key IDs use the first
  eight fingerprint bytes; key version and session-packet version are distinct.
- Add the RFC 9580 `SeipdV2` feature bit (0x08); retain reserved historical 0x02/0x04
  public values with obsolete warnings. Conservative generator defaults remain
  MDC-only; adding a bit does not implement OCB or recipient negotiation.
- Correct OpenPGP encrypted envelopes to RFC 9580: AES-GCM key/IV derivation,
  authenticated chunk framing, v4/v6 SKESK wrapping and counts, v6 PKESK recipient
  fields, RSA v6 sessions and X25519 HKDF/AES-128 Key Wrap. Enforce session/container
  version combinations and authenticate each candidate before selecting it.
  Historical nonstandard ciphertext requires trusted re-encryption; see
  [migration notes](docs/migration-guide.md#openpgp-encrypted-envelope-correction-after-v104).
- Reject incomplete OpenPGP AEAD chunks instead of ignoring bytes before the
  final authentication tag. Require both a data-chunk tag and a final summary
  tag; malformed or modified encrypted data returns no plaintext.
- Preserve OpenPGP key-ring context during document verification. Require current
  authenticated Sign permission, exact subkey bindings and independently authenticated
  embedded signing-subkey cross-certification; reject current key expiration/revocation
  and raw/ring configuration bypasses. Strengthen requested binding validation while
  retaining explicit single-key cryptographic verification and encryption-only subkeys.
  See [migration notes](docs/migration-guide.md#openpgp-signing-key-policy-after-v104).
- Authenticate OpenPGP algorithm preferences and primary User ID selection using
  current self-signatures. Scope signature queries to the exact signed User ID or
  primary/subkey pair and export each signature occurrence once beside its object.
  Retain unverified imported layout separately from cryptographic association.
  Correct Preferred AEAD Ciphersuites to RFC 9580 type 39; legacy type 34 requires
  trusted re-signing. See [migration notes](docs/migration-guide.md#openpgp-preferences-and-object-association-after-v104).
- Authenticate OpenPGP primary-key revocation status and reasons in public and
  secret key-ring getters. Reject invalid-only evidence, preserve confirmed status
  alongside invalid packets, and prevent packet-order softening of compromise
  reasons. Treat ambiguous or unsupported reasons conservatively; only known
  superseded and retired key reasons are classified as soft.
  See [migration notes](docs/migration-guide.md#openpgp-revocation-status-changes-after-v104).
- Resolve OpenPGP primary-key expiration from the newest authenticated current
  self-signature for the signed object. Reject missing, conflicting or unsupported
  policy evidence instead of treating it as an unlimited lifetime. Generate V6
  Direct Key self-signatures and authenticate the policy used by expiration updates.
  See [migration notes](docs/migration-guide.md#openpgp-expiration-policy-changes-after-v104).
- Require authenticated bindings for every subkey when OpenPGP binding validation
  is requested. Authenticate primary-key and subkey revocations, reject unsupported
  revocation evidence and scope each subkey status to its signed target. Correct
  version-prefixed issuer fingerprint matching in structural checks.
- Preserve parsed OpenPGP signature-subpacket length encodings so verification
  authenticates received bytes. Reject length-form changes without re-signing and
  accept independently signed legal five-octet encodings. Newly created subpackets
  continue to use minimal length encodings.
- Bind OpenPGP verification results to the actual verification key, validate issuer
  hints and signature/key versions and algorithms, and reject weak hashes,
  unsupported critical semantics and malformed RSA signature encodings.
- Reject ambiguous single-signature message streams and mismatched one-pass
  metadata. Return false for truncated packet framing in signed-message `TryRead`.
- Reuse the V6 signature salt in its one-pass packet and select V6 signatures for
  V6 keys. Explicit V6 mode requires a V6 key in either configuration order.
- Correct V6 signature salt sizes to RFC 9580 Table 23 and reject unsupported
  hash identifiers instead of assigning a default salt length.
- Scope OpenPGP verification to cryptographic checks under supplied keys.
- Correct V4/V6 signature header/trailer lengths and key-material prefixes; bind V6
  salts in certification, binding, revocation, expiration and rotation signatures.
  Historical nonstandard signatures require trusted re-signing/certification;
  no legacy verification fallback is provided. See
  [migration notes](docs/migration-guide.md#openpgp-signature-hash-correction-after-v104).
- Normalize canonical document line endings in both signing and verification while
  preserving authenticated trailing spaces and tabs.

### Release qualification

- Test Release builds and actual package consumers on supported runtime/OS profiles;
  add independent Bouncy Castle v4 RSA/AES message and tamper checks.
- Pin qualified SDK/tool versions, require locked audited dependencies and the exact
  main commit's complete CI gate, and stop release-workflow source mutation.
- Validate package provenance, framework contents and bundled license/security
  documents; compare repeated-build payloads and independently rebuild downloaded
  release packages before NuGet publication. Existing versions are never overwritten.
- Replace stale blanket readiness/audit claims with profile-specific limits and
  explicit migration and partial-publication recovery guidance.

## [1.0.4] - 2026-09-30

### Migration required

- Review stored hybrid envelopes and imported keys before upgrading. RSA envelopes
  require canonical algorithm metadata, a 32-byte payload key, RSA keys of at least
  2048 bits and strict single PEM/DER encoding. Low-order X25519 inputs are rejected;
  nonstandard historical high-bit decoding may change decryption results.
- Explicit X25519/ML-KEM nonces are now honored and deterministic mode is rejected.
  Ensure callers provide unique nonces and remove deterministic-mode configuration.
  See [hybrid migration](docs/migration-guide.md#hybrid-encryption-hardening-in-v104).

### Security

- Harden RSA hybrid envelopes with canonical AEAD selection, imported RSA key
  minimums, a 32-byte payload-key requirement, strict single PEM/DER validation
  and deterministic disposal/clearing of owned secret buffers.
- Reject all-zero X25519 agreement output, including low-order input aliases.
  Correct RFC 7748 high-bit input decoding and cover known-key hybrid ciphertexts.
- Restore accidentally excluded .NET 10 ML-KEM encryption suites and enforce
  selected key parameter sets on encapsulation, decapsulation and public-key import.
- Honor explicit AEAD nonces in X25519/ML-KEM hybrid operations, validate nonce
  lengths and reject deterministic mode instead of silently ignoring these options.
- Clarify custom hybrid encryption's sender, replay, context and metadata limits.
  See [migration notes](docs/migration-guide.md#hybrid-encryption-hardening-in-v104).

### Testing

- Replace the random ChaCha20 single-byte inequality assertion with an RFC 8439
  known vector. A zero keystream byte legitimately leaves a plaintext byte unchanged.

## [1.0.3] - 2026-09-30

### Migration required

- **Review existing wallets before upgrading.** Earlier BIP39 placeholder phrases
  are nonstandard, and regenerating phrases from the same entropy can change the
  wallet. Unicode/text normalization corrections can also change existing seeds.
  Preserve trusted seeds/private keys and verify wallet identity before changing
  recovery material. See [BIP39 migration](docs/migration-guide.md#bip39-wallet-entry-changes-in-v103).
- Recompute BIP32 fingerprint metadata from trusted parents and configure the
  original Shamir reconstruction threshold explicitly. See the
  [migration guide](docs/migration-guide.md).

### Security

- Validate Shamir share indices, lengths, initialization and count before
  interpolation. Add explicit reconstruction/verification thresholds and enforce
  the builder's configured threshold. Raw shares do not authenticate their origin,
  sharing session or original threshold; the legacy overload only requires two.
- Replace the demonstration BIP39 placeholder wordlist with the official 2048-word
  English list. Apply NFKD to raw seed password/salt, validate mnemonic checksums
  during entropy decoding and wallet construction, canonicalize accepted English
  wallet inputs, guard entropy-size overflow, and clear owned temporary buffers.
  Existing placeholder phrases and historical Unicode/text derivation require
  explicit recovery review; see the migration guide before updating stored wallets.
- Correct BIP32 parent fingerprints to HASH160, enforce wallet algorithm policy,
  validate key material and root metadata, reject depth overflow and ambiguous paths,
  and isolate caller buffers from key/result cleanup. Reuse portable secp256k1 private
  derivation and run HD wallet regressions on macOS as well as Windows/Linux.
- Reject null wallet sources and blank configured paths; honor the last builder
  source selection so seed configuration cannot override a later mnemonic selection.
- Clarify unsupported public-parent derivation and xprv/xpub import/export, fingerprint
  authentication limits, and the standard non-hardened private-key exposure boundary.

### Fixed

- Use fixed distributions for key-validation acceptance and sample-entropy tests,
  eliminating random rejection by the repeated-pair heuristic. Retain separate
  random generator tests and verify the existing repeated-pair rejection boundary.

## [1.0.2] - 2026-09-30

### Security

- Disable the MPC simulation: sum, multiplication, private set intersection, and
  Beaver triple generation now throw `NotSupportedException`. The former local
  implementation ignored security models and did not provide distributed privacy
  or authenticated computation. Remove the simulated arithmetic and hash matching.
- Add rejection regressions for security model and policy bypasses, silent sum
  truncation, invalid multiplication thresholds, and corrupted Beaver triples.
  Document migration and update protocol availability claims.

## [1.0.1] - 2026-09-30

### Security

- Disable the forgeable threshold signature simulation. Threshold key generation,
  partial signing, combination, and verification now throw `NotSupportedException`.
  Remove the corporate approval example and document migration of existing approvals.
- Correct unsigned constant-time equality and modular reduction over the full
  32-bit range; retain a fixed 32-round reduction algorithm.

## [1.0.0] - 2026-09-29

See [GitHub Release](https://github.com/KoalaFacts/HeroCrypt/releases/tag/v1.0.0) for details.


## [0.3.0] - 2026-01-28

See [GitHub Release](https://github.com/KoalaFacts/HeroCrypt/releases/tag/v0.3.0) for details.


## [0.2.0] - 2026-01-22

See [GitHub Release](https://github.com/KoalaFacts/HeroCrypt/releases/tag/v0.2.0) for details.


## [0.1.2] - 2026-01-14

See [GitHub Release](https://github.com/KoalaFacts/HeroCrypt/releases/tag/v0.1.2) for details.


## [0.1.1] - 2026-01-14

See [GitHub Release](https://github.com/KoalaFacts/HeroCrypt/releases/tag/v0.1.1) for details.


## [0.1.0] - 2026-01-14

See [GitHub Release](https://github.com/KoalaFacts/HeroCrypt/releases/tag/v0.1.0) for details.


All notable changes to HeroCrypt will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Documentation
- Correct ring signature and zk-SNARK availability claims: their insecure prototypes
  were removed before the first release. Record the historical forgery reproductions
  and inspection of all 24 library assemblies in the six public NuGet versions.
- Mark threshold signature operations as disabled in readiness and onboarding guides.

### Added
- Text encoding convenience methods on operation builders (EncryptionBuilder, DecryptionBuilder, HashBuilder, SignatureBuilder, VerificationBuilder, KeyDerivationBuilder)
  - Hex encoding: `*AsHex`, `*ToHex()`, `Get*AsHex()`, `With*FromHex()`
  - Base64 encoding: `*AsBase64`, `*ToBase64()`, `Get*AsBase64()`, `With*FromBase64()`
  - Base64Url encoding: `*AsBase64Url`, `*ToBase64Url()`, `Get*AsBase64Url()`, `With*FromBase64Url()`
- Post-Quantum Cryptography - .NET 10+ Native Support ✅ **Production Ready**
  - ML-KEM (FIPS 203) - Key encapsulation mechanism with ML-KEM-512/768/1024
  - ML-DSA (FIPS 204) - Digital signatures with ML-DSA-44/65/87
  - SLH-DSA (FIPS 205) - Stateless hash-based signatures (Small/Fast variants)
  - Unified HeroCryptBuilder with fluent API for PQC operations
  - Algorithm-specific builders (MLKemBuilder, MLDsaBuilder, SlhDsaBuilder)
  - Comprehensive test suite with 45+ tests including integration and real-world examples
  - Security hardening: PEM validation, secure memory operations, disposal safety
  - Platform support: Windows CNG with PQC or OpenSSL 3.5+
- Post-Quantum Cryptography (Phase 3E) - Reference implementations
  - CRYSTALS-Kyber (ML-KEM, FIPS 203) key encapsulation mechanism
  - CRYSTALS-Dilithium (ML-DSA, FIPS 204) digital signatures
  - SPHINCS+ (SLH-DSA, FIPS 205) stateless hash-based signatures
  - Multiple security levels (128-bit, 192-bit, 256-bit post-quantum)
- Key Derivation & Management (Phase 3D)
  - Shamir's Secret Sharing with GF(256) finite field arithmetic
  - BIP32 Hierarchical Deterministic Wallets
  - BIP39 Mnemonic Codes for seed generation (12/15/18/21/24 words)
  - Balloon Hashing for memory-hard password hashing
- Advanced Symmetric Algorithms (Phase 3C)
  - AES-OCB (Offset Codebook Mode) - RFC 7253 AEAD
  - HC-256 stream cipher (eSTREAM portfolio, 256-bit security)
- Project infrastructure and community guidelines
  - SECURITY.md with vulnerability reporting policy
  - CONTRIBUTING.md with comprehensive contribution guidelines
  - CHANGELOG.md for version tracking
  - EditorConfig for consistent code style
  - GitHub issue and pull request templates
  - Dependabot configuration for automated dependency updates
  - CodeQL security scanning workflow

### Documentation
- Added comprehensive algorithm selection guide (docs/algorithm-selection.md)
- Added text encoding conventions section to API patterns guide
- Added text encoding issues section to troubleshooting guide
- Added text encoding performance section to performance guide
- Added working with text formats section to getting started guide
- Enhanced XML documentation on operation builders with encoding examples
- Added `<seealso>` tags to all encoding methods for IntelliSense discoverability
- Added cross-references between all documentation pages for encoding topics
- Added FluentApiDemo.cs example showcasing all text encoding convenience methods
- Enhanced migration guide with text encoding migration patterns

### Changed
- **BREAKING**: Dropped .NET 6.0 and .NET 7.0 support - Now requires .NET 8.0+ or .NET Standard 2.0
- Updated DEVELOPMENT_ROADMAP.md marking Phases 3C, 3D, 3E, and 3F as completed
- Enhanced README.md with all new cryptographic features
- Improved documentation with production requirement warnings for reference implementations
- Updated all documentation to reflect .NET 8.0/9.0/10.0 as supported modern frameworks
- Updated GitHub workflows to build and test on .NET 8.0/9.0/10.0 only

### Fixed
- BIP32 Hierarchical Deterministic Wallets
  - Fixed secp256k1 public key derivation using .NET's ECDsa implementation
  - Corrected chain code generation for hardened and non-hardened child key derivation
  - All 37 BIP32 test vectors now passing on all platforms
- ML-KEM (Post-Quantum KEM) on .NET 10
  - Fixed buffer size requirements - now uses exact ciphertext sizes per algorithm variant
  - ML-KEM-512: 768 bytes, ML-KEM-768: 1088 bytes, ML-KEM-1024: 1568 bytes
  - Resolved ArgumentException on .NET 10 native implementation
- Rabbit Stream Cipher (RFC 4503)
  - Fixed key and IV endianness to match RFC specification (little-endian)
  - Corrected g-function implementation and block counter byte ordering
  - Updated test vectors to match RFC 4503 reference implementation
- Curve25519 (RFC 7748)
  - Fixed iterated test implementation to correctly update u and k values
  - Now correctly implements RFC 7748 Section 5.2 iteration algorithm
- ChainOfTrust Post-Quantum test
  - Fixed ML-DSA verification to include context parameter using fluent API
- Build warnings
  - Reduced build warnings from ~11,200 to ~2,242 (80% reduction)
  - Fixed SYSLIB0053 obsolete API warnings with conditional compilation
  - Updated Polyfill package to 9.0.3 for .NET Standard 2.0 compatibility
  - Fixed CS0168 unused variable warnings across the codebase

### Security
- Added comprehensive security policy and vulnerability reporting process
- Documented security best practices for HeroCrypt usage
- Identified and clearly marked reference implementations requiring full production implementations

## [0.9.0] - 2024-12-XX (Phase 3B Complete)

### Added
- Modern Symmetric Cryptography (Phase 3B)
  - ChaCha20-Poly1305 (RFC 8439) with SIMD optimizations
  - XChaCha20-Poly1305 (extended 24-byte nonce)
  - AES-GCM with hardware acceleration
  - AES-CCM (RFC 3610)
  - AES-SIV (RFC 5297) - nonce-misuse resistant
  - Streaming encryption support
- Performance benchmarking framework structure

### Changed
- Optimized ChaCha20 with AVX2 SIMD instructions
- Enhanced AEAD framework for authenticated encryption

## [0.8.0] - 2024-11-XX (Phase 3A Complete)

### Added
- Elliptic Curve Cryptography (Phase 3A)
  - Curve25519 (X25519 key exchange)
  - Ed25519 (digital signatures)
  - Secp256k1 (Bitcoin-compatible)
  - Hardware-accelerated field arithmetic
  - Comprehensive ECC service interface

### Changed
- Improved ECC performance with optimized field operations

## [0.7.0] - 2024-10-XX (Phase 2 Complete)

### Added
- Infrastructure & Security Hardening (Phase 2)
  - Hardware acceleration detection (AVX2, AES-NI)
  - Secure memory management with automatic zeroing
  - Constant-time comparison operations
  - Fluent API builders for common scenarios
  - Comprehensive testing framework
  - Security policies and configuration system
  - Observability and telemetry infrastructure

### Changed
- Refactored core algorithms for better performance
- Enhanced error handling and validation

### Security
- Implemented constant-time operations for sensitive comparisons
- Added secure memory management for key material
- Improved side-channel attack resistance

## [0.6.0] - 2024-09-XX (Phase 1 Complete)

### Added
- Foundation & Core Algorithms (Phase 1)
  - Argon2 Password Hashing (Argon2d, Argon2i, Argon2id)
    - Full RFC 9106 compliance
    - Configurable memory, iterations, and parallelism
    - Secure salt generation
  - Blake2b Hashing
    - Full RFC 7693 compliance
    - Variable output sizes (1-64 bytes)
    - Keyed hashing (MAC) support
    - Blake2b-Long for outputs > 64 bytes
  - RSA Encryption & Digital Signatures
    - PKCS#1 v2.2 support
    - Key generation (512-4096 bits)
    - PKCS#1 v1.5 and OAEP padding
  - PGP-compatible Encryption
    - Hybrid encryption with AES session keys
    - RSA key pair support
    - Passphrase protection for private keys
  - Multi-framework targeting (.NET Standard 2.0, .NET 8-10)
  - Dependency injection support

### Changed
- Initial release architecture and project structure

## [0.1.0] - 2024-08-XX (Initial Release)

### Added
- Project initialization
- Basic project structure
- NuGet package configuration
- CI/CD pipeline setup
- Initial documentation

---

## Release Types

### Major Releases (x.0.0)
- Breaking API changes
- Major architectural changes
- Removal of deprecated features

### Minor Releases (0.x.0)
- New features (backward compatible)
- New algorithm implementations
- Performance improvements
- Deprecated features (with migration path)

### Patch Releases (0.0.x)
- Bug fixes
- Security patches
- Documentation improvements
- Minor performance optimizations

## Deprecation Policy

- Features marked as deprecated will be supported for at least 2 minor versions
- Deprecation warnings will be added via `[Obsolete]` attributes
- Migration guides will be provided in release notes
- Security-critical deprecations may be expedited

## Security Updates

Security vulnerabilities will be addressed with highest priority:
- **Critical**: Immediate patch release within 24-48 hours
- **High**: Patch release within 7 days
- **Medium**: Included in next scheduled release
- **Low**: Included in next minor release

## Links

- [Homepage](https://github.com/KoalaFacts/HeroCrypt)
- [Documentation](https://github.com/KoalaFacts/HeroCrypt/tree/main/docs)
- [Issue Tracker](https://github.com/KoalaFacts/HeroCrypt/issues)
- [NuGet Package](https://www.nuget.org/packages/HeroCrypt)

---

*This changelog is maintained by the HeroCrypt development team.*
*For security advisories, see [SECURITY.md](SECURITY.md).*
