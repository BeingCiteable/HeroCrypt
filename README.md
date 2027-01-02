# HeroCrypt

[![NuGet Version](https://img.shields.io/nuget/v/HeroCrypt.svg)](https://www.nuget.org/packages/HeroCrypt/)
[![Build Status](https://github.com/KoalaFacts/HeroCrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/KoalaFacts/HeroCrypt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![.NET Standard](https://img.shields.io/badge/.NET%20Standard-2.0%20|%202.1-purple)](https://dotnet.microsoft.com/download)
[![.NET](https://img.shields.io/badge/.NET-8.0%20|%209.0%20|%2010.0%20|%2011.0-purple)](https://dotnet.microsoft.com/download)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Deps%20(.NET%208%2B)-0-success)](https://www.nuget.org/packages/HeroCrypt/)
[![Native AOT](https://img.shields.io/badge/Native%20AOT-Compatible-brightgreen)](https://learn.microsoft.com/dotnet/core/deploying/native-aot/)

**Fast, zero-allocation, Native AOT-ready cryptography for modern .NET — with portable post-quantum cryptography across every OS and target framework.**

One `using HeroCrypt;` gives you `Crypto.*` `Span`/`Try*` one-liners, SIMD-accelerated AEAD/hashing/KDF/EdDSA, thread-safe ref-counted `*KeyHandle`s, all three NIST PQC standards (**ML-KEM**, **ML-DSA**, **SLH-DSA**), **OpenPGP (RFC 9580)**, **FROST (RFC 9591)**, **BIP32/39**, **JWK**, and **Streaming AEAD** — with **zero third-party runtime dependencies on `.NET 8–11`**.

```bash
dotnet add package HeroCrypt
```

### What Makes HeroCrypt Stand Out

- **SIMD-accelerated speed** — Beats `BouncyCastle.Cryptography 2.7.0` across AEAD (**2×–21×**), hashing (**1.25×–6.7×**), Ed25519/Ed448 (**1.15×–1.89×**), and PQC (**1.9×–2.9×**); beats **`.NET BCL`** on `ChaCha20-Poly1305` (**1.5×–1.6×**).
- **Verified `0 B/op` hot paths** — Caller-buffer `Span`/`Try*` APIs allocate **0 bytes** on steady state across all 9 AEADs (36/36 `AeadBenchmarks` rows), hashing, HMAC/HKDF, Ed25519/Ed448, RSA, ML-KEM, ML-DSA, and SLH-DSA; `Argon2id` and `scrypt` drop **311×–1,152×** in allocations.
- **Portable PQC everywhere** — Full **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **FIPS 205 (SLH-DSA, all 12 SHA2 & SHAKE sets)**, and **X-Wing** on **`netstandard2.0`–`net11.0`** and **Windows / Linux / macOS** (native `.NET 10+` OS providers when available, pure-managed fallbacks everywhere else).
- **Zero runtime deps & Native AOT clean** — **0 external NuGet dependencies on `.NET 8–11`**, `IsAotCompatible` + `IsTrimmable` with **0 trim/AOT warnings**, plus full `.NET Standard 2.0 / 2.1` support.
- **Ergonomic, unified SDK** — Single `using HeroCrypt;` root facade (`Crypto.*`), reusable ref-counted `*KeyHandle`s, policy enforcement (`Standard` / `Strict` / `Compliance`), and fluent builders (`HeroCryptBuilder`).

> **Production scope:** Qualify the exact API, runtime, and protocol profile used by your application. HeroCrypt includes standards-tested primitives, pure-managed cross-platform fallbacks, and educational reference protocols; it does not claim an independent third-party security audit or FIPS 140 certification. See [Production Readiness](PRODUCTION_READINESS.md), [Security Policy](SECURITY.md), and the [Migration Guide](docs/migration-guide.md).

## Why HeroCrypt?

| Capability | HeroCrypt | .NET BCL | BouncyCastle 2.7 |
| --- | :---: | :---: | :---: |
| **Zero runtime dependencies (`.NET 8–11`)** | **Yes (0 deps)** | Built-in | External package |
| **Native AOT & trimming (`0` warnings)** | **Yes (`.NET 8–11`)** | Yes | Reflection / size heavier |
| **`0 B/op` `Span` / `Try*` + ref-counted key handles** | **Yes (broad)** | Partial | No (allocates per op) |
| **Portable PQC (`ML-KEM`, `ML-DSA`, `SLH-DSA`) on macOS & `< .NET 10`** | **Yes (all 6 TFMs)** | `.NET 10+` & OS-gated | Yes (high alloc) |
| **Modern AEADs (`ChaCha20`, `XChaCha20`, `GCM-SIV`, `OCB`, `EAX`, `CCM`, `SIV`, `Ascon`)** | **Yes (all 6 TFMs)** | `AES-GCM`/`ChaCha20` only | Yes (slower, allocates) |
| **`AES-GCM` on `.NET Standard 2.0 / 2.1`** | **Yes (`ManagedAesGcm`)** | No | Yes |
| **Fast memory-hard KDFs (`Argon2id` AVX2, `scrypt` SSE2)** | **Yes (pooled)** | No | Scalar, high alloc |
| **Built-in `StreamingAead`, `JWK`, `HPKE`, `OpenPGP`, `FROST`, `BIP32/39`** | **Yes** | No | Partial |

## Performance Highlights

Measured with BenchmarkDotNet `v0.15.8` (`--job short`, `.NET 11.0.0`, X64 RyuJIT `x86-64-v4`, AMD Ryzen AI 9 HX PRO 370, Windows 11). See [docs/benchmarks.md](docs/benchmarks.md) for the full 115-benchmark suite, methodology, and Waves 1–8 history.

| Operation | HeroCrypt | Baseline / Competitor | Advantage |
| --- | ---: | ---: | --- |
| **`AES-256-GCM`** Encrypt (`AesGcmKeyHandle`, `1024 B`) | **0.45 μs** (`0 B`) | BCL `0.46 μs` · BC `9.56 μs` (`1.7 KB`) | **BCL parity · 21.2× faster than BC** |
| **`AES-256-GCM`** Decrypt (`AesGcmKeyHandle`, `1024 B`) | **0.50 μs** (`0 B`) | BCL `0.44 μs` · BC `8.67 μs` (`1.7 KB`) | **BCL parity · 17.2× faster than BC** |
| **`AES-256-GCM`** One-shot (`64 B` / `1024 B`) | **0.39 / 0.88 μs** (`0 B`) | Pre-W6 `2.15 / 2.43 μs` (`80 B`) | **5.5× / 2.8× faster, 0 B** |
| **`ChaCha20-Poly1305`** Encrypt (`1024 B`) | **2.10 μs** (`0 B`) | BCL `3.34 μs` · BC `4.13 μs` (`288 B`) | **1.60× faster than BCL · 1.97× vs BC** |
| **`ChaCha20-Poly1305`** Decrypt (`1024 B`) | **2.35 μs** (`0 B`) | BCL `3.47 μs` · BC `5.72 μs` (`368 B`) | **1.48× faster than BCL · 2.44× vs BC** |
| **`AES-OCB` / `AES-GCM-SIV` / `Ascon-128a`** (`1024 B`) | **0.79 / 1.81 / 2.14 μs** (`0 B`) | Pre-W4–W6 `20.6 / 33.7 / 5.4 μs` | **2.5×–25.9× faster, 0 B** (`Ascon 64 B`: `0.33 μs`) |
| **`BLAKE3`** (`1024 B`) | **2.46 μs** (`0 B`) | BC `16.42 μs` (`0 B`) | **6.7× faster than BC** (**17.5×** vs v1.6.0) |
| **`BLAKE2b`** (`1024 B`) | **1.97 μs** (`0 B`) | BC `2.05 μs` (`0 B`) | **Faster than BC** (**12.3×** vs v1.6.0) |
| **`SHA-256` / `SHA3-256`** (`1024 B`) | **1.69 / 3.73 μs** (`0 B`) | BC `9.94 / 4.67 μs` (`0 B`) | **5.9× / 1.25× faster than BC** |
| **`Ed25519`** Sign (`Ed25519KeyHandle`, `256 B`) | **39.5 μs** *(`37.3 μs`)* (`0 B`) | BC `45.3 μs` (`1,976 B`) | **1.15× faster than BC** (**142.8×** vs v1.6.0) |
| **`Ed25519`** Verify (`Ed25519KeyHandle`, `256 B`) | **85.3 μs** *(`77.2 μs`)* (`0 B`) | BC `77.6 μs` (`5,536 B`) | **Parity with BC, 0 B vs 5.5 KB** (**65.5×** vs v1.6.0) |
| **`Ed448`** Sign (`Ed448KeyHandle`, `256 B`) | **96.2 μs** *(`85.3 μs`)* (`0 B`) | BC `181.7 μs` (`10,369 B`) | **1.89× faster than BC** (**129.9×** vs v1.6.0) |
| **`Ed448`** Verify (`Ed448KeyHandle`, `256 B`) | **236.8 μs** *(`237.5 μs`)* (`0 B`) | BC `393.3 μs` (`8,842 B`) | **1.66× faster than BC** (**56.4×** vs v1.6.0) |
| **`ML-KEM-768`** Encapsulate | **28.9 μs** (`0 B`) | BC `65.9 μs` (`18,680 B`) | **2.28× faster, 0 B vs 18.7 KB** |
| **`ML-KEM-768`** Decapsulate | **35.6 μs** (`0 B`) | BC `101.8 μs` (`23,841 B`) | **2.86× faster, 0 B vs 23.8 KB** |
| **`ML-DSA-65`** Verify (`MLDsaKeyHandle`, `256 B`) | **168.9 μs** (`0 B`) | BC `318.8 μs` (`95,034 B`) | **1.9× faster, 0 B vs 95 KB** |
| **`SLH-DSA-SHA2-128f`** Sign / Verify | **14.27 / 1.68–2.05 ms** (`0 B`) | Pre-W6 `69.57 / 4.37 ms` | **4.88× / 2.1–2.6× faster, 0 B** (8-way AVX2 + `ArmSha256`) |
| **`SLH-DSA-SHAKE-128f`** Sign / Verify | **19.83 / 1.69 ms** (`0 B`) | Pre-W8 `36.59 / 1.98 ms` | **1.84× / 1.17× faster, 0 B** (4-way AVX2 `Permute4Avx2`) |
| **`Argon2id`** (`t=2, m=1024 KB, p=1`) | **662.8 μs** (`3.59 KB`) | Pre-W8 `5.49 ms` (`1.09 MB`) | **8.28× faster, 311× less alloc** (AVX2 `VPMULUDQ`) |
| **`scrypt`** (`N=1024, r=8, p=1`) | **1.78 ms** (`1.20 KB`) | Pre-W8 `15.52 ms` (`1.35 MB`) | **8.73× faster, 1,152× less alloc** (SSE2 diagonalized) |

> *Italics show `SignatureBenchmarks` single-suite means alongside `ComparisonBenchmarks` same-run pairs. Native Windows CNG `ML-DSA-65` signing (`1.54 ms`, `0 B`) delegates directly to the OS provider for FIPS 204 compliance while running pure-managed `ManagedMLDsa` on platforms without native support; see [docs/benchmarks.md](docs/benchmarks.md).*

## 30-Second Quick Start

One `using HeroCrypt;` gives direct access to `Crypto.*` zero-allocation `Span`/`Try*` APIs, reusable key handles, streaming AEAD, post-quantum & hybrid PQC, and fluent builders — while remaining **100% compatible** with `HeroCryptBuilder` and `HeroCrypt.Operations.*`.

### 1. Zero-Allocation AEAD & Hashing (`0 B/op`)

```csharp
using HeroCrypt;

Span<byte> key = stackalloc byte[32];
Span<byte> nonce = stackalloc byte[12];
Crypto.FillRandom(key);
Crypto.FillRandom(nonce);

ReadOnlySpan<byte> plaintext = "Hello, HeroCrypt!"u8;
Span<byte> ciphertext = stackalloc byte[plaintext.Length];
Span<byte> tag = stackalloc byte[16];
Span<byte> decrypted = stackalloc byte[plaintext.Length];

// One-shot AES-GCM (0 B/op via HardwareAes + 4-block CLMUL/PMULL on .NET 8+; ManagedAesGcm on netstandard)
Crypto.TryEncryptAesGcm(ciphertext, tag, plaintext, key, nonce);
bool aesOk = Crypto.TryDecryptAesGcm(decrypted, ciphertext, tag, key, nonce);

// Reusable handle for high-throughput AES-GCM (caches native AesGcm on .NET 8+)
using var aesHandle = Crypto.ImportAesGcmKeyHandle(key);
aesHandle.TryEncrypt(ciphertext, tag, plaintext, nonce);
aesHandle.TryDecrypt(decrypted, ciphertext, tag, nonce);

// ChaCha20-Poly1305 (0 B/op, 1.5x-1.6x faster than BCL on .NET 8+)
Crypto.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce);
bool chachaOk = Crypto.TryDecryptChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce);

// BLAKE3 & SHA-256 (0 B/op)
Span<byte> blake3 = stackalloc byte[32];
Crypto.TryHashBlake3(plaintext, blake3, out _);

Span<byte> sha256 = stackalloc byte[32];
Crypto.TryHashSha256(plaintext, sha256, out _);
```

### 2. Zero-Alloc Signatures, Reusable Key Handles & JWK

```csharp
using HeroCrypt;

ReadOnlySpan<byte> msg = "Signed with HeroCrypt"u8;

// Ed25519 & Ed448 one-shot (0 B/op across all 6 TFMs)
var (edSeed, edPub) = Crypto.GenerateEd25519KeyPair();
Span<byte> edSig = stackalloc byte[64];
Crypto.TrySignEd25519(edSeed, msg, edSig, out _);
bool edOk = Crypto.VerifyEd25519(edPub, msg, edSig);

// Reusable Ed25519 / Ed448 handles (pre-expand scalars & affine wNAF tables once, 0 B/op sign & verify)
using var edHandle = Crypto.ImportEd25519PrivateKeyHandle(edSeed);
edHandle.TrySign(msg, edSig, out _);
bool edHandleOk = edHandle.Verify(msg, edSig);

var (ed448Seed, ed448Pub) = Crypto.GenerateEd448KeyPair();
using var ed448Handle = Crypto.ImportEd448PrivateKeyHandle(ed448Seed);
Span<byte> ed448Sig = stackalloc byte[114];
ed448Handle.TrySign(msg, ed448Sig, out _);
bool ed448Ok = ed448Handle.Verify(msg, ed448Sig);

// Zero-dependency JWK export/import & RFC 7638 thumbprints (EC, OKP, RSA, AKP)
string jwk = Crypto.ExportEd25519PublicKeyJwk(edPub, kid: "ed-1", alg: "EdDSA");
string thumbprint = Crypto.ComputeJwkThumbprint(jwk);

// Reusable ECDSA, RSA (>= 2048-bit), and ML-DSA handles (thread-safe & ref-counted)
var (ecPkcs8, ecSpki) = Crypto.GenerateEcdsaKeyPair(curveSizeBits: 256);
using var ecSign = Crypto.ImportEcdsaPrivateKeyHandle(ecPkcs8, 256);
using var ecVerify = Crypto.ImportEcdsaPublicKeyHandle(ecSpki, 256);
Span<byte> ecSig = stackalloc byte[64];
ecSign.TrySign(msg, ecSig, out _);
bool ecOk = ecVerify.Verify(msg, ecSig);

var (rsaPkcs8, _) = Crypto.GenerateRsaKeyPair(keySizeBits: 2048);
using var rsaHandle = Crypto.ImportRsaPrivateKeyHandle(rsaPkcs8);

using var mlDsaKeys = Crypto.GenerateMlDsaKeyPair(); // ML-DSA-65 default
using var mlDsaHandle = Crypto.ImportMlDsaPrivateKeyHandle(mlDsaKeys.Pkcs8PrivateKey);
byte[] pqcSig = mlDsaHandle.Sign(msg);
bool pqcOk = mlDsaHandle.Verify(msg, pqcSig);
```

### 3. Post-Quantum & Hybrid PQC (All 6 TFMs + macOS)

All three NIST PQC standards (**ML-KEM / FIPS 203**, **ML-DSA / FIPS 204**, **SLH-DSA / FIPS 205**) run on every target framework and OS — using native `.NET 10+` OS providers (Windows CNG / OpenSSL 3.5+) when supported and pure-managed fallbacks (`ManagedMLKem`, `ManagedMLDsa`, `ManagedSLHDsa`) everywhere else:

```csharp
using HeroCrypt;

// Hybrid X-Wing KEM (X25519 + ML-KEM-768) + AEAD across all 6 TFMs
using var xwing = Crypto.XWing();
using var recipient = xwing.GenerateKeyPair();

var envelope = Crypto.HybridPqc().Encrypt("Quantum-safe payload", recipient.ExportPublicKey());
string plaintext = HeroCrypt.Protocols.MessageExchange.HybridPqcEncryptionBuilder
    .DecryptToString(envelope, recipient);

// SLH-DSA (FIPS 205: all 12 SHA2 & SHAKE parameter sets, all 6 TFMs)
using var slh = Crypto.SlhDsa().WithSmallVariant(128);
using var slhKey = slh.GenerateKeyPair();
byte[] slhSig = slh.WithKeyPair(slhKey).WithData("Long-term archive").Sign();
bool slhOk = slh.WithPublicKey(slhKey.PublicKeyPem).WithData("Long-term archive").Verify(slhSig);
```

### 4. Password Hashing (`Argon2id` / `scrypt`) & Streaming AEAD

```csharp
using HeroCrypt;
using HeroCrypt.Operations;

// Argon2id (AVX2 VPMULUDQ + pooled flat memory)
using var kdf = Crypto.Argon2()
    .WithPassword("mySecurePassword")
    .WithRandomSalt()
    .WithInteractivePreset();
byte[] derivedKey = kdf.DeriveKey();
Crypto.ClearMemory(derivedKey);

// Constant-memory chunked StreamingAead (also supports async overloads)
byte[] streamKey = Crypto.RandomBytes(32);
using var input = File.OpenRead("large-archive.bin");
using var encrypted = File.Create("large-archive.hcsa");
Crypto.EncryptStream(input, encrypted, streamKey, StreamingAeadAlgorithm.ChaCha20Poly1305);

using var cipherIn = File.OpenRead("large-archive.hcsa");
using var decrypted = File.Create("large-archive.out");
Crypto.DecryptStream(cipherIn, decrypted, streamKey);
```

### 5. Batteries-Included Protocols (`OpenPGP`, `FROST`, `BIP32/39`)

```csharp
using HeroCrypt;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Protocols.SecretSharing;

// OpenPGP (RFC 9580): SEIPD v2 (AES-GCM) + Argon2 S2K
using var enc = PgpMessageEncryptor.Create()
    .WithPassphrase("correct-horse-battery-staple")
    .WithArgon2()
    .WithAes256()
    .WithAead(AeadAlgorithm.Gcm);
var pgpMessage = enc.EncryptText("Confidential OpenPGP message");

using var dec = PgpMessageDecryptor.Create().WithMessagePassphrase("correct-horse-battery-staple");
string pgpPlaintext = dec.Decrypt(pgpMessage).GetDataAsString();

// FROST(Ed25519, SHA-512) 2-of-3 threshold signatures (RFC 9591)
using var pkg = FrostEd25519.GenerateKeys(maxParticipants: 3, threshold: 2);
ReadOnlySpan<byte> msg = "Approved by quorum"u8;
var (n1, c1) = FrostEd25519.Commit(pkg.KeyShares[0]);
var (n3, c3) = FrostEd25519.Commit(pkg.KeyShares[2]);
var commitments = new[] { c1, c3 };
var s1 = FrostEd25519.SignShare(pkg.KeyShares[0], n1, commitments, msg);
var s3 = FrostEd25519.SignShare(pkg.KeyShares[2], n3, commitments, msg);
byte[] frostSig = FrostEd25519.Aggregate(
    commitments, new[] { s1, s3 }, pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 2);
bool valid = Crypto.VerifyEd25519(pkg.GroupPublicKey, msg, frostSig);

// BIP32 / BIP39 HD wallets (xprv / xpub / watch-only CKDpub)
var account = Crypto.HdWallet().GenerateMnemonic(wordCount: 24).WithPath("m/44'/0'/0'").Derive();
string xpub = account.ToPublicExtendedKey();
var watchChild = Crypto.HdWallet().FromExtendedKey(xpub).WithPath("m/0/0").Derive();
```

## Verified `0 B/op` Hot Paths

On `.NET 8+` steady state, the following caller-buffer (`Span`/`Try*`) APIs allocate **0 bytes per operation** (zero GC pressure):

| Category | Verified `0 B/op` Operations |
| --- | --- |
| **AEAD (all 36/36 suite rows)** | `AES-GCM` (one-shot `<= 16 KB` & `AesGcmKeyHandle`), `ChaCha20-Poly1305`, `XChaCha20-Poly1305`, `AES-GCM-SIV`, `AES-EAX`, `AES-OCB`, `AES-CCM`, `AES-SIV`, `Ascon-128` / `Ascon-128a` |
| **Hashing, MAC & KDF** | `BLAKE3` (+ keyed/XOF/derive-key), `BLAKE2b`, `BLAKE2s`, `SHA-2` (`224/256/384/512/512-256`), `SHA-3` (`256/384/512`), `SHAKE128/256`, `RIPEMD-160`, `HMAC-SHA2`, `HKDF-SHA256` |
| **Signatures & Curves** | `Ed25519`, `Ed448`, `X25519` (`Curve25519`), `X448` (`Curve448`), `Secp256k1Core.TrySign` / `TryDerivePublicKey` |
| **Post-Quantum** | `ML-KEM-768` Encap/Decap, `ML-DSA-65` Sign/Verify (`MLDsaKeyHandle`, native `.NET 10+`), `SLH-DSA` (SHA2 & SHAKE Sign/`VerifyRaw`), `X-Wing` Decap |
| **Key Handles & Codecs** | `AesGcmKeyHandle`, `Ed25519KeyHandle`, `Ed448KeyHandle`, `RsaKeyHandle` & `MLDsaKeyHandle` (native `.NET 10+`), `Crypto.TryExtractEcdsaPublicKeyCoordinates`, `Crypto.TryEncodeEcdsaSubjectPublicKeyInfo` |
| **Memory & Concurrency** | `Crypto.RentSpan` (`SecureSpanScope` after pool warm-up), `SyncLock`, `Crypto.ConstantTimeEquals` |

See [Performance Guide](docs/performance-guide.md) and [netstandard2.0 SecureClear GC evidence](docs/performance/netstandard-secureclear-gc.md). Allocation measurements do not imply timing side-channel certification.

## Framework Support & Native AOT

HeroCrypt ships **6 target frameworks** in a single NuGet package with **zero third-party cryptographic runtime dependencies** (Bouncy Castle is test/benchmark-only):

| Target Framework | Runtime NuGet Dependencies | Native AOT & Trimming | Cryptography Backend |
| --- | --- | --- | --- |
| **`net11.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | `HardwareAes` + 4-block CLMUL/PMULL GHASH / BCL + native OS PQC (with pure-managed fallback) |
| **`net10.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | `HardwareAes` + 4-block CLMUL/PMULL GHASH / BCL + native OS PQC (with pure-managed fallback) |
| **`net9.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | `HardwareAes` + 4-block CLMUL/PMULL GHASH / BCL + pure-managed PQC (`ManagedMLKem`/`ManagedMLDsa`/`ManagedSLHDsa`) |
| **`net8.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | `HardwareAes` + 4-block CLMUL/PMULL GHASH / BCL + pure-managed PQC (`ManagedMLKem`/`ManagedMLDsa`/`ManagedSLHDsa`) |
| **`netstandard2.1`** | `System.Formats.Asn1 10.0.16` (+ build-only `Polyfill`) | — | Pure-managed `ManagedAesGcm`, `NistCurveMath` P-256/P-384 ECDH, `KeccakCore`, and portable FIPS 203/204/205 |
| **`netstandard2.0`** | `System.Formats.Asn1 10.0.16`, `System.Memory 4.6.3`, `Microsoft.Bcl.AsyncInterfaces 10.0.16` (+ build-only `Polyfill`) | — | Pure-managed `ManagedAesGcm`, `NistCurveMath` P-256/P-384 ECDH, `KeccakCore`, and portable FIPS 203/204/205 |

> **Target notes:** `HdWallet`, `SecretSharing`, and `ThresholdSignatures` target `netstandard2.1` and `.NET 8–11`. `HybridEncryptionBuilder` (RSA + AEAD envelope) targets `.NET 8–11`. All core primitives, AEAD (including `AES-GCM`), hashing, signatures, JWK, `StreamingAead`, HPKE, ECIES, X-Wing, `HybridPqc`, ML-KEM, ML-DSA, SLH-DSA, and OpenPGP work across all 6 TFMs. See [Production Readiness](PRODUCTION_READINESS.md).

## Feature Overview & Standards Coverage

All **36/36 `Operations/*` algorithms** are implemented with zero `[NotImplemented]` gaps across `Crypto.*`, `HeroCryptBuilder`, and `HeroCrypt.Operations.*`:

- **Authenticated Encryption & Streaming:** `AES-GCM` (SP 800-38D), `ChaCha20-Poly1305` (RFC 8439), `XChaCha20-Poly1305`, `AES-GCM-SIV` (RFC 8452), `AES-EAX`, `AES-OCB` (RFC 7253), `AES-CCM` (RFC 3610), `AES-SIV` (RFC 5297), `AES-CBC + HMAC-SHA256` (RFC 7518 §5.2.2), `Ascon-128` / `Ascon-128a` (v1.2), and constant-memory `StreamingAead`.
- **Hashing, MACs & XOFs:** `BLAKE3`, `BLAKE2b` / `BLAKE2s` (RFC 7693), `SHA-2` (`224/256/384/512/512-256`), `SHA-3` & `SHAKE128/256` (FIPS 202), `HMAC-SHA2`, `AES-CMAC`, `Poly1305`, and policy-gated `RIPEMD-160`.
- **Password Hashing, KDFs & Secret Sharing:** `Argon2d/i/id` (RFC 9106, AVX2), `scrypt` (RFC 7914, SSE2), `bcrypt` (`$2b$` default), `PBKDF2`, `HKDF` (RFC 5869), `Balloon Hashing`, `BIP32`/`BIP39`, Shamir's Secret Sharing (GF(256)), and `FROST(Ed25519, SHA-512)` (RFC 9591).
- **Signatures, Key Agreement & JWK:** `Ed25519`, `Ed448`, `X25519`, `X448` (RFC 8032 / 7748 / 8410), `NIST ECDSA` (`P-256`/`P-384`/`P-521`, IEEE P1363 + on-curve validation), `RSA` (OAEP, PSS, PKCS#1 v1.5; min 2048-bit), `Secp256k1` (RFC 6979 low-S), `HPKE` (RFC 9180 Base mode), `ECIES`, `JwkCodec` (RFC 7517/7518/7638/8037/9864), and structured `KeyFormatException`.
- **Post-Quantum Cryptography:** `ML-KEM` (FIPS 203: 512/768/1024), `ML-DSA` (FIPS 204: 44/65/87), `SLH-DSA` (FIPS 205: all 12 SHA2 & SHAKE variants), `X-Wing`, and `HybridPqc()`.
- **OpenPGP (RFC 9580 Subset) & Stream Ciphers:** V4/V6 signatures, RSA/X25519 envelopes, SEIPD v1/v2 (AES-GCM, EAX, OCB), Sign-and-Encrypt, ZIP/ZLIB/BZip2, AES/Twofish/Camellia, Argon2 S2K; `ChaCha8/12/20`, `XSalsa20`, `Rabbit` (RFC 4503), `HC-128`, `HC-256`.

## Security Policy Levels & Boundaries

Configure runtime algorithm enforcement via `SecurityPolicy` and `SecurityLevel`:

- **`SecurityLevel.None`** — disables restrictions (testing/legacy only)
- **`SecurityLevel.Standard`** — default; blocks broken primitives (MD5, SHA-1, DES, RC4, HMAC-SHA1) while permitting modern non-FIPS algorithms (ChaCha20, BLAKE2/3, Argon2, bcrypt, Ed25519, Ed448, Ascon)
- **`SecurityLevel.Strict`** — requires AEAD modes, 256-bit symmetric keys, ≥ 3072-bit RSA keys; blocks RSA PKCS#1 v1.5, RIPEMD-160, SHA-224, bcrypt, Argon2d, Ascon-128/128a, AES-CBC-HMAC-SHA256, and deterministic non-SIV nonces
- **`SecurityLevel.Compliance`** — FIPS 140-2/140-3 aligned allowlist mode (permits AES, SHA-2/3, RSA, NIST ECDSA, PBKDF2, HKDF; blocks ChaCha20, BLAKE2/3, Argon2, bcrypt, Ed25519, Ed448, X25519, Secp256k1, Ascon)

**Explicit boundaries & limitations:**
- **Disabled / unimplemented features:** MPC (`SecureSum`, `SecureMultiply`, PSI, Beaver triples) remains disabled; see [MPC migration notes](docs/migration-guide.md#mpc-security-change-in-v102). Ring signatures and zk-SNARKs are not implemented; see the [verification audit](SECURITY.md#ring-signature-and-zk-snark-verification-audit---2026-09-30). Non-EdDSA `ThresholdSignatures` schemes (`Schnorr`, `ECDSA`, `BLS`) remain unsupported.
- **Educational reference protocols:** Noise, OTR, OPAQUE, and in-memory [Double Ratchet](docs/double-ratchet.md) / [X3DH](docs/x3dh.md) profiles are not qualified production protocols.
- **Pure-managed timing caveats:** Pure-managed C# code under the CLR/JIT (including `ManagedMLKem`, `ManagedMLDsa`, `ManagedSLHDsa`, `ManagedAesGcm`, `Ed25519`/`Ed448`, and `Secp256k1`) does not carry hardware-verified constant-time certification. For remotely observable high-assurance workloads, deploy on `.NET 10+` with native OS PQC / hardware AES-GCM or isolate keys in an HSM/KMS.
- **Integration boundaries:** No integrated PKCS#11 HSM, cloud KMS/Key Vault, TPM/TEE, TLS 1.3 transport, CA/OCSP responder, or FIPS 140 certification. See [Production Readiness](PRODUCTION_READINESS.md).

## Documentation

| Topic | Guide |
| --- | --- |
| **Getting Started** | [Getting Started](docs/getting-started.md) · [Algorithm Selection](docs/algorithm-selection.md) · [API Patterns](docs/api-patterns.md) · [Common Patterns](docs/common-patterns.md) · [Examples](examples/) |
| **Production & Security** | [Production Readiness](PRODUCTION_READINESS.md) · [Security Policy](SECURITY.md) · [Best Practices](docs/best-practices.md) · [Performance Guide](docs/performance-guide.md) |
| **Support & Technical** | [Troubleshooting](docs/troubleshooting.md) · [Migration Guide](docs/migration-guide.md) · [Benchmarks](docs/benchmarks.md) · [Standards Compliance](STANDARDS_COMPLIANCE.md) · [Development Roadmap](DEVELOPMENT_ROADMAP.md) · [Test Status](TEST_STATUS.md) |

## Development

Builds use the exact .NET SDK pinned in `global.json` and locked NuGet restore:

```bash
dotnet restore --locked-mode
dotnet build --configuration Release --no-restore --framework net10.0
dotnet test --project tests/HeroCrypt.Tests/HeroCrypt.Tests.csproj --configuration Release --no-build --framework net10.0 --no-restore
```

Replace `net10.0` with `net8.0`, `net9.0`, or `net11.0` for other runtimes, or build `src/HeroCrypt/HeroCrypt.csproj` for `netstandard2.0` / `netstandard2.1`. Run benchmarks with:

```bash
dotnet run -c Release --framework net11.0 --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj -- --filter *ComparisonBenchmarks* --job short
```

## Contributing & License

Contributions are welcome via issues and pull requests — see [CONTRIBUTING.md](CONTRIBUTING.md).
Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
