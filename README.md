# HeroCrypt

[![NuGet Version](https://img.shields.io/nuget/v/HeroCrypt.svg)](https://www.nuget.org/packages/HeroCrypt/)
[![Build Status](https://github.com/KoalaFacts/HeroCrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/KoalaFacts/HeroCrypt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![.NET Standard](https://img.shields.io/badge/.NET%20Standard-2.0%20|%202.1-purple)](https://dotnet.microsoft.com/download)
[![.NET](https://img.shields.io/badge/.NET-8.0%20|%209.0%20|%2010.0%20|%2011.0-purple)](https://dotnet.microsoft.com/download)
[![Native AOT](https://img.shields.io/badge/Native%20AOT-Compatible-brightgreen)](https://learn.microsoft.com/dotnet/core/deploying/native-aot/)

A modern, standards-based cryptographic library for .NET with a single-`using` `Crypto.*` root SDK, verified `0 B/op` span hot paths, portable post-quantum cryptography (FIPS 203/204/205), OpenPGP (RFC 9580), FROST threshold signatures (RFC 9591), and 6-TFM + Native AOT support.

> **Production scope:** Qualify the exact API, runtime, and protocol profile used by your application. HeroCrypt includes standards-tested primitives, pure-managed cross-platform fallbacks, and educational reference protocols; it does not claim an independent third-party security audit or FIPS 140 certification. See [Production Readiness](PRODUCTION_READINESS.md), [Security Policy](SECURITY.md), and the [Migration Guide](docs/migration-guide.md).

## Installation

```bash
dotnet add package HeroCrypt
```

## Quick Start

One `using HeroCrypt;` gives direct access to `Crypto.*` zero-allocation `Span`/`Try*` one-liners, reusable key handles, streaming AEAD, post-quantum & hybrid PQC, and fluent builders — while remaining **100% compatible** with `HeroCryptBuilder` and `HeroCrypt.Operations.*`.

### 1. Zero-Allocation AEAD & Hashing (`0 B/op`)

```csharp
using HeroCrypt;

Span<byte> key = stackalloc byte[32];
Span<byte> nonce = stackalloc byte[12];
Crypto.FillRandom(key);
Crypto.FillRandom(nonce);

ReadOnlySpan<byte> plaintext = "Hello, HeroCrypt 1.6!"u8;
Span<byte> ciphertext = stackalloc byte[plaintext.Length];
Span<byte> tag = stackalloc byte[16];
Span<byte> decrypted = stackalloc byte[plaintext.Length];

// ChaCha20-Poly1305 (0 B/op across all 6 TFMs)
Crypto.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce);
bool ok = Crypto.TryDecryptChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce);

// AES-GCM (BCL hardware-accelerated on .NET 8+; ManagedAesGcm on .NET Standard 2.0/2.1)
Crypto.TryEncryptAesGcm(ciphertext, tag, plaintext, key, nonce);
bool aesOk = Crypto.TryDecryptAesGcm(decrypted, ciphertext, tag, key, nonce);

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

// Ed25519 & Ed448 (0 B/op signing & verification across all 6 TFMs)
var (edSeed, edPub) = Crypto.GenerateEd25519KeyPair();
Span<byte> edSig = stackalloc byte[64];
Crypto.TrySignEd25519(edSeed, msg, edSig, out _);
bool edOk = Crypto.VerifyEd25519(edPub, msg, edSig);

var (ed448Seed, ed448Pub) = Crypto.GenerateEd448KeyPair();
Span<byte> ed448Sig = stackalloc byte[114];
Crypto.TrySignEd448(ed448Seed, msg, ed448Sig, out _);
bool ed448Ok = Crypto.VerifyEd448(ed448Pub, msg, ed448Sig);

// Zero-dependency JWK export/import & RFC 7638 thumbprints (EC, OKP, RSA, AKP)
string jwk = Crypto.ExportEd25519PublicKeyJwk(edPub, kid: "ed-1", alg: "EdDSA");
string thumbprint = Crypto.ComputeJwkThumbprint(jwk);

// Reusable key handles: validate DER/raw keys once, sign/verify repeatedly
var (ecPkcs8, ecSpki) = Crypto.GenerateEcdsaKeyPair(curveSizeBits: 256);
using var ecSign = Crypto.ImportEcdsaPrivateKeyHandle(ecPkcs8, 256);
using var ecVerify = Crypto.ImportEcdsaPublicKeyHandle(ecSpki, 256);
Span<byte> ecSig = stackalloc byte[64];
ecSign.TrySign(msg, ecSig, out _);
bool ecOk = ecVerify.Verify(msg, ecSig);

// RSA (minimum 2048-bit) & ML-DSA reusable handles
var (rsaPkcs8, rsaSpki) = Crypto.GenerateRsaKeyPair(keySizeBits: 2048);
using var rsaHandle = Crypto.ImportRsaPrivateKeyHandle(rsaPkcs8);

using var mlDsaKeys = Crypto.GenerateMlDsaKeyPair(); // ML-DSA-65 default
using var mlDsaHandle = Crypto.ImportMlDsaPrivateKeyHandle(mlDsaKeys.Pkcs8PrivateKey);
byte[] pqcSig = mlDsaHandle.Sign(msg);
bool pqcOk = mlDsaHandle.Verify(msg, pqcSig);
```

### 3. Post-Quantum & Hybrid PQC (All 6 TFMs)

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

// On .NET 10+, Crypto.MLKem() and Crypto.MLDsa() also expose the primitive builders directly
// (on earlier TFMs, use MLKemBuilder.Create(), MLDsaBuilder.Create(), or Crypto.GenerateMlDsaKeyPair()).
```

### 4. Constant-Memory Streaming AEAD

```csharp
using HeroCrypt;
using HeroCrypt.Operations;

byte[] key = Crypto.RandomBytes(32);
using var input = File.OpenRead("large-archive.bin");
using var encrypted = File.Create("large-archive.hcsa");

Crypto.EncryptStream(input, encrypted, key, StreamingAeadAlgorithm.ChaCha20Poly1305);

using var cipherIn = File.OpenRead("large-archive.hcsa");
using var decrypted = File.Create("large-archive.out");
Crypto.DecryptStream(cipherIn, decrypted, key);
```

### 5. FROST Threshold Signatures (RFC 9591 Ed25519)

```csharp
using HeroCrypt;
using HeroCrypt.Protocols.SecretSharing;

// 2-of-3 trusted-dealer keygen with Feldman VSS verification
using var pkg = FrostEd25519.GenerateKeys(maxParticipants: 3, threshold: 2);
ReadOnlySpan<byte> message = "Approved by quorum"u8;

// Round 1: signers 1 and 3 commit single-use nonces
var (n1, c1) = FrostEd25519.Commit(pkg.KeyShares[0]);
var (n3, c3) = FrostEd25519.Commit(pkg.KeyShares[2]);
var commitments = new[] { c1, c3 };

// Round 2: produce partial signature shares and aggregate into a standard 64-byte Ed25519 signature
var s1 = FrostEd25519.SignShare(pkg.KeyShares[0], n1, commitments, message);
var s3 = FrostEd25519.SignShare(pkg.KeyShares[2], n3, commitments, message);
byte[] signature = FrostEd25519.Aggregate(
    commitments, new[] { s1, s3 }, pkg.GroupPublicKey, pkg.VerificationShares, message, minSigners: 2);

bool valid = Crypto.VerifyEd25519(pkg.GroupPublicKey, message, signature);
```

### 6. BIP32 / BIP39 HD Wallets (`xprv` / `xpub` / `CKDpub`)

```csharp
using HeroCrypt;

// Generate a 24-word English mnemonic, derive an account key, and export its xpub
var account = Crypto.HdWallet()
    .GenerateMnemonic(wordCount: 24)
    .WithPath("m/44'/0'/0'")
    .Derive();
string xpub = account.ToPublicExtendedKey();

// Watch-only public-parent child derivation (CKDpub) from xpub without private keys
var watchChild = Crypto.HdWallet()
    .FromExtendedKey(xpub)
    .WithPath("m/0/0")
    .Derive();
```

### 7. OpenPGP (RFC 9580) & Fluent Builders / Text Formats

```csharp
using HeroCrypt;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.OpenPgp;

// OpenPGP passphrase encryption with RFC 9580 SEIPD v2 (AES-GCM) & Argon2 S2K
using var enc = PgpMessageEncryptor.Create()
    .WithPassphrase("correct-horse-battery-staple")
    .WithArgon2()
    .WithAes256()
    .WithAead(AeadAlgorithm.Gcm);
var pgpMessage = enc.EncryptText("Confidential OpenPGP message");

using var dec = PgpMessageDecryptor.Create().WithMessagePassphrase("correct-horse-battery-staple");
string pgpPlaintext = dec.Decrypt(pgpMessage).GetDataAsString();

// Password hashing & URL-safe text helpers (HeroCryptBuilder & Crypto.* are 100% interchangeable)
using var kdf = Crypto.Argon2()
    .WithPassword("mySecurePassword")
    .WithRandomSalt()
    .WithInteractivePreset();
byte[] derivedKey = kdf.DeriveKey();
Crypto.ClearMemory(derivedKey);

using var builder = HeroCryptBuilder.Encrypt().WithAesGcm().WithRandomKey();
var encResult = builder.Encrypt("Hello, World!");
string roundTrip = HeroCryptBuilder.Decrypt()
    .WithAesGcm()
    .WithKeyFromHex(builder.GetKeyAsHex())
    .WithNonceFromBase64Url(encResult.NonceAsBase64Url)
    .DecryptFromBase64UrlToString(encResult.CiphertextAsBase64Url);
```

## Framework Support & Native AOT

HeroCrypt ships **6 target frameworks** in a single package with **zero third-party cryptographic runtime dependencies** (Bouncy Castle is test-only):

| Target Framework | Runtime NuGet Dependencies | Native AOT & Trimming | Cryptography Backend |
|------------------|----------------------------|-----------------------|----------------------|
| **`net11.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | Hardware-accelerated BCL AES-GCM + native OS PQC (with pure-managed fallback) |
| **`net10.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | Hardware-accelerated BCL AES-GCM + native OS PQC (with pure-managed fallback) |
| **`net9.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | Hardware-accelerated BCL AES-GCM + pure-managed PQC (`ManagedMLKem`/`ManagedMLDsa`/`ManagedSLHDsa`) |
| **`net8.0`** | **None (0)** | `IsAotCompatible` + `IsTrimmable` | Hardware-accelerated BCL AES-GCM + pure-managed PQC (`ManagedMLKem`/`ManagedMLDsa`/`ManagedSLHDsa`) |
| **`netstandard2.1`** | `System.Formats.Asn1 10.0.16` (+ build-only `Polyfill`) | — | Pure-managed `ManagedAesGcm`, `NistCurveMath` P-256/P-384 ECDH, `KeccakCore`, and portable FIPS 203/204/205 |
| **`netstandard2.0`** | `System.Formats.Asn1 10.0.16`, `System.Memory 4.6.3`, `Microsoft.Bcl.AsyncInterfaces 10.0.16` (+ build-only `Polyfill`) | — | Pure-managed `ManagedAesGcm`, `NistCurveMath` P-256/P-384 ECDH, `KeccakCore`, and portable FIPS 203/204/205 |

> **Target notes:** `HdWallet`, `SecretSharing`, and `ThresholdSignatures` target `netstandard2.1` and `.NET 8–11`. `HybridEncryptionBuilder` (RSA + AEAD envelope) targets `.NET 8–11`. All core primitives, AEAD (including `AES-GCM`), hashing, signatures, JWK, `StreamingAead`, HPKE, ECIES, X-Wing, `HybridPqc`, ML-KEM, ML-DSA, SLH-DSA, and OpenPGP work across all 6 TFMs. See [Production Readiness](PRODUCTION_READINESS.md).

## Feature Overview (`HeroCrypt 1.6.0`)

All **36/36 `Operations/*` algorithms** are implemented with zero `[NotImplemented]` gaps across `Crypto.*`, `HeroCryptBuilder`, and `HeroCrypt.Operations.*`:

- **Authenticated Encryption (AEAD) & Streaming**
  - `AES-GCM` (NIST SP 800-38D — BCL hardware-accelerated on `.NET 8+`, constant-time pure-managed `ManagedAesGcm` on `.NET Standard 2.0/2.1`), `ChaCha20-Poly1305` (RFC 8439), `XChaCha20-Poly1305`, `AES-GCM-SIV` (RFC 8452), `AES-EAX`, `Ascon-128` / `Ascon-128a` (v1.2), `AES-CCM` (RFC 3610), `AES-SIV` (RFC 5297), `AES-OCB` (RFC 7253), and `AES-CBC + HMAC-SHA256` (RFC 7518 §5.2.2)
  - **`StreamingAead`** (`Crypto.EncryptStream` / `DecryptStream` + async overloads) — constant-memory chunked AEAD with per-chunk nonce derivation and AAD header/index/finality binding
- **Hashing, MACs & XOFs**
  - `BLAKE3` (Merkle tree, keyed MAC, derive-key, arbitrary XOF), `BLAKE2b` & `BLAKE2s` (RFC 7693), `SHA-2` (`224/256/384/512/512-256`), `SHA-3` & `SHAKE128/256` (`KeccakCore`), `HMAC-SHA2`, `AES-CMAC`, `Poly1305`, and policy-gated `RIPEMD-160`
- **Password Hashing, KDFs & Secret Sharing**
  - `Argon2` (`Argon2d`/`Argon2i`/`Argon2id`, RFC 9106), `bcrypt` (`$2b$` default, `$2a$/$2b$/$2y$` verify), `PBKDF2`, `HKDF` (RFC 5869), `Scrypt` (RFC 7914), `Balloon Hashing`
  - **`BIP32` / `BIP39`** — Official English wordlist, checksum validation, NFKD seed conversion, private-parent & public-parent (`CKDpub`) derivation, and Base58Check `xprv`/`xpub`/`tprv`/`tpub` serialization & parsing
  - **Shamir's Secret Sharing** (GF(256)) and **FROST(Ed25519, SHA-512)** (RFC 9591 2-round threshold signatures with Feldman VSS share verification)
- **Signatures, Asymmetric, Hybrid & JWK**
  - `Ed25519`, `Ed448`, `X25519`, `X448` (RFC 8032 / RFC 7748 / RFC 8410 DER PKCS#8 & SPKI)
  - `NIST ECDSA` (`P-256`/`P-384`/`P-521`, IEEE P1363, stack-only `NistCurveMath` FIPS 186-4 on-curve checks & portable `P-256`/`P-384` ECDH), `RSA` (OAEP, PSS, PKCS#1 v1.5; **minimum 2048-bit** enforced), `Secp256k1` (RFC 6979 deterministic ECDSA with low-S normalization)
  - Reusable pre-validated handles (`EcdsaKeyHandle`, `RsaKeyHandle`, `MLDsaKeyHandle`) and structured `KeyFormatException` failure metadata
  - `HPKE` (RFC 9180 Base mode: `DHKEM(X25519)` & `DHKEM(P-256)`), `ECIES` (`P-256`/`P-384`), and zero-dependency **`JwkCodec`** (RFC 7517/7518/7638/8037/9864 for `EC`, `OKP`, `RSA`, `AKP` + SHA-256 thumbprints)
- **Post-Quantum Cryptography (All 6 TFMs + macOS)**
  - `ML-KEM` (FIPS 203: 512/768/1024), `ML-DSA` (FIPS 204: 44/65/87), `SLH-DSA` (FIPS 205: all 12 SHA2 & SHAKE variants), `X-Wing`, and `HybridPqc()` — native `.NET 10+` OS providers when available, pure-managed fallbacks (`ManagedMLKem`, `ManagedMLDsa`, `ManagedSLHDsa`) everywhere else
- **OpenPGP (RFC 9580 Subset)**
  - V4/V6 signatures, RSA/X25519 encrypted envelopes, SEIPD v1 & SEIPD v2 (AES-GCM, EAX, OCB), integrated Sign-and-Encrypt, ZIP/ZLIB/BZip2 compression, AES/Twofish/Camellia symmetric ciphers, Argon2 S2K with resource limits, and authenticated key-ring policy checks
- **Stream Ciphers**
  - `ChaCha8/12/20`, `XSalsa20`, `Rabbit` (RFC 4503), `HC-128`, `HC-256`

## Verified `0 B/op` Hot Paths

On `.NET 8+` steady state, the following caller-buffer (`Span`/`Try*`) operations allocate **0 bytes per operation** (no heap allocations, no GC pressure):

| Category | Verified `0 B/op` Operations |
|----------|------------------------------|
| **AEAD** | `Crypto.TryEncryptChaCha20Poly1305` / `TryDecrypt*`, `TryEncryptXChaCha20Poly1305` / `TryDecrypt*`, `TryEncryptAscon128` / `TryEncryptAscon128a` / `TryDecrypt*` |
| **Hashing & MAC** | `Crypto.TryHashBlake3` (+ keyed/XOF/derive-key), `TryHashBlake2b`, `TryHashBlake2s` / `TryHashBlake2s256`, `TryHashSha224/256/384/512/512_256`, `TryHashSha3_256/384/512`, `TryShake128/256`, `TryHashRipemd160`, `TryComputeHmacSha256/384/512` |
| **Signatures & Curves** | `Crypto.TrySignEd25519` / `VerifyEd25519`, `Crypto.TrySignEd448` / `VerifyEd448` / `TryDeriveEd448PublicKey`, `Curve25519` (X25519), `Secp256k1Core.TrySign` / `TryDerivePublicKey` |
| **Key Handles & Codecs** | `AesGcmKeyHandle` (`Crypto.ImportAesGcmKeyHandle`), `Ed25519KeyHandle` & `Ed448KeyHandle` (`Crypto.ImportEd25519*` / `ImportEd448*`), `RsaKeyHandle` & `MLDsaKeyHandle` (native `.NET 10+`), `Crypto.TryExtractEcdsaPublicKeyCoordinates`, `Crypto.TryEncodeEcdsaSubjectPublicKeyInfo` |
| **Memory & Concurrency** | `Crypto.RentSpan` (`SecureSpanScope` after pool warm-up), `SyncLock`, `Crypto.ConstantTimeEquals` |

See [Performance Guide](docs/performance-guide.md) and [netstandard2.0 SecureClear GC evidence](docs/performance/netstandard-secureclear-gc.md). Allocation measurements do not imply timing side-channel certification.

### Steady-State Performance Highlights (`v1.6.0`)

Measured with BenchmarkDotNet `v0.15.8` (`--job short`, `.NET 11.0.0`, X64 RyuJIT `x86-64-v4`, AMD Ryzen AI 9 HX PRO 370, Windows 11). See [docs/benchmarks.md](docs/benchmarks.md) for the full 113-benchmark report, methodology, and known optimization targets.

| Operation | HeroCrypt | Comparison | Delta |
| --- | ---: | ---: | --- |
| `ML-KEM-768` Decapsulate | **50.5 μs** (`0 B`) | BouncyCastle `175.4 μs` (`23,841 B`) | **3.5× faster, 0 B** |
| `ML-KEM-768` Encapsulate | **76.0 μs** (`73 B`) | BouncyCastle `137.5 μs` (`18,681 B`) | **1.8× faster, 256× less alloc** |
| `ML-DSA-65` Verify (`MLDsaKeyHandle`, `256 B`) | **168.9 μs** (`0 B`) | BouncyCastle `318.8 μs` (`95,034 B`) | **1.9× faster, 0 B** |
| `ChaCha20-Poly1305` Encrypt (`1024 B`) | **2.10 μs** (`0 B`) | BCL `3.34 μs` (`0 B`) · BouncyCastle `4.13 μs` (`288 B`) | **1.6× faster than BCL (14.9× vs v1.6.0)** |
| `ChaCha20-Poly1305` Decrypt (`1024 B`) | **2.35 μs** (`0 B`) | BCL `3.47 μs` (`0 B`) · BouncyCastle `5.72 μs` (`368 B`) | **1.5× faster than BCL (13.9× vs v1.6.0)** |
| `BLAKE2b` (`1024 B`) | **1.97 μs** (`0 B`) | BouncyCastle `2.05 μs` (`0 B`) | **Faster than BC (12.3× vs v1.6.0)** |
| `BLAKE3` (`1024 B`) | **2.46 μs** (`0 B`) | BouncyCastle `16.42 μs` (`0 B`) | **6.7× faster than BC (17.5× vs v1.6.0)** |
| `AES-256-GCM` Encrypt (`AesGcmKeyHandle`, `1024 B`) | **0.45 μs** (`0 B`) | BCL `0.46 μs` (`0 B`) · BouncyCastle `9.56 μs` (`1,768 B`) | **Parity with BCL · 21.2× faster than BC** |
| `AES-256-GCM` Decrypt (`AesGcmKeyHandle`, `1024 B`) | **0.50 μs** (`0 B`) | BCL `0.44 μs` (`0 B`) · BouncyCastle `8.67 μs` (`1,784 B`) | **Parity with BCL · 17.2× faster than BC** |
| `SHA-256` (`1024 B`) | **1.69 μs** (`0 B`) | BouncyCastle `9.94 μs` (`0 B`) · BCL `1.56 μs` (`0 B`) | **5.9× faster than BC** |
| `SHA3-256` (`1024 B`) | **3.73 μs** (`0 B`) | BouncyCastle `4.67 μs` (`0 B`) | **1.25× faster than BC (1.88× vs v1.6.0)** |
| `Ed25519` Sign / Verify (`Ed25519KeyHandle`, `256 B`) | **41.6 / 144.0 μs** (`0 B`) | BouncyCastle `52.4 / 103.3 μs` (`1,976 / 5,537 B`) | **Sign 1.26× faster than BC (135.4× vs v1.6.0)** |
| `Ed448` Sign / Verify (`Ed448KeyHandle`, `256 B`) | **266.4 / 553.3 μs** (`0 B`) | BouncyCastle `427.9 / 860.7 μs` (`10,369 / 8,754 B`) | **1.61× / 1.56× faster than BC (same-run)** |
| `RSA-2048` Verify (`256 B`) | **33.0 μs** (`0 B`) | BCL `33.5 μs` (`56 B`) | **Parity, 0 B** |
| `ECDSA P-256` Verify (`256 B`) | **328.0 μs** (`209 B`) | BCL `361.3 μs` (`266 B`) | **Parity, 21% less alloc** |
| `Ascon-128a` Encrypt (`1024 B`) | **5.40 μs** (`0 B`) | — | **`64 B` in `0.86 μs` (`0 B`)** |

> **Transparency:** Waves 1–5 delivered **1.9×–135.4×** speedups across `AES-GCM`, `AES-OCB` (**34.5×**), `AES-GCM-SIV` (**18.6×**), `AES-EAX` (**11.0×**), `AES-CCM` (**11.7×**), `AES-SIV` (**13.7×**), `ChaCha20-Poly1305`, `BLAKE2b`, `BLAKE3`, `SHA3-256`, `HKDF-SHA256` (**2.3×**), `Ed25519` (**135.4×**, Sign beats BC), `Ed448` (**46.9×**, Sign & Verify beat BC), `ML-KEM-768`, and `X-Wing` (**2.2–3.3×**) — all at **`0 B/op`** on their hot paths. See [Optimization Results & Remaining Targets](docs/benchmarks.md#optimization-results-v160--post-baseline-main---job-short).

## Security Policy Levels

Configure runtime algorithm enforcement via `SecurityPolicy` and `SecurityLevel`:

- **`SecurityLevel.None`** — disables algorithm restrictions (testing/legacy only)
- **`SecurityLevel.Standard`** — default; blocks broken primitives (MD5, SHA-1, DES, RC4, HMAC-SHA1) while permitting modern non-FIPS algorithms (ChaCha20, BLAKE2/3, Argon2, bcrypt, Ed25519, Ed448, Ascon)
- **`SecurityLevel.Strict`** — requires AEAD modes, 256-bit symmetric keys, ≥ 3072-bit RSA keys; blocks RSA PKCS#1 v1.5, RIPEMD-160, SHA-224, bcrypt, Argon2d, Ascon-128/128a, AES-CBC-HMAC-SHA256, and deterministic non-SIV nonces
- **`SecurityLevel.Compliance`** — FIPS 140-2/140-3 aligned allowlist mode (permits AES, SHA-2/3, RSA, NIST ECDSA, PBKDF2, HKDF; blocks ChaCha20, BLAKE2/3, Argon2, bcrypt, Ed25519, Ed448, X25519, Secp256k1, Ascon)

## Standards Coverage

| Algorithm / Protocol | Standard | Coverage |
|----------------------|----------|----------|
| Argon2d / Argon2i / Argon2id | RFC 9106 | Test vectors |
| BLAKE2b / BLAKE2s / BLAKE3 | RFC 7693 / BLAKE3 Spec | Test vectors (`0 B/op`) |
| SHA-2 / SHA-3 / SHAKE128 / SHAKE256 | FIPS 180-4 / FIPS 202 | Test vectors (all 6 TFMs) |
| AES-GCM / AES-GCM-SIV / AES-EAX / AES-CCM / AES-SIV / AES-OCB | SP 800-38D / RFC 8452 / RFC 3610 / RFC 5297 / RFC 7253 | Test vectors + cross-checks (all 6 TFMs) |
| ChaCha20-Poly1305 / XChaCha20-Poly1305 / Ascon-128(a) | RFC 8439 / Ascon v1.2 | Test vectors + cross-checks (`0 B/op`) |
| X25519 / X448 / Ed25519 / Ed448 | RFC 7748 / RFC 8032 / RFC 8410 | Test vectors + BouncyCastle cross-checks |
| HPKE (Base mode) & JWK / Thumbprint / AKP | RFC 9180 / RFC 7517, 7518, 7638, 8037, 9864 | Test vectors |
| FROST(Ed25519, SHA-512) | RFC 9591 §6.1 | RFC test vectors (trusted-dealer scope) |
| BIP32 / BIP39 | BIP-0032 / BIP-0039 | Official vectors incl. `xprv`/`xpub`/`CKDpub` |
| OpenPGP | RFC 9580 (subset) | Appendix A vectors + BouncyCastle interop |
| ML-KEM / ML-DSA / SLH-DSA | FIPS 203 / 204 / 205 | Native `.NET 10+` BCL + pure-managed fallbacks (all 6 TFMs) |
| RSA / NIST ECDSA / Secp256k1 / HKDF / Rabbit | RFC 8017 / FIPS 186-4 / RFC 6979 / RFC 5869 / RFC 4503 | Test vectors + Wycheproof |

## Security Boundaries & Limitations

- **Disabled / unimplemented features:** MPC (`SecureSum`, `SecureMultiply`, PSI, Beaver triples) remains disabled; see [MPC migration notes](docs/migration-guide.md#mpc-security-change-in-v102). Ring signatures and zk-SNARKs are not implemented; see the [verification audit](SECURITY.md#ring-signature-and-zk-snark-verification-audit---2026-09-30). Non-EdDSA `ThresholdSignatures` schemes (`Schnorr`, `ECDSA`, `BLS`) remain unsupported.
- **Educational reference protocols:** Noise, OTR, OPAQUE, and in-memory [Double Ratchet](docs/double-ratchet.md) / [X3DH](docs/x3dh.md) profiles are not qualified production protocols (no Signal wire interoperability or persistent state).
- **Pure-managed timing caveats:** Pure-managed C# implementations running under the CLR/JIT (including `ManagedMLKem`, `ManagedMLDsa`, `ManagedSLHDsa`, `ManagedAesGcm`, `Ed25519`/`Ed448`, and `Secp256k1`) do not carry hardware-verified constant-time certification against JIT codegen, cache, or microarchitectural side channels. For remotely observable high-assurance workloads, deploy on `.NET 10+` with native OS PQC / hardware AES-GCM or isolate private keys in an HSM/KMS.
- **Integration boundaries:** No integrated PKCS#11 HSM, cloud KMS/Key Vault, TPM/TEE, TLS 1.3 transport, CA/OCSP responder, or FIPS 140 certification is provided. See [Production Readiness](PRODUCTION_READINESS.md).

## Documentation

| Topic | Guide |
|-------|-------|
| **Getting Started** | [Getting Started](docs/getting-started.md) · [Algorithm Selection](docs/algorithm-selection.md) · [API Patterns](docs/api-patterns.md) · [Common Patterns](docs/common-patterns.md) · [Examples](examples/) |
| **Production & Security** | [Production Readiness](PRODUCTION_READINESS.md) · [Security Policy](SECURITY.md) · [Best Practices](docs/best-practices.md) · [Performance Guide](docs/performance-guide.md) |
| **Support & Technical** | [Troubleshooting](docs/troubleshooting.md) · [Migration Guide](docs/migration-guide.md) · [Benchmarks](docs/benchmarks.md) · [Standards Compliance](STANDARDS_COMPLIANCE.md) · [Development Roadmap](DEVELOPMENT_ROADMAP.md) · [Test Status](TEST_STATUS.md) |

## Development

Builds use the exact .NET SDK pinned in `global.json` (with roll-forward disabled) and locked NuGet restore. Install the `.NET 8`, `9`, `10`, and `11` runtimes to run the full test matrix:

```bash
dotnet restore --locked-mode
dotnet build --configuration Release --no-restore --framework net10.0
dotnet test --project tests/HeroCrypt.Tests/HeroCrypt.Tests.csproj --configuration Release --no-build --framework net10.0 --no-restore
```

Replace `net10.0` with `net8.0`, `net9.0`, or `net11.0` to test other runtimes. To verify both `.NET Standard` library targets:

```bash
dotnet build src/HeroCrypt/HeroCrypt.csproj --configuration Release --no-restore --framework netstandard2.0
dotnet build src/HeroCrypt/HeroCrypt.csproj --configuration Release --no-restore --framework netstandard2.1
```

To run the BenchmarkDotNet suite (`HeroCrypt.Benchmarks`):

```bash
dotnet run -c Release --framework net10.0 --project benchmarks/HeroCrypt.Benchmarks/HeroCrypt.Benchmarks.csproj -- --filter *AeadBenchmarks*
```

See [docs/benchmarks.md](docs/benchmarks.md) for CLI options, `.NET 11` in-process notes, and baseline methodology.

## Contributing & License

Contributions are welcome via issues and pull requests — see [CONTRIBUTING.md](CONTRIBUTING.md).
Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
