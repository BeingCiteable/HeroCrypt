# HeroCrypt

[![NuGet Version](https://img.shields.io/nuget/v/HeroCrypt.svg)](https://www.nuget.org/packages/HeroCrypt/)
[![Build Status](https://github.com/KoalaFacts/HeroCrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/KoalaFacts/HeroCrypt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![.NET](https://img.shields.io/badge/.NET%20Standard-2.0%20|%202.1-purple)](https://dotnet.microsoft.com/download)
[![.NET](https://img.shields.io/badge/.NET-8.0%20|%209.0%20|%2010.0%20|%2011.0-purple)](https://dotnet.microsoft.com/download)

A cryptographic library for .NET with standards-based primitives, OpenPGP support and multi-framework APIs. Supported production profiles and limitations are documented below.

> **Production scope:** Qualify the exact API, runtime and protocol profile used by your application. The release includes tested primitives, platform-dependent features and educational protocols; it is not a blanket cryptographic security certification. See [production readiness](PRODUCTION_READINESS.md), [security limits](SECURITY.md) and [migration guidance](docs/migration-guide.md). No completed independent professional security audit is claimed.

## Table of Contents

- [Features](#-features)
- [Framework Support](#-framework-support)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Architecture](#%EF%B8%8F-architecture)
- [RFC Compliance](#-rfc-compliance)
- [Security](#-security)
- [Documentation](#-documentation)
- [Development](#development)
- [Contributing](#-contributing)
- [License](#-license)

## ✨ Features

As of **v1.4.0**, all **36/36 `Operations/*` algorithms** are implemented (zero remaining `[NotImplemented]` gaps) and accessible through the unified `Crypto.*` root SDK, `HeroCryptBuilder`, and `HeroCrypt.Operations.*` across **6 target frameworks** (`netstandard2.0`, `netstandard2.1`, `net8.0`, `net9.0`, `net10.0`, `net11.0`).

- **🔐 Password Hashing & KDFs**
  - **Argon2** (RFC 9106) - Argon2d, Argon2i, and Argon2id variants with configurable memory, iterations, parallelism, and constant-time comparison
  - **bcrypt** - OpenBSD Eksblowfish (`$2b$` default, verifies `$2a$`/`$2b$`/`$2y$`, `SecurityPolicy` gated)
  - **PBKDF2** (SHA-256/384/512), **HKDF** (RFC 5869, zero-alloc `Span`/`Try*`), **Scrypt** (RFC 7914), and **Balloon Hashing**
  - **BIP32 / BIP39** - Official English mnemonics (12–24 words), checksum validation, NFKD seed conversion, and secp256k1 private-parent HD derivation with HASH160 fingerprints (public-parent derivation and xprv/xpub import/export are unsupported in v1.4.0)
  - **Shamir's Secret Sharing (SSS)**, key rotation, and hierarchical key management

- **#️⃣ Cryptographic Hashing & XOFs**
  - **BLAKE3** - Merkle tree, 32-byte keyed MAC, derive-key mode, and arbitrary-length XOF (`0 B/op` `TryHashBlake3`)
  - **BLAKE2b & BLAKE2s** (RFC 7693) - Variable output sizes, keyed MAC, salt, personalization (`0 B/op` `TryHashBlake2b`/`TryHashBlake2s`)
  - **SHA-2** (`SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA-512/256`) and **SHA-3 / SHAKE128 / SHAKE256** (pure-managed FIPS 202 `KeccakCore` across all 6 TFMs)
  - **RIPEMD-160** (blocked in `Strict`/`Compliance` policies)

- **🔒 Modern Symmetric Encryption (AEAD)**
  - **ChaCha20-Poly1305** (RFC 8439, `0 B/op`) and **XChaCha20-Poly1305** (24-byte extended nonce, `0 B/op`)
  - **AES-GCM** (NIST SP 800-38D, platform hardware-accelerated on `.NET 8+`)
  - **AES-GCM-SIV** (RFC 8452, nonce-misuse resistant, constant-time POLYVAL, zero `CipherMode.ECB`)
  - **AES-EAX** (Bellare-Rogaway-Wagner, variable nonce/tag, zero `CipherMode.ECB`)
  - **Ascon-128 & Ascon-128a** (v1.2 lightweight AEAD, `0 B/op`)
  - **AES-CCM** (RFC 3610), **AES-SIV** (RFC 5297), **AES-OCB** (RFC 7253), and **AES-CBC + HMAC-SHA256** (RFC 7518 §5.2.2 Encrypt-then-MAC)

- **🌊 Stream & Block Ciphers**
  - ChaCha8/ChaCha12/ChaCha20, XSalsa20, Rabbit (RFC 4503), HC-128, and HC-256 (eSTREAM portfolio)
  - OpenPGP symmetric ciphers: AES-128/192/256, Twofish, Camellia-128/192/256, plus policy-gated legacy RFC 4880 ciphers

- **📐 Elliptic Curve, RSA & Hybrid Cryptography**
  - **Ed25519 & Ed448** (RFC 8032 / RFC 8410 DER PKCS#8 & SPKI) - Pure-managed stack-only `0 B/op` signing, verification, and public-key derivation
  - **Curve25519 (X25519)** (RFC 7748, `0 B/op` stack-only Montgomery ladder)
  - **NIST ECDSA (`P-256`, `P-384`, `P-521`)** - IEEE P1363 signatures, stack-only `NistCurveMath` FIPS 186-4 mathematical on-curve validation (`0 B/op` coordinate extraction & SPKI encoding), and reusable `EcdsaKeyHandle`
  - **RSA** (PKCS#1 v1.5, OAEP, PSS; ≥ 2048-bit enforced on stateless/handle paths) and reusable `RsaKeyHandle`
  - **Secp256k1** (RFC 6979 deterministic ECDSA with low-S normalization)
  - **HPKE** (RFC 9180 Base mode: `DHKEM(X25519)` and `DHKEM(P-256)`) and **ECIES** (`P-256`/`P-384`) hybrid encryption
  - **Zero-Dependency JWK Codec** (RFC 7517, 7518, 7638, 8037, 9864) for `EC`, `OKP`, `RSA`, and `AKP` keys + SHA-256 thumbprints

- **📧 OpenPGP Support (RFC 9580 Subset)**
  - V4/V6 signatures, encrypted envelopes (RSA/X25519, SEIPD v1 & AES-GCM SEIPD v2), ZIP/ZLIB/BZip2 compression, Argon2 S2K with resource limits, and authenticated key-ring policy validation

- **🔮 Post-Quantum & Hybrid PQC Cryptography**
  - **ML-KEM (FIPS 203)** (`ML-KEM-512/768/1024`) — Uses native `.NET 10+` BCL when available and HeroCrypt's pure-managed `ManagedMLKem` fallback across `netstandard2.0`–`net9.0` and OSes without native PQC (e.g. macOS)
  - **ML-DSA (FIPS 204)** (`ML-DSA-44/65/87`) — Uses native `.NET 10+` BCL when available and pure-managed `ManagedMLDsa` fallback across all 6 TFMs and OSes; includes reusable `MLDsaKeyHandle` (`0 B/op` on native `.NET 10/11`) and RFC 9864 AKP JWK support
  - **SLH-DSA (FIPS 205)** — Stateless hash-based signatures (6 SHA2 + 6 SHAKE variants); native `.NET 10+` BCL in v1.4.0 (portable pure-managed fallback in progress for v1.5.0)
  - **X-Wing & `HybridPqc()`** — Hybrid X25519 + ML-KEM-768 KEM (`draft-connolly-cfrg-xwing-kem`) paired with AEAD across all 6 TFMs
  - ⚠️ Pure-managed PQC fallbacks below `.NET 10` (or without native OS PQC) do not carry hardware-verified constant-time guarantees; prefer native `.NET 10+` OS providers for high-assurance signing. See [Production Readiness](PRODUCTION_READINESS.md#ml-dsa-native-and-managed-readiness).

- **🎭 Advanced Protocol Availability**
  - Ring signatures and zk-SNARKs are not implemented. Their insecure prototypes were removed before the first release; see the [verification audit](SECURITY.md#ring-signature-and-zk-snark-verification-audit---2026-09-30).
  - Threshold signature operations are disabled in v1.4.0: the former simulation did not authenticate signatures
  - MPC, private set intersection, and Beaver triple operations remain disabled: the former local simulation did not provide distributed privacy or authenticated computation; see the [migration guide](docs/migration-guide.md#mpc-security-change-in-v102).

- **🔒 Integration boundaries**
  - The repository includes hardware capability detection helpers, not integrated PKCS#11 HSM, Azure Key Vault, TPM/TEE, sealed storage or remote-attestation providers.
  - External HSM/cloud-key integrations require separate implementations and security review.

- **⚡ Performance & allocation**
  - Unified `Crypto.*` root `Try*` hot paths achieve verified steady-state `0 B/op` on `.NET 8+` for BLAKE2b, BLAKE2s, BLAKE3, SHA-2, SHA-3/SHAKE, ChaCha20-Poly1305, XChaCha20-Poly1305, Ascon-128/128a, Ed25519, Ed448 (v1.5.0), X25519, HMAC-SHA2, ECDSA coordinate extraction/SPKI encoding, `SyncLock`, and native `RsaKeyHandle`/`MLDsaKeyHandle`
  - `AesGcmSivCore` and `AesEaxCore` reuse pooled scratch/key buffers and avoid `CipherMode.ECB` (unreleased v1.5.0 halves per-call allocations down to BCL `Aes`/`ICryptoTransform` handle overhead only)
  - The `netstandard2.0` secure-clear fallback no longer forces two garbage collections per call; see [the scoped consumer and GC evidence](docs/performance/netstandard-secureclear-gc.md)
  - No universal SIMD acceleration, zero-allocation, batch throughput multiplier or cryptographic side-channel guarantee is implied; see [benchmark and validation guidance](docs/performance-guide.md)

- **🔗 Cryptographic Protocols**
  - Noise Protocol Framework - Educational/reference implementation; not a qualified production protocol
  - [Double Ratchet](docs/double-ratchet.md) - Classical X25519 DH and symmetric ratchets for HeroCrypt endpoints, with authenticated messages, bounded out-of-order delivery and replay rejection. Accepts authenticated bootstrap inputs, including the separate X3DH profile.
  - [X3DH Identity Handshake](docs/x3dh.md) - X25519/SHA-256 and normalized XEdDSA signed prekeys, optional one-time prekeys, explicit expected-peer identity checks and transactional first-message acceptance. Requires independently verified identities; no Signal wire interoperability or persistence.
  - OTR Messaging - Educational/reference implementation; not a qualified production protocol
  - OPAQUE PAKE - Educational/reference implementation; not a qualified production protocol
  - TLS 1.3 transport, CA/OCSP responder, hosted KMS/RBAC, and compliance certification are not provided by this library.

## 🎯 Framework Support

The library targets the following frameworks. Target compatibility does not mean every API is available on every runtime; see [Production Readiness](PRODUCTION_READINESS.md).

| Framework | Version | Status | Notes |
|-----------|---------|--------|-------|
| .NET Standard | 2.0 | Library target | AES-GCM operations unsupported; post-quantum primitives excluded; consumer/runtime compatibility requires validation |
| .NET Standard | 2.1 | Library target | Uses `Span<T>` stream/hash/RNG APIs and `CryptographicOperations.ZeroMemory`; AES-GCM unsupported; post-quantum primitives excluded |
| .NET | 8.0 | Library and test target | Runtime/provider limits apply; Microsoft support ended 2026-11-10 |
| .NET | 9.0 | Library and test target | Runtime/provider limits apply; Microsoft support ended 2026-11-10 |
| .NET | 10.0 | Library and test target | Native post-quantum APIs require platform support |
| .NET | 11.0 | Library and test target | GA 2026-11-10 (STS); same API surface as .NET 10, including native post-quantum APIs where the platform supports them |

### Feature Availability by Framework

#### Core Cryptography (All 6 Frameworks: `netstandard2.0` / `netstandard2.1` / `net8.0`–`net11.0`)
- ✅ Argon2, bcrypt, PBKDF2, HKDF, Scrypt, Balloon Hashing
- ✅ BLAKE3, BLAKE2b, BLAKE2s, SHA-2 (`224`/`256`/`384`/`512`/`512-256`), SHA-3 & SHAKE128/256 (`KeccakCore`), RIPEMD-160
- ✅ ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV, AES-EAX, Ascon-128/128a, AES-CCM, AES-SIV, AES-OCB, AES-CBC+HMAC-SHA256
- ✅ RSA, NIST ECDSA (`P-256`/`P-384`/`P-521` with `NistCurveMath` on-curve checks), Ed25519, Ed448, X25519, Secp256k1
- ✅ HPKE (RFC 9180 Base mode with ChaCha20-Poly1305), ECIES (`P-256`/`P-384`), JWK (`EC`/`OKP`/`RSA`/`AKP`), X-Wing & `HybridPqc()`
- ✅ **ML-KEM (FIPS 203)** & **ML-DSA (FIPS 204)** — Uses native `.NET 10+` BCL when available and pure-managed fallbacks (`ManagedMLKem`, `ManagedMLDsa`) on `netstandard2.0`–`net9.0` and macOS/older OSes
- ✅ Stream ciphers (Rabbit, ChaCha, HC-128/256, XSalsa20) and OpenPGP compression (ZIP/ZLIB/BZip2) & ciphers (AES/Twofish/Camellia)

#### .NET 8.0+ Enhanced Features
- ✅ Platform AES-GCM with a fixed 16-byte authentication tag (also enables HPKE AES-128/256-GCM and OpenPGP SEIPD v2); runtime/provider limits apply
- ✅ Native AOT & trimming compatibility (`IsAotCompatible`, `IsTrimmable`) with zero extra NuGet runtime dependencies
- 📝 Ed25519 and Ed448 use HeroCrypt's pure-managed stack-only implementations across all 6 target frameworks.
- 📝 In v1.4.0, AES-GCM operations throw `PlatformNotSupportedException` on `.NET Standard 2.0/2.1` (portable managed fallback tracked for unreleased v1.5.0).

#### .NET 10.0+ Native PQC Acceleration
- ✅ Native OS-backed **ML-KEM (FIPS 203)**, **ML-DSA (FIPS 204)**, and **SLH-DSA (FIPS 205)** when supported by the OS (Windows CNG with PQC support or OpenSSL 3.5+)
- 📝 In v1.4.0, SLH-DSA requires `.NET 10+` with native OS support (portable managed SLH-DSA fallback tracked for unreleased v1.5.0).

### .NET Standard 2.0 / 2.1 Compatibility

When targeting .NET Standard 2.0 or 2.1, HeroCrypt automatically uses polyfills and portable pure-managed implementations:
- On .NET Standard 2.0, uses `RandomNumberGenerator.Create().GetBytes()` and volatile byte writes for `SecureClear`
- On .NET Standard 2.1, uses `Span<T>` stream/hash/RNG APIs and `CryptographicOperations.ZeroMemory`
- ML-KEM (FIPS 203), ML-DSA (FIPS 204), SHA-3/SHAKE, RSA/ECDSA ASN.1 DER codecs, and JWK operate via pure-managed implementations without native OS PQC dependencies
- In v1.4.0, AES-GCM and SLH-DSA throw `PlatformNotSupportedException` on `.NET Standard`; use ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM-SIV, AES-EAX, or Ascon-128/128a where portable AEAD is needed
- Feature availability still depends on the selected API and runtime; see [Production Readiness](PRODUCTION_READINESS.md)

## 📦 Installation

```bash
dotnet add package HeroCrypt
```

## 🚀 Quick Start

With a single `using HeroCrypt;`, the unified `Crypto` root facade exposes both **zero-allocation `Span`/`Try*` one-liners** and **fluent builders** (while remaining 100% backwards-compatible with `HeroCryptBuilder` and `HeroCrypt.Operations.*`):

### Unified `Crypto` Facade (Recommended)

```csharp
using HeroCrypt;

// 1. Zero-allocation AEAD encryption & hashing (0 B/op on .NET 8+)
Span<byte> key = stackalloc byte[32];
Span<byte> nonce = stackalloc byte[12];
Crypto.FillRandom(key);
Crypto.FillRandom(nonce);

ReadOnlySpan<byte> plaintext = "Hello, HeroCrypt!"u8;
Span<byte> ciphertext = stackalloc byte[plaintext.Length];
Span<byte> tag = stackalloc byte[16];
Span<byte> decrypted = stackalloc byte[plaintext.Length];

Crypto.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce);
bool ok = Crypto.TryDecryptChaCha20Poly1305(decrypted, ciphertext, tag, key, nonce);

Span<byte> sha256 = stackalloc byte[32];
Crypto.TryHashSha256(plaintext, sha256, out _);

Span<byte> blake2b = stackalloc byte[32];
Crypto.TryHashBlake2b(plaintext, blake2b, out _, outputLength: 32);

// 2. Stateless signatures, keys & JWK
var (edSeed, edPublic) = Crypto.GenerateEd25519KeyPair();
Span<byte> sig = stackalloc byte[64];
Crypto.TrySignEd25519(edSeed, plaintext, sig, out _);
bool valid = Crypto.VerifyEd25519(edPublic, plaintext, sig);
string jwk = Crypto.ExportEd25519PublicKeyJwk(edPublic, kid: "key-1", alg: "EdDSA");

// 3. Fluent builders & secure memory
using var kdf = Crypto.Argon2()
    .WithPassword("mySecurePassword")
    .WithRandomSalt()
    .WithInteractivePreset();
byte[] derivedKey = kdf.DeriveKey();
Crypto.ClearMemory(derivedKey);
```

HeroCrypt also continues to support its three layered API entry points (`HeroCryptBuilder` and `HeroCrypt.Operations.*`):
1. **Primitives** - Direct access to algorithms: `HeroCryptBuilder.ChaCha20Poly1305()` / `Crypto.ChaCha20Poly1305()`
2. **Operations** - Algorithm-agnostic facades: `HeroCryptBuilder.Encrypt().WithChaCha20Poly1305()` / `Crypto.Encrypt().WithChaCha20Poly1305()`
3. **Protocols** - Complex constructions: `HeroCryptBuilder.HdWallet()` / `Crypto.HdWallet()` for supported BIP32/BIP39 operations; OpenPGP message/packet APIs are separate from these fluent factories

### Encryption with ChaCha20-Poly1305

```csharp
using HeroCrypt;

// Generate a random key
var key = new byte[32];
RandomNumberGenerator.Fill(key);

// Encrypt data
using var cipher = HeroCryptBuilder.ChaCha20Poly1305()
    .WithKey(key)
    .WithRandomNonce();

var ciphertext = cipher.Encrypt(Encoding.UTF8.GetBytes("Hello, World!"));

// Decrypt data
var plaintext = cipher.Decrypt(ciphertext);
```

### Hashing with Blake2b

```csharp
using HeroCrypt;

// Compute a 32-byte hash
using var hasher = HeroCryptBuilder.Blake2b()
    .WithOutputLength(32);

var hash = hasher.ComputeHash(Encoding.UTF8.GetBytes("Hello, World!"));

// Keyed hash (MAC)
using var mac = HeroCryptBuilder.Blake2b()
    .WithOutputLength(32)
    .WithKey(key);

var authenticatedHash = mac.ComputeHash(data);
```

### Digital Signatures with Ed25519

```csharp
using HeroCrypt;

// Generate a key pair
using var signer = HeroCryptBuilder.Ed25519();
var (privateKey, publicKey) = signer.GenerateKeyPair();

// Sign a message
var signature = signer
    .WithPrivateKey(privateKey)
    .WithMessage(data)
    .Sign();

// Verify a signature
bool isValid = signer
    .WithPublicKey(publicKey)
    .WithMessage(data)
    .WithSignature(signature)
    .Verify();
```

### Key Derivation with Argon2

```csharp
using HeroCrypt;

// Derive a key from a password
using var kdf = HeroCryptBuilder.Argon2()
    .WithPassword(Encoding.UTF8.GetBytes("mySecurePassword"))
    .WithRandomSalt()
    .WithInteractivePreset();  // Balanced security/performance

var derivedKey = kdf.DeriveKey();
```

### RSA Hybrid Encryption

```csharp
using HeroCrypt;
using HeroCrypt.Protocols.MessageExchange;

// Generate RSA key pair
var hybrid = HeroCryptBuilder.HybridEncryption();
var keyPair = hybrid.GenerateRsaKeyPair();

// Encrypt a message
var envelope = hybrid.Encrypt("Secret message", keyPair.PublicKey);

// Decrypt the message
var plaintext = HybridEncryptionBuilder.DecryptToString(envelope, keyPair.PrivateKey);
```

This custom RSA-OAEP-SHA256 + AEAD envelope requires RSA keys of at least 2048 bits.
It is distinct from OpenPGP packet APIs (`HeroCrypt.Primitives.OpenPgp`) and HPKE. Encryption does not
authenticate a sender or prevent replay. Check associated data against your expected
application context; `IsText` is an unauthenticated hint. See the
[hybrid encryption security model](SECURITY.md#hybrid-encryption-security-model).

### Working with Text Formats (Hex, Base64, Base64Url)

All builders support convenient text format methods for storing and transmitting cryptographic data:

```csharp
using HeroCrypt;

// ENCRYPTION: Get key and result as text formats
using var encryptBuilder = HeroCryptBuilder.Encrypt()
    .WithAesGcm()
    .WithRandomKey();

var keyHex = encryptBuilder.GetKeyAsHex();  // or GetKeyAsBase64(), GetKeyAsBase64Url()
var result = encryptBuilder.Encrypt("Hello, World!");

// Access result as text - perfect for JSON, databases, URLs
var encryptedData = new {
    key = keyHex,
    ciphertext = result.CiphertextAsBase64Url,  // URL-safe encoding
    nonce = result.NonceAsBase64Url
};

// DECRYPTION: Use text format inputs directly
var decrypted = HeroCryptBuilder.Decrypt()
    .WithAesGcm()
    .WithKeyFromHex(encryptedData.key)
    .WithNonceFromBase64Url(encryptedData.nonce)
    .DecryptFromBase64UrlToString(encryptedData.ciphertext);
```

### Password Hashing with Text Storage

Store the KDF algorithm, its parameters, salt and derived verifier together. Restore **the same parameters** when verifying. Compare verifier **bytes**, not hex strings, using a fixed-time comparison:

```csharp
using HeroCrypt;
using System;
using System.Security.Cryptography;

using var kdf = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword("mySecurePassword")
    .WithRandomSalt(16);

string saltHex = kdf.GetSaltAsHex();
byte[] keyBytes = kdf.DeriveKey();
string keyHex = Convert.ToHexString(keyBytes);
CryptographicOperations.ZeroMemory(keyBytes);
// Store saltHex and keyHex, with the Argon2id parameters.

using var verifier = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword(enteredPassword)
    .WithSaltFromHex(storedSaltHex);

byte[] candidate = verifier.DeriveKey();
byte[] stored = Convert.FromHexString(storedKeyHex);
bool isValid;
try
{
    isValid = CryptographicOperations.FixedTimeEquals(candidate, stored);
}
finally
{
    CryptographicOperations.ZeroMemory(candidate);
    CryptographicOperations.ZeroMemory(stored);
}
```

### Hybrid Encryption with Text Formats (X25519)

```csharp
using HeroCrypt;

// Encrypt with X25519 hybrid encryption
var result = HeroCryptBuilder.Encrypt()
    .WithAlgorithm(EncryptionAlgorithm.X25519ChaCha20Poly1305)
    .WithKey(recipientPublicKey)
    .Encrypt("Confidential message");

// All components as URL-safe text for API transmission
var apiPayload = new {
    c = result.CiphertextAsBase64Url,
    n = result.NonceAsBase64Url,
    k = result.EncapsulatedKeyAsBase64Url
};

// Decrypt using text inputs
var plaintext = HeroCryptBuilder.Decrypt()
    .WithAlgorithm(EncryptionAlgorithm.X25519ChaCha20Poly1305)
    .WithKey(recipientPrivateKey)
    .WithNonceFromBase64Url(apiPayload.n)
    .WithEncapsulatedKeyFromBase64Url(apiPayload.k)
    .DecryptFromBase64UrlToString(apiPayload.c);
```

### Text Encoding Quick Reference

| Pattern | When to Use | Example |
|---------|-------------|---------|
| `*AsHex` | Properties on result structs | `result.CiphertextAsHex` |
| `*AsBase64` | Properties on result structs | `result.NonceAsBase64` |
| `*AsBase64Url` | URL-safe output for APIs | `result.CiphertextAsBase64Url` |
| `*ToHex()` | Action methods returning hex | `kdf.DeriveKeyToHex()` |
| `*ToBase64()` | Action methods returning Base64 | `signer.SignToBase64(data)` |
| `ComputeHashTo*()` | Compute hash with text output | `hasher.ComputeHashToHex(data)` |
| `Get*AsHex()` | Retrieve builder state as hex | `builder.GetKeyAsHex()` |
| `With*FromHex()` | Set value from hex string | `.WithKeyFromHex(hexKey)` |
| `With*FromBase64Url()` | Set value from URL-safe Base64 | `.WithNonceFromBase64Url(nonce)` |
| `*FromHexToString()` | Decode, process, return string | `.DecryptFromHexToString(hex)` |

> **Tip:** Use `Base64Url` for URLs, APIs, and JWTs. Use `Hex` for logs and debugging. See [API Patterns](docs/api-patterns.md#text-encoding-conventions) for full details.

### Unified `Crypto` Root SDK, Reusable Key Handles & Stateless APIs (v1.4.0)

For high-throughput JOSE/JWT, SD-JWT, and COSE hot paths across all 6 target frameworks, HeroCrypt exposes lock-free `ReadOnlySpan<byte>` operations on `Crypto.*` (forwarding directly to `HeroCrypt.Operations.*` with `[MethodImpl(MethodImplOptions.AggressiveInlining)]`):

- **`Crypto` / `CryptoKeyGenerator`** — generates HMAC keys (`GenerateHmacKey`), DER PKCS#8/SPKI RSA (`GenerateRsaKeyPair`) and NIST ECDSA (`GenerateEcdsaKeyPair`) key pairs, RFC 8032 Ed25519/Ed448 key pairs (`GenerateEd25519KeyPair`, `GenerateEd448KeyPair`), and FIPS 204 ML-DSA key pairs (`GenerateMlDsaKeyPair`).
- **`Crypto` / `CryptoSignatures`** — stateless `ComputeHmacSha256/384/512`, `TryComputeHmacSha*`, `VerifyHmacSha*`, `SignRsa`/`TrySignRsa`/`VerifyRsa` (`RS256/384/512`, `PS256/384/512`), `SignEcdsa`/`TrySignEcdsa`/`VerifyEcdsa` (`ES256/384/512`, IEEE P1363), `SignEd25519`/`TrySignEd25519`/`VerifyEd25519`, `SignEd448`/`TrySignEd448`/`VerifyEd448`, and `SignMlDsa`/`TrySignMlDsa`/`VerifyMlDsa`.
- **Reusable Key Handles (`EcdsaKeyHandle`, `RsaKeyHandle`, `MLDsaKeyHandle`)** — import and strictly validate DER/raw keys once via `Crypto.ImportEcdsaPrivateKeyHandle`, `Crypto.ImportRsaPrivateKeyHandle`, `Crypto.ImportMlDsaPrivateKeyHandle` (and `*PublicKeyHandle` counterparts) for repeated low-allocation / `0 B/op` signing and verification.
- **`Crypto` / `CryptoKeyConverter`** — strict ECDSA SPKI ↔ `(X, Y)` conversion backed by stack-only `NistCurveMath` FIPS 186-4 on-curve validation (`0 B/op` `TryExtractEcdsaPublicKeyCoordinates` / `TryEncodeEcdsaSubjectPublicKeyInfo`), plus Ed25519 & Ed448 key derivation and RFC 8410 DER PKCS#8/SPKI export helpers (with structured `KeyFormatException` failure metadata).

```csharp
using HeroCrypt;

var (pkcs8Private, spkiPublic) = Crypto.GenerateEcdsaKeyPair(256);
using var signHandle = Crypto.ImportEcdsaPrivateKeyHandle(pkcs8Private, 256);
using var verifyHandle = Crypto.ImportEcdsaPublicKeyHandle(spkiPublic, 256);

Span<byte> sig = stackalloc byte[64];
signHandle.TrySign(data, sig, out _);
bool valid = verifyHandle.Verify(data, sig);
```

### Security Policy Levels

Configure runtime enforcement using `SecurityPolicy` and `SecurityLevel`:

- `SecurityLevel.None` — disables algorithm restrictions (testing/legacy only)
- `SecurityLevel.Standard` — default; blocks broken algorithms (MD5, SHA-1, DES, RC4, HMAC-SHA1) while allowing modern non-FIPS primitives (ChaCha20, Blake2b, Blake3, Argon2, bcrypt, Ed25519, Ed448, Ascon)
- `SecurityLevel.Strict` — requires AEAD modes, 256-bit symmetric keys, 3072-bit+ RSA keys, blocks RSA PKCS#1 v1.5, RIPEMD-160, SHA-224, Bcrypt, Argon2d, Ascon-128/128a, AES-CBC-HMAC-SHA256, and deterministic non-SIV nonces
- `SecurityLevel.Compliance` — FIPS 140-2/140-3 aligned allowlist mode (permits AES, SHA-2/3, RSA, NIST ECDSA, PBKDF2, HKDF; blocks ChaCha20, Blake2/3, Argon2, bcrypt, Ed25519, Ed448, X25519, Secp256k1, Ascon)

### Post-Quantum Cryptography (All 6 TFMs + Native .NET 10+)

`Crypto.GenerateMlDsaKeyPair()`, `Crypto.SignMlDsa()`, `Crypto.VerifyMlDsa()`, `Crypto.ImportMlDsa*KeyHandle()`, `Crypto.XWing()`, and `Crypto.HybridPqc()` operate across all 6 target frameworks using native `.NET 10+` BCL when supported by the OS and pure-managed FIPS 203/204 implementations otherwise. On `.NET 10+`, `Crypto.MLKem()`, `Crypto.MLDsa()`, and `Crypto.SlhDsa()` also expose the primitive builders directly:

- **`Crypto.XWing()` / `HeroCryptBuilder.XWing()`** — hybrid X25519 + ML-KEM-768 KEM (`draft-connolly-cfrg-xwing-kem`)
- **`Crypto.HybridPqc()` / `HeroCryptBuilder.HybridPqc()`** — hybrid classical + post-quantum authenticated encryption pairing X-Wing with AES-256-GCM, ChaCha20-Poly1305, or XChaCha20-Poly1305
- **`MLDsaOperations` / `MLDsaKeyHandle`** — binary-oriented ML-DSA-44/65/87 signing, verification, and RFC 9864 AKP JWK interoperability

A published-package PQC example still requires an actual consumer compilation before it is labelled runnable; repository CI does not prove that separate package-consumer example.

## 🏗️ Architecture

HeroCrypt is built with a small, layered architecture:

- **Fluent Builders** - High-level, easy-to-use APIs (`HeroCryptBuilder`)
- **Core Implementations** - Low-level cryptographic primitives

## 📊 RFC Compliance

| Algorithm | Standard | Status |
|-----------|----------|--------|
| Argon2d / Argon2i / Argon2id | RFC 9106 | Test-vector coverage |
| Blake2b / Blake2s | RFC 7693 | Test-vector coverage |
| BLAKE3 | BLAKE3 Spec | Test-vector coverage |
| SHA-3 / SHAKE128 / SHAKE256 | FIPS 202 | Test-vector coverage (pure-managed `KeccakCore`) |
| ChaCha20-Poly1305 | RFC 8439 | Test-vector coverage |
| AES-GCM-SIV | RFC 8452 | Test-vector coverage + BouncyCastle cross-checks |
| AES-EAX | BRW EAX | Test-vector coverage + BouncyCastle cross-checks |
| Ascon-128 / Ascon-128a | Ascon v1.2 | Test-vector coverage + BouncyCastle cross-checks |
| Curve25519 (X25519) | RFC 7748 | Test-vector coverage |
| Ed25519 / Ed448 | RFC 8032 / RFC 8410 | Test-vector coverage + BouncyCastle cross-checks |
| HPKE (Base mode) | RFC 9180 | Test-vector coverage |
| JWK / Thumbprint / AKP | RFC 7517, 7638, 8037, 9864 | Test-vector coverage |
| Rabbit Stream Cipher | RFC 4503 | Test-vector coverage |
| HKDF | RFC 5869 | Test-vector coverage |
| ML-KEM (FIPS 203) | FIPS 203 | Native `.NET 10+` BCL + pure-managed fallback (all 6 TFMs) |
| ML-DSA (FIPS 204) | FIPS 204 | Native `.NET 10+` BCL + pure-managed fallback (all 6 TFMs) |
| SLH-DSA (FIPS 205) | FIPS 205 | Platform-dependent BCL (`.NET 10+`; managed fallback in v1.5.0) |
| RSA | RFC 8017 | ✅ Basic Support |

## 🔒 Security

- Core algorithms (Argon2, Blake2b/2s, BLAKE3, Keccak/SHA-3, ChaCha20, Ascon, Ed25519, Ed448, Rabbit) implemented from scratch following RFC/NIST specifications
- secp256k1 key operations, RFC 6979 ECDSA signatures and BIP32 RIPEMD-160 fingerprints use HeroCrypt's managed implementations. Bouncy Castle is used only for independent comparison tests and is not a runtime dependency.
- Managed secp256k1 uses variable-time `BigInteger` arithmetic; timing/cache side-channel resistance and complete secret zeroization are not established.
- NIST ECDSA (`P-256`, `P-384`, `P-521`) key conversion and coordinate extraction enforce FIPS 186-4 mathematical on-curve checks via stack-only `NistCurveMath` (zero `BigInteger`).
- Post-quantum ML-KEM and ML-DSA use native `.NET 10+` BCL providers when available and pure-managed fallbacks otherwise; CLR/JIT-executed managed cryptographic code does not carry hardware-verified constant-time guarantees (see [Production Readiness](PRODUCTION_READINESS.md)).
- Constant-time comparisons for sensitive operations and `finally`-scoped secret zeroization
- Comprehensive test coverage with RFC/NIST test vectors, independent cross-checks, and tamper/negative regressions; no independent security audit or FIPS 140 certification is claimed

## 📖 Documentation

### Getting Started

- **[Getting Started Guide](docs/getting-started.md)** - Quick start guide with examples
- **[Algorithm Selection Guide](docs/algorithm-selection.md)** - Choosing the right algorithm for your use case
- **[API Patterns](docs/api-patterns.md)** - API design patterns and conventions
- **[Common Patterns](docs/common-patterns.md)** - Builder disposal, error handling, and workflows
- **[Examples](examples/)** - Practical code examples for common use cases

### Production Use

- **[Production Readiness](PRODUCTION_READINESS.md)** - Feature status and production guidelines
- **[Best Practices](docs/best-practices.md)** - Security best practices
- **[Performance Guide](docs/performance-guide.md)** - Optimization strategies

### Support

- **[Troubleshooting](docs/troubleshooting.md)** - Common issues and solutions
- **[Migration Guide](docs/migration-guide.md)** - Migrating between versions

### Technical Details

- **[Standards Compliance](STANDARDS_COMPLIANCE.md)** - RFC compliance and test vectors
- **[Development Roadmap](DEVELOPMENT_ROADMAP.md)** - Future features and roadmap
- **[Test Status](TEST_STATUS.md)** - Test coverage and platform compatibility

## Development

Repository builds use the exact .NET SDK pinned in `global.json` (currently the .NET 11 GA SDK 11.0.100, with roll-forward disabled). Install the .NET 8, 9 and 10 runtimes as well when running their test targets. CI uses locked dependency restore and Microsoft.Testing.Platform.

For the .NET 10 target:

```bash
dotnet restore --locked-mode
dotnet build --configuration Release --no-restore --framework net10.0
dotnet test --project tests/HeroCrypt.Tests/HeroCrypt.Tests.csproj --configuration Release --no-build --framework net10.0 --no-restore
```

For `net8.0`, `net9.0` or `net11.0`, replace `net10.0` in both the build and test commands with the desired target. To compile the library's .NET Standard targets (there is no .NET Standard test runtime):

```bash
dotnet build src/HeroCrypt/HeroCrypt.csproj --configuration Release --no-restore --framework netstandard2.0
dotnet build src/HeroCrypt/HeroCrypt.csproj --configuration Release --no-restore --framework netstandard2.1
```

The test matrix runs `net8.0`, `net9.0`, `net10.0`, and `net11.0`. Passing tests does not establish independent security certification or support for every platform-dependent feature.

## 🤝 Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## 📄 License

This project is licensed under the Apache License 2.0 - see [LICENSE](LICENSE) for details.

## 🙏 Acknowledgments

- RFC 9106 (Argon2) specification authors
- RFC 7693 (Blake2) specification authors
- .NET cryptographic community
