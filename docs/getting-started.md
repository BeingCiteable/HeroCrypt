# Getting Started with HeroCrypt

Welcome to HeroCrypt! This guide will help you get started with the library quickly.

## Table of Contents

1. [Installation](#installation)
2. [Quick Start](#quick-start)
3. [Core Concepts](#core-concepts)
4. [Common Use Cases](#common-use-cases)
5. [Working with Text Formats](#working-with-text-formats-hex-base64-base64url)
6. [Next Steps](#next-steps)

## Installation

### NuGet Package

```bash
dotnet add package HeroCrypt
```

### Requirements

- **.NET Standard 2.0**, **.NET Standard 2.1**, **.NET 8.0**, **.NET 9.0**, **.NET 10.0**, or **.NET 11.0**
- Supported platforms: Windows, Linux, macOS
- Optional: .NET 10+ with Windows CNG PQC support or OpenSSL 3.5+ for native OS acceleration of ML-KEM, ML-DSA, SLH-DSA, `XWing()`, and `HybridPqc()` (pure-managed FIPS 203/204/205 fallbacks work across all 6 TFMs and macOS)

## Quick Start

### 1. Password Hashing with Argon2id

```csharp
using System;
using System.Security.Cryptography;
using HeroCrypt;

using var kdf = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword("MySecurePassword123!")
    .WithRandomSalt(16)
    .WithOutputLength(32);

byte[] salt = kdf.GetSalt();
byte[] derivedKey = kdf.DeriveKey();
CryptographicOperations.ZeroMemory(derivedKey);
```

### 2. Authenticated Encryption with ChaCha20-Poly1305

```csharp
using System.Security.Cryptography;
using System.Text;
using HeroCrypt;

byte[] key = RandomNumberGenerator.GetBytes(32);
byte[] nonce = RandomNumberGenerator.GetBytes(12);
byte[] plaintext = "Sensitive data to encrypt"u8.ToArray();
byte[] associatedData = "metadata"u8.ToArray();

using var cipher = HeroCryptBuilder.ChaCha20Poly1305()
    .WithKey(key)
    .WithNonce(nonce)
    .WithAssociatedData(associatedData);

byte[] ciphertext = cipher.Encrypt(plaintext);
byte[] decrypted = cipher.Decrypt(ciphertext);

Console.WriteLine($"Decrypted: {Encoding.UTF8.GetString(decrypted)}");
```

### 3. Using the Fluent Builders (no DI required)

```csharp
using System.Security.Cryptography;
using HeroCrypt;
using HeroCrypt.Operations;

byte[] key = RandomNumberGenerator.GetBytes(32);
byte[] plaintext = "Hello, HeroCrypt!"u8.ToArray();

var encrypted = HeroCryptBuilder.Encrypt()
    .WithAlgorithm(EncryptionAlgorithm.ChaCha20Poly1305)
    .WithKey(key)
    .Encrypt(plaintext);

byte[] decrypted = HeroCryptBuilder.Decrypt()
    .WithAlgorithm(EncryptionAlgorithm.ChaCha20Poly1305)
    .WithKey(key)
    .WithNonce(encrypted.Nonce)
    .Decrypt(encrypted.Ciphertext);

Console.WriteLine($"Round-trip OK: {plaintext.SequenceEqual(decrypted)}");
```

## Core Concepts

### Security Levels

HeroCrypt enforces cryptographic policies via `SecurityPolicy` and `SecurityLevel`:

- **`SecurityLevel.None`** - Disables algorithm restrictions (testing/legacy only)
- **`SecurityLevel.Standard`** - Default; blocks broken algorithms (MD5, SHA-1, DES, RC4) while allowing modern non-FIPS primitives (ChaCha20, Blake2b, Argon2, Ed25519)
- **`SecurityLevel.Strict`** - Requires AEAD modes, 256-bit symmetric keys, 3072-bit+ RSA keys; blocks RSA PKCS#1 v1.5, SHA-224, RIPEMD-160, Bcrypt, Argon2d, and deterministic non-SIV nonces
- **`SecurityLevel.Compliance`** - FIPS 140-2/140-3 aligned allowlist mode (permits AES, SHA-2/3, RSA, NIST ECDSA, PBKDF2, HKDF)

### Production-Ready Features

Not all features in HeroCrypt are production-ready. Always refer to [PRODUCTION_READINESS.md](../PRODUCTION_READINESS.md) for the latest status.

**Production-Ready Core (All 6 TFMs):**
- ✅ Argon2id password hashing, bcrypt, HKDF, PBKDF2, Scrypt
- ✅ BLAKE3, BLAKE2b/2s, SHA-2, SHA-3/SHAKE (`KeccakCore`)
- ✅ ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM (BCL on `.NET 8+`, `ManagedAesGcm` on `.NET Standard 2.0/2.1`), AES-GCM-SIV, AES-EAX, Ascon-128/128a, `StreamingAead`
- ✅ RSA (≥ 2048-bit; OAEP, PSS), ECC (`P-256`, `P-384`, `P-521`), Ed25519, Ed448, X25519, X448
- ✅ Post-quantum cryptography across all 6 TFMs: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), `XWing()`, `HybridPqc()`, `MLDsaOperations` (native `.NET 10+` OS providers + pure-managed fallbacks)
- ✅ BIP39/BIP32 HD wallets (`xprv`/`xpub`/`CKDpub`) and FROST(Ed25519, SHA-512) RFC 9591 threshold signatures (trusted-dealer scope)

**Educational / Reference Protocols:**
- 📚 Advanced protocols (Noise, OTR, OPAQUE, in-memory Double Ratchet/X3DH profiles)

**Unavailable / Disabled:** Ring signatures and zk-SNARKs are not implemented; their insecure
prototypes were removed before the first release (see the
[verification audit](../SECURITY.md#ring-signature-and-zk-snark-verification-audit---2026-09-30)).
Non-EdDSA threshold signature schemes (`Schnorr`, `ECDSA`, `BLS`) remain unsupported (RFC 9591
FROST(Ed25519, SHA-512) is implemented in v1.5.0).
MPC, private set intersection, and Beaver triple operations remain disabled (since v1.0.2;
see the [MPC migration guide](migration-guide.md#mpc-security-change-in-v102)).

### Memory Management

Clear sensitive buffers with `SecureMemoryOperations.SecureClear` (or `CryptographicOperations.ZeroMemory` on .NET Standard 2.1 / .NET 8+):

```csharp
using HeroCrypt.Security;

byte[] secretKey = new byte[32];
try
{
    SecureRandomNumberGenerator.Fill(secretKey);
    // Use secretKey...
}
finally
{
    SecureMemoryOperations.SecureClear(secretKey);
}
```

## Common Use Cases

### Secure Password Storage

```csharp
using System.Security.Cryptography;
using HeroCrypt;

// Registration: Derive verifier and store salt, verifier, and Argon2id parameters
using var kdf = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword(userPassword)
    .WithRandomSalt(16)
    .WithOutputLength(32);

string saltHex = kdf.GetSaltAsHex();
byte[] hash = kdf.DeriveKey();
string hashHex = Convert.ToHexString(hash);
CryptographicOperations.ZeroMemory(hash);

// Login: Re-derive with the stored salt and parameters and compare in constant time
using var verifier = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword(enteredPassword)
    .WithSaltFromHex(saltHex)
    .WithOutputLength(32);

byte[] candidate = verifier.DeriveKey();
byte[] stored = Convert.FromHexString(hashHex);
bool isValid = CryptographicOperations.FixedTimeEquals(candidate, stored);
CryptographicOperations.ZeroMemory(candidate);
CryptographicOperations.ZeroMemory(stored);
```

### Encrypting User Data

```csharp
using System.Security.Cryptography;
using System.Text;
using HeroCrypt;

byte[] dek = RandomNumberGenerator.GetBytes(32);
byte[] userData = Encoding.UTF8.GetBytes(userJson);
byte[] associatedData = Encoding.UTF8.GetBytes(userId);

var encryptedData = HeroCryptBuilder.Encrypt()
    .WithChaCha20Poly1305()
    .WithKey(dek)
    .WithAssociatedData(associatedData)
    .Encrypt(userData);
```

### Digital Signatures (Stateless JOSE/JWT API)

```csharp
using HeroCrypt.Operations;

// Generate a NIST P-256 key pair (DER PKCS#8 private key + SPKI public key)
var (privateKeyPkcs8, publicKeySpki) = CryptoKeyGenerator.GenerateEcdsaKeyPair(curveSizeBits: 256);

// Sign and verify (produces/verifies 64-byte IEEE P1363 signature for ES256)
byte[] message = "Document to sign"u8.ToArray();
byte[] signature = CryptoSignatures.SignEcdsa(privateKeyPkcs8, message, curveSizeBits: 256);
bool isValid = CryptoSignatures.VerifyEcdsa(publicKeySpki, message, signature, curveSizeBits: 256);
```

### Key Derivation

```csharp
using System.Security.Cryptography;
using HeroCrypt;

byte[] masterKey = RandomNumberGenerator.GetBytes(32);

using var hkdf = HeroCryptBuilder.Hkdf()
    .WithInputKeyMaterial(masterKey)
    .WithInfo("application-specific-context"u8.ToArray())
    .WithOutputLength(32)
    .WithHashAlgorithm(HashAlgorithmName.SHA256);

byte[] derivedKey = hkdf.DeriveKey();
```

### Working with Text Formats (Hex, Base64, Base64Url)

Cryptographic data is binary, but you often need to store or transmit it as text. HeroCrypt provides consistent encoding methods across all builders.

#### Encryption with Text Storage

```csharp
using HeroCrypt;

// ENCRYPT: Get everything as text for storage
using var encryptor = HeroCryptBuilder.Encrypt()
    .WithAesGcm()
    .WithRandomKey();

var result = encryptor.Encrypt("Sensitive data");

// Save as text (choose format based on your needs)
var record = new {
    KeyHex = encryptor.GetKeyAsHex(),           // For logs, debugging
    CiphertextBase64 = result.CiphertextAsBase64,   // For databases, JSON
    NonceBase64Url = result.NonceAsBase64Url        // For URLs, APIs
};

// DECRYPT: Load from text
var plaintext = HeroCryptBuilder.Decrypt()
    .WithAesGcm()
    .WithKeyFromHex(record.KeyHex)
    .WithNonceFromBase64Url(record.NonceBase64Url)
    .DecryptFromBase64ToString(record.CiphertextBase64);
```

#### Password Hashing with Text Storage

```csharp
using HeroCrypt;

// HASH: Store salt and hash as text
using var kdf = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword(userPassword)
    .WithRandomSalt(16);

var hashHex = kdf.DeriveKeyToHex();
var saltHex = kdf.GetSaltAsHex();

// Store hashHex and saltHex in your database
await db.SaveUserCredentials(userId, hashHex, saltHex);

// VERIFY: Load from text and compare
var storedSaltHex = await db.GetSalt(userId);
var storedHashHex = await db.GetHash(userId);

var computedHash = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword(enteredPassword)
    .WithSaltFromHex(storedSaltHex)
    .DeriveKeyToHex();

bool isValid = computedHash == storedHashHex;
```

#### HMAC Signatures for APIs

```csharp
using HeroCrypt;

// Sign API request
using var signer = HeroCryptBuilder.Sign()
    .WithHmacSha256()
    .WithKey(sharedSecret);

var signatureBase64Url = signer.SignToBase64Url($"{timestamp}:{requestBody}");

// Add to HTTP header (URL-safe, no padding issues)
request.Headers.Add("X-Signature", signatureBase64Url);

// Verify on server
using var verifier = HeroCryptBuilder.Verify()
    .WithHmacSha256()
    .WithKey(sharedSecret)
    .WithSignatureFromBase64Url(signatureBase64Url);

bool isValid = verifier.Verify($"{timestamp}:{requestBody}");
```

#### Quick Reference: When to Use Each Format

| Format | Best For | Example Methods |
|--------|----------|-----------------|
| **Hex** | Logs, debugging, config files | `GetKeyAsHex()`, `WithKeyFromHex()` |
| **Base64** | Databases, JSON, general storage | `CiphertextAsBase64`, `WithNonceFromBase64()` |
| **Base64Url** | URLs, APIs, JWTs, query strings | `SignToBase64Url()`, `DecryptFromBase64UrlToString()` |

> **Tip:** Use `Base64Url` for web APIs and `Hex` for debugging. See [API Patterns](api-patterns.md#text-encoding-conventions) and [Troubleshooting](troubleshooting.md#text-encoding-issues) for more details.

## Next Steps

1. **Read [Best Practices](best-practices.md)** - Learn security best practices
2. **Review [API Patterns](api-patterns.md)** - Understand API design patterns
3. **Check [Performance Guide](performance-guide.md)** - Optimize for your use case
4. **Explore [Examples](../examples/)** - See more complete examples
5. **Read [PRODUCTION_READINESS.md](../PRODUCTION_READINESS.md)** - Understand feature status

## Getting Help

- **Documentation**: Check the `/docs` folder
- **Examples**: See the `/examples` folder
- **Issues**: [GitHub Issues](https://github.com/KoalaFacts/HeroCrypt/issues)
- **Security**: See [SECURITY.md](../SECURITY.md) for vulnerability reporting

## Contributing

We welcome contributions! Please read [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.
