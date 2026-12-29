# API Patterns and Design Conventions

HeroCrypt is now builder-first: public entry points are the fluent builders, and everything else is core static primitives. There is no separate “service” layer.

## Table of Contents

1. [Architecture](#architecture)
2. [Fluent API Pattern](#fluent-api-pattern)
3. [Stateless Operations Pattern](#stateless-operations-pattern)
4. [Async/Await](#asyncawait)
5. [Memory Management](#memory-management)
6. [Error Handling](#error-handling)
7. [Naming Conventions](#naming-conventions)

## Architecture

Progressive disclosure:

```
+---------------------------------------------------+
| Fluent Builders (HeroCryptBuilder, Operations)    | <-- simplest
+---------------------------------------------------+
| Stateless Helpers (CryptoSignatures,              |
| CryptoKeyGenerator, MLDsaOperations)              | <-- hot-path / JOSE
+---------------------------------------------------+
| Protocols (HybridEncryption, HybridPqc,           |
| Bip32/39, Shamir, OpenPGP packet APIs)            | <-- constructions
+---------------------------------------------------+
```

Start with fluent builders (`HeroCryptBuilder.*`) or stateless `HeroCrypt.Operations` helpers (`CryptoSignatures`, `CryptoKeyGenerator`, `MLDsaOperations`). Core primitive implementations are internal.

```csharp
// Hybrid RSA-OAEP-SHA256 + AEAD envelope (distinct from OpenPGP packet APIs)
var hybrid = HeroCryptBuilder.HybridEncryption();
var keyPair = hybrid.GenerateRsaKeyPair();

var envelope = hybrid.Encrypt("hello", keyPair.PublicKey);
var plaintext = HybridEncryptionBuilder.DecryptToString(envelope, keyPair.PrivateKey);
```

## Fluent API Pattern

Builders are concrete classes; they validate inputs and enforce `SecurityPolicy` (`None`, `Standard`, `Strict`, `Compliance`).

```csharp
var encrypted = HeroCryptBuilder.Encrypt()
    .WithAlgorithm(EncryptionAlgorithm.AesGcm)
    .WithKey(key)
    .WithAssociatedData(aad)
    .Encrypt(plaintext);

byte[] decrypted = HeroCryptBuilder.Decrypt()
    .WithAlgorithm(EncryptionAlgorithm.AesGcm)
    .WithKey(key)
    .WithNonce(encrypted.Nonce)
    .WithAssociatedData(aad)
    .Decrypt(encrypted.Ciphertext);

using var kdf = HeroCryptBuilder.DeriveKey()
    .WithPbkdf2Sha512()
    .WithPassword(passwordBytes)
    .WithSalt(salt)
    .WithIterations(100_000)
    .WithOutputLength(32);
byte[] derived = kdf.DeriveKey();
```

For hybrid post-quantum workflows across all 6 TFMs, use `Crypto.XWing()` / `HeroCryptBuilder.XWing()` (X25519 + ML-KEM-768 KEM) and `Crypto.HybridPqc()` / `HeroCryptBuilder.HybridPqc()` (X-Wing + AEAD).

## Stateless Operations Pattern

For JOSE/JWT and zero-allocation hot paths across all 6 TFMs, use the unified `Crypto.*` root facade (or `HeroCrypt.Operations.*` directly: `CryptoAead`, `CryptoHashing`, `CryptoKeyGenerator`, `CryptoSignatures`, `MLDsaOperations`, and reusable `EcdsaKeyHandle`/`RsaKeyHandle`/`MLDsaKeyHandle`) with `ReadOnlySpan<byte>`:

```csharp
var (pkcs8, spki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
byte[] sig = CryptoSignatures.SignRsa(pkcs8, data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
bool valid = CryptoSignatures.VerifyRsa(spki, data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
```

Guidelines:
- Prefer `ReadOnlySpan<byte>` inputs to avoid unnecessary copies.
- Check `Try*` helpers (e.g., `MLDsaOperations.TrySign`) where a non-throwing path is useful.

## Async/Await

- Use async where it improves responsiveness (I/O, batching, telemetry). Most primitives are CPU-bound and stay sync.
- Library code should call `ConfigureAwait(false)` when awaiting.

```csharp
public async Task<EncryptionResult> EncryptAsync(byte[] plaintext, byte[] key)
{
    await telemetry.RecordOperationAsync("encrypt").ConfigureAwait(false);
    return await Task.Run(() => HeroCryptBuilder.Encrypt().WithAesGcm().WithKey(key).Encrypt(plaintext))
        .ConfigureAwait(false);
}
```

## Memory Management

- Prefer spans and caller-provided buffers in core layers to minimize allocations.
- Overwrite sensitive buffers when appropriate (see `SecureMemoryOperations`).
- Dispose of secure buffers deterministically.

## Error Handling

- Validate inputs in builders; keep core methods lean.
- Use clear exception messages; include expected/actual details.
- Provide `Try*` variants when callers need non-throwing flows.

## Naming Conventions

- Namespaces: `HeroCrypt` root; `HeroCrypt.Encryption`, `.Hashing`, `.KeyManagement`, `.Signatures`, `.Security`.
- Core implementations: `{Algorithm}Core` (e.g., `Argon2Core`, `HkdfCore`).
- Builders: `{Purpose}Builder` exposed via `HeroCryptBuilder`.
- Methods: verbs (`Encrypt`, `Decrypt`, `Hash`, `Verify`), async suffix where applicable, `Try*` for non-throwing patterns.

## Text Encoding Conventions

HeroCrypt uses consistent naming patterns for text encoding conversions (Hex, Base64, Base64Url):

### Output Encoding (Converting bytes to text)

| Context | Pattern | Example | Description |
|---------|---------|---------|-------------|
| Properties on result structs | `{Property}As{Format}` | `CiphertextAsHex` | Read-only format conversion of existing data |
| Action methods | `{Action}To{Format}` | `ComputeHashToHex()` | Returns result of action in specified format |
| Getter methods | `Get{Property}As{Format}` | `GetKeyAsHex()` | Retrieves and converts builder state |

### Input Decoding (Converting text to bytes)

| Context | Pattern | Example | Description |
|---------|---------|---------|-------------|
| Builder configuration | `With{Property}From{Format}` | `WithKeyFromHex()` | Decodes input and configures builder |
| Action methods | `{Action}From{Format}` | `DecryptFromBase64()` | Decodes input then performs action |
| Combined | `{Action}From{Format}To{Result}` | `DecryptFromHexToString()` | Decodes input, performs action, converts output |

### Format Names

- **Hex** - Lowercase hexadecimal (e.g., `"48656c6c6f"`)
- **Base64** - Standard Base64 with padding (e.g., `"SGVsbG8="`)
- **Base64Url** - URL-safe Base64 without padding (e.g., `"SGVsbG8"`)

### Examples

```csharp
// Result struct properties (AsXxx)
var result = encryptBuilder.Encrypt(data);
string hexCiphertext = result.CiphertextAsHex;
string b64Nonce = result.NonceAsBase64Url;

// Action methods returning encoded output (ToXxx)
string hexHash = hashBuilder.ComputeHashToHex(data);
string b64Signature = signBuilder.SignToBase64(data);

// Getter methods for builder state (GetXxxAsXxx)
string hexKey = encryptBuilder.GetKeyAsHex();
string b64Salt = kdfBuilder.GetSaltAsBase64();

// Input decoding (FromXxx)
var builder = decryptBuilder
    .WithKeyFromHex(hexKey)
    .WithNonceFromBase64Url(b64Nonce);

// Combined decode + action + encode
string plaintext = decryptBuilder.DecryptFromBase64UrlToString(b64Ciphertext);

// Keyed hashing (HMAC) with key from text
using var hmacBuilder = HeroCryptBuilder.Hash()
    .WithSha256()
    .WithKeyFromHex(secretKeyHex);
string macHex = hmacBuilder.ComputeHashToHex(message);
```

This consistent naming makes it easy to:
- Store cryptographic values in databases (Hex or Base64)
- Transmit values in JSON APIs (Base64Url for URL safety)
- Round-trip between text and binary without manual conversion

## Additional Resources

- [Getting Started](getting-started.md#working-with-text-formats-hex-base64-base64url) - Encoding examples
- [Troubleshooting](troubleshooting.md#text-encoding-issues) - Common encoding errors
- [Performance Guide](performance-guide.md) - Performance and allocation guidance
- [Best Practices](best-practices.md) - Security best practices
