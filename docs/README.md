# HeroCrypt Documentation

Welcome to the HeroCrypt documentation! This directory contains comprehensive guides to help you use HeroCrypt effectively and securely.

## Quick Links

- **[Getting Started](getting-started.md)** - New to HeroCrypt? Start here!
- **[Best Practices](best-practices.md)** - Security best practices for production use
- **[Cryptographic Validation](cryptographic-validation.md)** - External vectors, independent reference peers and security boundaries
- **[X3DH Identity Handshake](x3dh.md)** - Verified identity/prekey bootstrap into Double Ratchet
- **[Troubleshooting](troubleshooting.md)** - Common issues and solutions
- **[Examples](../examples/)** - Code examples for common use cases

## Documentation Overview

### For New Users

1. **[Getting Started](getting-started.md)**
   - Installation instructions
   - Quick start examples
   - Core concepts
   - Common use cases

2. **[API Patterns](api-patterns.md)**
   - API design principles
   - Builder-first usage
   - Fluent API examples
   - [Text encoding conventions](api-patterns.md#text-encoding-conventions) (Hex, Base64, Base64Url)

3. **[Algorithm Selection](algorithm-selection.md)**
   - Choosing the right encryption algorithm
   - Password hashing recommendations
   - Digital signature options
   - Post-quantum considerations

4. **[Common Patterns](common-patterns.md)**
   - Builder disposal patterns
   - Error handling strategies
   - Encryption/decryption workflows
   - Sign/verify workflows
   - Thread safety

### For Production Deployment

5. **[Best Practices](best-practices.md)**
   - Security principles
   - Password hashing guidelines
   - Encryption best practices
   - Key management strategies
   - Memory management
   - Error handling
   - Logging and monitoring

6. **[Production Readiness](../PRODUCTION_READINESS.md)**
   - Feature status (production vs. educational)
   - Compliance requirements
   - Security audit results

### Performance Optimization

7. **[Performance Guide](performance-guide.md)**
   - Hardware acceleration
   - Batch operations
   - Memory optimization
   - Parallel processing
   - Algorithm selection
   - Benchmarking

### Troubleshooting and Support

8. **[Troubleshooting](troubleshooting.md)**
   - Installation issues
   - Runtime errors
   - Performance problems
   - Platform-specific issues
   - Memory issues
   - Encryption/decryption failures
   - [Text encoding issues](troubleshooting.md#text-encoding-issues)

### Migration

9. **[Migration Guide](migration-guide.md)**
   - Migrating between HeroCrypt versions
   - Migrating from other libraries
   - Breaking changes
   - Deprecated features

## Examples

The [examples](../examples/) directory contains practical examples:

- **[FluentApiDemo.cs](../examples/HeroCrypt.Examples/FluentApiDemo.cs)** - Text encoding convenience methods demo
- **[Program.cs](../examples/HeroCrypt.Examples/Program.cs)** - Main entry point for running examples
- **[UseCases/](../examples/HeroCrypt.Examples/UseCases/)** - Practical use case demonstrations:
  - [PasswordStorageExample.cs](../examples/HeroCrypt.Examples/UseCases/PasswordStorageExample.cs) - Secure password hashing with Argon2id
  - [DataEncryptionExample.cs](../examples/HeroCrypt.Examples/UseCases/DataEncryptionExample.cs) - AES-GCM encryption
  - [SecureMessagingExample.cs](../examples/HeroCrypt.Examples/UseCases/SecureMessagingExample.cs) - Hybrid encryption for secure messaging
  - [SecretSharingExample.cs](../examples/HeroCrypt.Examples/UseCases/SecretSharingExample.cs) - Shamir's secret sharing
  - [CryptographicWalletExample.cs](../examples/HeroCrypt.Examples/UseCases/CryptographicWalletExample.cs) - BIP39/BIP32 HD wallets
- **[PostQuantum/](../examples/HeroCrypt.Examples/PostQuantum/)** - Post-quantum cryptography examples (all 6 TFMs; native `.NET 10+` OS providers + pure-managed fallbacks)

## Additional Resources

### Core Documentation Files

- **[README.md](../README.md)** - Project overview and features
- **[SECURITY.md](../SECURITY.md)** - Security policy and vulnerability reporting
- **[CONTRIBUTING.md](../CONTRIBUTING.md)** - Contribution guidelines
- **[CHANGELOG.md](../CHANGELOG.md)** - Version history and changes
- **[LICENSE](../LICENSE)** - Apache License 2.0

### Technical Documentation

- **[DEVELOPMENT_ROADMAP.md](../DEVELOPMENT_ROADMAP.md)** - Future features and roadmap
- **[TEST_STATUS.md](../TEST_STATUS.md)** - Test coverage and platform status
- **[STANDARDS_COMPLIANCE.md](../STANDARDS_COMPLIANCE.md)** - RFC compliance information

## Feature Status

HeroCrypt contains both **production-ready** and **educational/reference** implementations:

### ✅ Production-Ready Core (All 6 TFMs)

- Argon2id password hashing (RFC 9106), bcrypt, HKDF, PBKDF2, Scrypt
- BLAKE3, BLAKE2b/2s, SHA-2, SHA-3/SHAKE (`KeccakCore`)
- ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM (BCL on `.NET 8+`, `ManagedAesGcm` on `.NET Standard 2.0/2.1`), AES-GCM-SIV, AES-EAX, Ascon-128/128a, `StreamingAead`
- RSA (≥ 2048-bit; OAEP, PSS), NIST ECDSA (`P-256`, `P-384`, `P-521`), Ed25519, Ed448, X25519, X448, JWK (`JwkCodec`)
- Post-quantum cryptography: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), X-Wing, and `HybridPqc()` (native `.NET 10+` OS providers + pure-managed fallbacks across all 6 TFMs; see [Production Readiness](../PRODUCTION_READINESS.md#ml-dsa-and-ml-kem-native-and-managed-readiness))
- BIP39/BIP32 HD wallets (`xprv`/`xpub`/`CKDpub`) and FROST(Ed25519, SHA-512) RFC 9591 threshold signatures (trusted-dealer scope)

### 📚 Educational/Reference Only

- Advanced messaging/PAKE protocols (Noise, OTR, OPAQUE, in-memory Double Ratchet/X3DH profiles)
- Hardware security integration (abstractions only)

**Unavailable / Disabled:** Ring signatures and zk-SNARKs are not implemented; their insecure
prototypes were removed before the first release (see the
[verification audit](../SECURITY.md#ring-signature-and-zk-snark-verification-audit---2026-09-30)).
Non-EdDSA threshold signature schemes (`Schnorr`, `ECDSA`, `BLS`) remain unsupported (RFC 9591
FROST(Ed25519, SHA-512) is implemented in v1.5.0).
MPC, private set intersection, and Beaver triple operations remain disabled (since v1.0.2;
see the [MPC migration guide](migration-guide.md#mpc-security-change-in-v102)).

**Always check [PRODUCTION_READINESS.md](../PRODUCTION_READINESS.md) before using a feature in production.**

## Getting Help

### Community Support

- **GitHub Issues**: [Report bugs or request features](https://github.com/KoalaFacts/HeroCrypt/issues)
- **GitHub Discussions**: Ask questions and share knowledge
- **Stack Overflow**: Tag questions with `herocrypt`

### Security Issues

For security vulnerabilities, please follow our [security policy](../SECURITY.md) and report privately.

### Contributing

We welcome contributions! Please read our [contributing guide](../CONTRIBUTING.md) for:
- Code of conduct
- Development workflow
- Coding standards
- Pull request process

## Documentation Conventions

Throughout this documentation, we use the following conventions:

- ✅ **Recommended** or **Safe** practice
- ❌ **Not recommended** or **Unsafe** practice
- ⚠️ **Warning** or **Caution**
- 📚 **Reference** or **Educational** implementation
- 🔒 **Security-critical** information

### Code Examples

```csharp
// GOOD: Recommended pattern
var hash = Argon2.Hash(
    password: "password"u8.ToArray(),
    salt: RandomNumberGenerator.GetBytes(16),
    iterations: 3,
    memorySizeKB: 65536,
    parallelism: 4,
    hashLength: 32,
    type: Argon2Type.Argon2id);

// BAD: Anti-pattern to avoid
var hash = WeakHash(password);  // Don't do this!
```

## Quick Reference

### Common Operations

| Operation | Guide | Example |
|-----------|-------|---------|
| Hash passwords | [Best Practices](best-practices.md#password-hashing) | Argon2id |
| Encrypt data | [Getting Started](getting-started.md#quick-start) | ChaCha20-Poly1305 |
| Digital signatures | [Examples](../examples/) | RSA PSS, ECDSA |
| Key derivation | [Best Practices](best-practices.md#key-management) | HKDF, PBKDF2 |
| Text encoding | [API Patterns](api-patterns.md#text-encoding-conventions) | Hex, Base64, Base64Url |
| Error handling | [Common Patterns](common-patterns.md#error-handling) | Try-catch patterns |
| Thread safety | [Common Patterns](common-patterns.md#thread-safety) | Builder per thread |

### Algorithm Selection

| Use Case | Recommended Algorithm | Guide |
|----------|----------------------|-------|
| Password hashing | Argon2id | [Best Practices](best-practices.md#password-hashing) |
| Authenticated encryption | ChaCha20-Poly1305 or AES-GCM | [Getting Started](getting-started.md#2-authenticated-encryption-with-chacha20-poly1305) |
| Hashing | Blake2b or SHA-256 | [Algorithm Selection](algorithm-selection.md#hashing-algorithms) |
| Digital signatures | ECDSA P-256 or RSA-3072 | [Examples](../examples/) |
| Key derivation | HKDF | [Best Practices](best-practices.md#key-derivation) |

### Security Levels

| Level | Use Case | Enforcement |
|-------|----------|-------------|
| `SecurityLevel.None` | Testing/legacy only | No algorithm restrictions |
| `SecurityLevel.Standard` | Production default | Blocks broken algorithms (MD5, SHA-1, DES, RC4); allows modern non-FIPS primitives |
| `SecurityLevel.Strict` | Hardened defaults | Requires AEAD modes, 256-bit symmetric keys, 3072-bit+ RSA; blocks PKCS#1 v1.5, SHA-224, RIPEMD-160, Bcrypt, Argon2d |
| `SecurityLevel.Compliance` | FIPS 140-2/140-3 aligned | Allowlist mode (AES, SHA-2/3, RSA, NIST ECDSA, PBKDF2, HKDF) |

### Text Encoding Formats

| Format | Best For | Size Overhead | Example Pattern |
|--------|----------|---------------|-----------------|
| Hex | Logging, debugging | +100% | `*AsHex`, `*ToHex()` |
| Base64 | Database storage, JSON | +33% | `*AsBase64`, `*ToBase64()` |
| Base64Url | URLs, APIs, JWTs | +33% | `*AsBase64Url`, `*ToBase64Url()` |

See [API Patterns](api-patterns.md#text-encoding-conventions) for complete naming conventions.

### IntelliSense Cross-References

All encoding methods include `<seealso>` XML documentation tags linking to related format alternatives:

- `GetKeyAsHex()` links to `GetKeyAsBase64()` and `GetKeyAsBase64Url()`
- `ComputeHashToBase64()` links to `ComputeHashToHex()` and `ComputeHashToBase64Url()`
- `WithKeyFromHex()` links to `WithKeyFromBase64()` and `WithKeyFromBase64Url()`

This helps you discover all available encoding options directly in your IDE.

## Documentation Structure

```
docs/
├── README.md                 # This file
├── getting-started.md        # Quick start guide
├── best-practices.md         # Security best practices
├── api-patterns.md           # API design patterns & encoding conventions
├── algorithm-selection.md    # Algorithm selection guide
├── common-patterns.md        # Common usage patterns & workflows
├── performance-guide.md      # Performance optimization
├── troubleshooting.md        # Common issues & encoding errors
└── migration-guide.md        # Version migration
```

## Version

This documentation is for **HeroCrypt v1.5.0**.

For older versions, please refer to the documentation in the corresponding git tag.

## Feedback

Found an issue with the documentation? Please:

1. Check if it's already reported in [GitHub Issues](https://github.com/KoalaFacts/HeroCrypt/issues)
2. If not, create a new issue with the `documentation` label
3. Provide suggestions for improvement

## License

HeroCrypt is released under the [Apache License 2.0](../LICENSE).

Documentation is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

---

**Happy coding with HeroCrypt! 🔐**
