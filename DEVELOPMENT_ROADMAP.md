# Development Roadmap

This document outlines the current capabilities and planned development direction for HeroCrypt.

## Current Status: v1.5.0

HeroCrypt **v1.5.0** delivers a complete, portable cryptographic library across **6 target frameworks** (`netstandard2.0`, `netstandard2.1`, `net8.0`, `net9.0`, `net10.0`, `net11.0`) with Native AOT & trimming support (`net8.0`–`net11.0`, zero extra runtime NuGet dependencies):

- **Unified `Crypto.*` root SDK** alongside 100%-compatible `HeroCryptBuilder` and `HeroCrypt.Operations.*`
- **All 36/36 `Operations/*` algorithms implemented** (zero remaining `[NotImplemented]` gaps): BLAKE3, BLAKE2b/2s, SHA-224, SHA-512/256, SHA-3/SHAKE, RIPEMD-160, AES-GCM, AES-GCM-SIV, AES-EAX, Ascon-128/128a, AES-CCM/SIV/OCB, AES-CBC+HMAC-SHA256, ChaCha20/XChaCha20-Poly1305, Argon2, bcrypt, Scrypt, PBKDF2, HKDF, Ed25519, Ed448, X25519, X448, ECDSA, RSA, HPKE (RFC 9180), ECIES, and OpenPGP compression (ZIP/ZLIB/BZip2) & symmetric ciphers (AES/Twofish/Camellia)
- **Full portable post-quantum cryptography across all 6 TFMs + macOS:** Native `.NET 10+` OS providers when available plus pure-managed FIPS 203/204/205 fallbacks (`ManagedMLKem`, `ManagedMLDsa`, `ManagedSLHDsa` covering all 12 SHA2/SHAKE variants), `XWing()`, and `HybridPqc()`
- **Full portable `.NET Standard 2.0/2.1` AEAD & ECDH:** Constant-time pure-managed `ManagedAesGcm` and stack-only `NistCurveMath` P-256/P-384 ECDH enable AES-GCM, HPKE, ECIES, and OpenPGP SEIPD v2 across all 6 TFMs
- **Threshold signatures & HD wallets:** RFC 9591 **FROST(Ed25519, SHA-512)** (`FrostEd25519`, `ThresholdSignatures`) with Feldman VSS share verification, and **BIP32** `xprv`/`xpub`/`tprv`/`tpub` serialization/parsing + `CKDpub` public-parent derivation
- **Constant-memory streaming AEAD & OpenPGP RFC 9580:** `StreamingAead` (`Crypto.EncryptStream` / `DecryptStream` + async overloads) and expanded OpenPGP RFC 9580 support (SEIPD v2 AES-GCM/EAX/OCB and integrated Sign-and-Encrypt)
- **Verified `0 B/op` hot paths & reusable key handles:** Steady-state `0 B/op` for HMAC, Ed25519, Ed448, X25519, BLAKE2b/2s/3, SHA-2/3/SHAKE, RIPEMD-160, Ascon-128/128a, ChaCha20/XChaCha20-Poly1305, `Secp256k1Core.TrySign`, `TryExtract`/`TryEncode` ECDSA SPKI, `SyncLock`, `SecureSpanScope`, and native `RsaKeyHandle`/`MLDsaKeyHandle`; reduced-allocation `AesGcmSivCore` & `AesEaxCore`
- **Modernized repository tooling:** Zero Python scripts and removed unused `video/` Remotion project
- **Enforced security policies:** `SecurityLevel.None`, `Standard`, `Strict`, and `Compliance`

## Release Phases

### Phase 1: Foundation (Completed)

**Status:** Released in v1.0.0

- [x] Core hashing algorithms (SHA-2, SHA-3, Blake2b)
- [x] Password hashing (Argon2id, PBKDF2, Scrypt)
- [x] Symmetric encryption (AES-GCM, ChaCha20-Poly1305)
- [x] Stream ciphers (Rabbit, HC-128/256, XSalsa20)
- [x] Asymmetric cryptography (RSA, ECDSA, Ed25519, X25519)
- [x] Key derivation (HKDF, PBKDF2, Scrypt)
- [x] HD wallets (BIP-32, BIP-39)
- [x] Secret sharing (Shamir's)
- [x] Multi-framework support

### Phase 2: Post-Quantum, Unified SDK, Full Portability & Protocol Depth (Completed in v1.2.0–v1.5.0)

**Status:** Completed (v1.5.0)

- [x] ML-KEM (FIPS 203) — Native `.NET 10+` BCL + portable pure-managed `ManagedMLKem` (all 6 TFMs)
- [x] ML-DSA (FIPS 204) — Native `.NET 10+` BCL + portable pure-managed `ManagedMLDsa` (`MLDsaOperations`, `MLDsaKeyHandle`)
- [x] SLH-DSA (FIPS 205) — Native `.NET 10+` BCL + portable pure-managed `ManagedSLHDsa` (all 12 SHA2 & SHAKE variants, all 6 TFMs)
- [x] Hybrid classical/PQC encryption (`Crypto.XWing()`, `Crypto.HybridPqc()`, RFC 9180 `Crypto.Hpke()`, `Crypto.Ecies()`)
- [x] Portable `.NET Standard 2.0/2.1` `ManagedAesGcm` + `NistCurveMath` P-256/P-384 ECDH
- [x] Unified `Crypto.*` root SDK facade, zero-dependency `JwkCodec`, reusable key handles (`EcdsaKeyHandle`, `RsaKeyHandle`, `MLDsaKeyHandle`), and `0 B/op` core hot paths
- [x] All 36/36 `Operations/*` algorithms implemented (zero `[NotImplemented]` gaps)
- [x] RFC 9591 FROST(Ed25519, SHA-512) threshold signatures, BIP32 `xprv`/`xpub`/`CKDpub`, `StreamingAead`, `X448`, and OpenPGP RFC 9580 (SEIPD v2 GCM/EAX/OCB + Sign-and-Encrypt)
- [x] Strict and Compliance policy enforcement (`SecurityLevel.Strict`, `SecurityLevel.Compliance`)

### Phase 3: Enterprise Features (Planned)

**Status:** Planning

- [ ] Enhanced HSM & cloud KMS integration
  - [ ] Azure Key Vault / AWS CloudHSM / Google Cloud KMS adapters (separate packages)
  - [ ] PKCS#11 provider abstraction & integration
- [ ] Certificate management improvements
  - [ ] ACME protocol support
  - [ ] Certificate transparency logging
  - [ ] OCSP stapling
- [ ] Compliance & audit readiness
  - [ ] Independent third-party security audit
  - [ ] FIPS 140-3 deployment guidance & Common Criteria documentation
- [ ] Distributed Key Generation (DKG) for FROST (replacing trusted-dealer assumption where required)

### Phase 4: Advanced Protocols (Future)

**Status:** Research

- [ ] Messaging protocols
  - [ ] MLS (Messaging Layer Security, RFC 9420)
  - [ ] Production-hardened persistent Double Ratchet / X3DH wire profiles
- [ ] Zero-knowledge & privacy-preserving protocols (historical insecure prototypes remain removed)
  - [ ] Reviewed ring signature implementation
  - [ ] Bulletproofs / modern zk-SNARK or zk-STARK research
- [ ] Secure computation
  - [ ] Distributed MPC protocols (current local simulation stubs remain disabled)
  - [ ] Fully homomorphic encryption (FHE) exploration

## Feature Backlog

### High Priority

| Feature | Description | Status |
|---------|-------------|--------|
| Hybrid PQC & HPKE | `XWing()`, `HybridPqc()`, RFC 9180 `Hpke()`, `Ecies()` across all 6 TFMs | Implemented (v1.2.0–v1.5.0) |
| Zero-Allocation Core & Key Handles | `0 B/op` AEAD/Hash/HMAC/Ed25519/Ed448/X25519/Secp256k1 + `EcdsaKeyHandle`/`RsaKeyHandle`/`MLDsaKeyHandle` | Implemented (v1.3.0–v1.5.0) |
| Portable Managed PQC & AEAD | `ManagedMLKem`, `ManagedMLDsa`, `ManagedSLHDsa`, `ManagedAesGcm`, `NistCurveMath` ECDH | Implemented (v1.3.0–v1.5.0) |
| Streaming AEAD, FROST & BIP32 `xpub` | `StreamingAead`, FROST RFC 9591 Ed25519, BIP32 `xprv`/`xpub`/`CKDpub` | Implemented (v1.5.0) |
| OpenPGP RFC 9580 & X448 | SEIPD v2 (GCM/EAX/OCB), integrated Sign-and-Encrypt, `X448` | Implemented (v1.5.0) |
| FROST DKG & Additional Schemes | Distributed key generation (RFC 9591 / Pedersen DKG) and Schnorr/secp256k1 ciphersuites | Design |
| Key Rotation API | Automated key lifecycle and policy-driven rotation | Design |

### Medium Priority

| Feature | Description | Status |
|---------|-------------|--------|
| WebAssembly Support | Browser-based .NET WASM qualification | Research |
| .NET MAUI Qualification | Mobile platform validation (iOS/Android) | Research |
| Performance Profiling | Expanded BenchmarkDotNet regression suite | Planning |
| Key Escrow | Enterprise key recovery workflows | Design |

### Low Priority

| Feature | Description | Status |
|---------|-------------|--------|
| Plugin Architecture | Extensible algorithm / provider registration | Backlog |
| Hardware Wallet Support | Ledger/Trezor integration | Backlog |

## Framework Support Timeline

### Current Support

| Framework | Status | Microsoft End of Support |
|-----------|--------|--------------------------|
| .NET Standard 2.0 | Library target | Indefinite |
| .NET Standard 2.1 | Library target | Indefinite |
| .NET 8.0 LTS | Library & test target | November 2026 |
| .NET 9.0 STS | Library & test target | November 2026 |
| .NET 10.0 LTS | Library & test target | November 2028 |
| .NET 11.0 STS | Library & test target | May 2028 |

### Planned Support

| Framework | Expected | Notes |
|-----------|----------|-------|
| .NET 12.0 LTS | Q4 2027 | Upon release |

## Algorithm Roadmap

### Under Consideration

| Algorithm | Category | Status | Notes |
|-----------|----------|--------|-------|
| AEGIS-128L / AEGIS-256 | AEAD | Research | High-speed AES-NI AEAD |
| Classic McEliece | Post-Quantum KEM | Research | NIST Round 4 alternate |
| Ascon-128 / Ascon-128a | AEAD | Implemented (v1.4.0) | Zero-alloc v1.2 lightweight AEAD |

### Not Planned

| Algorithm | Reason |
|-----------|--------|
| DES / 3DES (new code) | Deprecated, insecure (legacy OpenPGP only, policy-gated) |
| MD5 (new code) | Broken for cryptographic use |
| RC4 | Known vulnerabilities |
| Blowfish | Superseded by modern ciphers |

## Breaking Changes Policy

HeroCrypt follows semantic versioning (`Major.Minor.Patch`):
- Features scheduled for removal are marked `[Obsolete]` for at least one minor release with migration notes.
- Security fixes may intentionally reject previously accepted weak keys, noncanonical encodings, or malformed ciphertext in minor/patch releases; see [Migration Guide](docs/migration-guide.md).

## Documentation Roadmap

| Document | Status | Target |
|----------|--------|--------|
| Unified `Crypto.*` README & Guides | Complete | v1.5.0 |
| Auto-generated API Reference Site | Planning | v1.6.0 |
| Architecture & Threat Diagrams | Planning | v1.6.0 |

## Version History

| Version | Release Date | Major Features |
|---------|--------------|----------------|
| v1.0.0 | 2025 | Initial release, core cryptography |
| v1.1.0 | 2026 | Performance improvements, Double Ratchet, X3DH, release qualification |
| v1.2.0 | 2026 | 6-TFM support (`netstandard2.1`, `net11.0`), `CryptoSignatures`, `CryptoKeyGenerator`, `MLDsaOperations`, `XWing()`, `HybridPqc()`, `SecurityLevel.Strict`/`Compliance` |
| v1.3.0 | 2026 | Unified `Crypto.*` root SDK, portable pure-managed FIPS 202/203/204 (`KeccakCore`, `ManagedMLKem`, `ManagedMLDsa`), zero-dependency JWK codec, `0 B/op` core (`Ed25519`, `Curve25519`, `Blake2b`, `ChaCha20Poly1305`, `CryptoHashing`, `SyncLock`) |
| v1.4.0 | 2026 | All 36/36 `Operations/*` algorithms implemented (BLAKE3, BLAKE2s, SHA-224, SHA-512/256, AES-GCM-SIV, Ascon-128/128a, AES-CBC+HMAC-SHA256, AES-EAX, bcrypt, Ed448, HMAC-SHA1, SLH-DSA SHA2, HPKE, ECIES, OpenPGP ZIP/ZLIB/BZip2 & Twofish/Camellia), reusable key handles (`EcdsaKeyHandle`/`RsaKeyHandle`/`MLDsaKeyHandle`), stack-only `NistCurveMath` |
| v1.5.0 | 2026 | Portable pure-managed FIPS 205 (`ManagedSLHDsa`, all 12 SHA2/SHAKE variants), portable `.NET Standard` `ManagedAesGcm` + `NistCurveMath` P-256/P-384 ECDH, RFC 9591 FROST(Ed25519, SHA-512), BIP32 `xprv`/`xpub`/`CKDpub`, `StreamingAead`, OpenPGP RFC 9580 (SEIPD v2 GCM/EAX/OCB + Sign-and-Encrypt), `X448`, `0 B/op` Ed448 & `Secp256k1Core.TrySign`, reduced-allocation `AesGcmSivCore`/`AesEaxCore`, zero Python / zero `video/` tooling |
| v2.0.0 | Planned | API refinements, .NET 12 LTS support |

## Feedback

- **GitHub Discussions**: [Share ideas](https://github.com/KoalaFacts/HeroCrypt/discussions)
- **GitHub Issues**: [Request features](https://github.com/KoalaFacts/HeroCrypt/issues)
- **Security**: See [SECURITY.md](SECURITY.md) for vulnerability reporting

---

*This roadmap is subject to change based on community feedback, security requirements, and ecosystem developments.*
