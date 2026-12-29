using System.Runtime.CompilerServices;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.AesSiv;
using HeroCrypt.Primitives.Argon2;
using HeroCrypt.Primitives.Blake2b;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Ecdsa;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.Pbkdf2;
using HeroCrypt.Primitives.Rsa;
using HeroCrypt.Primitives.Scrypt;
using HeroCrypt.Primitives.Secp256k1;
using HeroCrypt.Primitives.SlhDsa;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Primitives.XEdDsa;
#if NET10_0_OR_GREATER
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;
#endif
#if !NETSTANDARD2_0
using HeroCrypt.Protocols.HdWallet;
#endif
using HeroCrypt.Protocols.MessageExchange;
#if !NETSTANDARD2_0
using HeroCrypt.Protocols.SecretSharing;
#endif
using HeroCrypt.Security;

namespace HeroCrypt;

/// <summary>
/// Unified single-root entry point for HeroCrypt cryptographic operations.
/// </summary>
/// <remarks>
/// <para>
/// With a single <c>using HeroCrypt;</c> directive, <see cref="Crypto"/> provides direct access to:
/// </para>
/// <list type="bullet">
///   <item>
///     <term>Zero-allocation <see cref="Span{T}"/> hot paths</term>
///     <description>
///       Lock-free <c>Try*</c> AEAD (<see cref="TryEncryptAesGcm"/>, <see cref="TryEncryptChaCha20Poly1305"/>,
///       <see cref="TryEncryptXChaCha20Poly1305"/>), hashing (<see cref="TryHashSha256"/>, <see cref="TryHashSha3_256"/>,
///       <see cref="TryShake256(ReadOnlySpan{byte}, Span{byte}, out int, SecurityPolicyOptions?)"/>,
///       <see cref="TryHashBlake2b"/>), MACs (<see cref="TryComputeHmacSha256"/>), and signatures
///       (<see cref="TrySignEd25519"/>, <see cref="VerifyEd25519"/>).
///     </description>
///   </item>
///   <item>
///     <term>Stateless key generation, conversion &amp; JWK codecs</term>
///     <description>
///       Generate HMAC, RSA, ECDSA, Ed25519, and ML-DSA keys, convert DER/raw encodings, and
///       export/import RFC 7517/7518/7638/8037/9864 JWKs.
///     </description>
///   </item>
///   <item>
///     <term>Fluent builders &amp; protocols</term>
///     <description>
///       Algorithm-agnostic builders (<see cref="Encrypt"/>, <see cref="Decrypt"/>, <see cref="Hash"/>,
///       <see cref="Sign"/>, <see cref="Verify"/>, <see cref="DeriveKey"/>), primitive builders
///       (<see cref="AesGcm"/>, <see cref="ChaCha20Poly1305"/>, <see cref="Argon2"/>, <see cref="Hkdf"/>,
///       <see cref="Blake2b"/>, <see cref="Ed25519"/>), and hybrid/post-quantum protocols
///       (<see cref="XWing"/>, <see cref="HybridPqc"/>).
///     </description>
///   </item>
///   <item>
///     <term>Secure memory &amp; randomness</term>
///     <description>
///       Pooled auto-clearing buffers (<see cref="RentMemory"/>, <see cref="RentSpan"/>), secure wiping
///       (<see cref="ClearMemory(Span{byte})"/>), constant-time comparison (<see cref="ConstantTimeEquals"/>),
///       and CSPRNG helpers (<see cref="FillRandom"/>, <see cref="RandomBytes"/>).
///     </description>
///   </item>
/// </list>
/// <para>
/// Every hot-path wrapper is marked <see cref="MethodImplOptions.AggressiveInlining"/> and forwards directly
/// with zero additional heap allocation overhead. Existing <see cref="HeroCryptBuilder"/> and
/// <c>HeroCrypt.Operations.*</c> entry points remain 100% supported.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// using HeroCrypt;
///
/// // 1. Zero-allocation AEAD &amp; hashing one-liners
/// Span&lt;byte&gt; key = stackalloc byte[32];
/// Span&lt;byte&gt; nonce = stackalloc byte[12];
/// Crypto.FillRandom(key);
/// Crypto.FillRandom(nonce);
///
/// ReadOnlySpan&lt;byte&gt; plaintext = "Hello, HeroCrypt!"u8;
/// Span&lt;byte&gt; ciphertext = stackalloc byte[plaintext.Length];
/// Span&lt;byte&gt; tag = stackalloc byte[16];
/// Crypto.TryEncryptChaCha20Poly1305(ciphertext, tag, plaintext, key, nonce);
///
/// Span&lt;byte&gt; digest = stackalloc byte[32];
/// Crypto.TryHashSha256(plaintext, digest, out _);
///
/// // 2. Fluent builder ergonomics
/// using var kdf = Crypto.Argon2()
///     .WithPassword("my-secret-password")
///     .WithRandomSalt()
///     .WithInteractivePreset();
/// byte[] derivedKey = kdf.DeriveKey();
/// </code>
/// </example>
public static partial class Crypto
{
    // ═══════════════════════════════════════════════════════════════════════════
    // Operation Builders
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Starts building an encryption operation with algorithm selection.
    /// </summary>
    /// <returns>An <see cref="EncryptionBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static EncryptionBuilder Encrypt() => HeroCryptBuilder.Encrypt();

    /// <summary>
    /// Starts building a decryption operation with algorithm selection.
    /// </summary>
    /// <returns>A <see cref="DecryptionBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static DecryptionBuilder Decrypt() => HeroCryptBuilder.Decrypt();

    /// <summary>
    /// Starts building a hash operation with algorithm selection.
    /// </summary>
    /// <returns>A <see cref="HashBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HashBuilder Hash() => HeroCryptBuilder.Hash();

    /// <summary>
    /// Starts building a signature operation with algorithm selection.
    /// </summary>
    /// <returns>A <see cref="SignatureBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static SignatureBuilder Sign() => HeroCryptBuilder.Sign();

    /// <summary>
    /// Starts building a signature verification operation with algorithm selection.
    /// </summary>
    /// <returns>A <see cref="VerificationBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static VerificationBuilder Verify() => HeroCryptBuilder.Verify();

    /// <summary>
    /// Starts building a key derivation operation with algorithm selection.
    /// </summary>
    /// <returns>A <see cref="KeyDerivationBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static KeyDerivationBuilder DeriveKey() => HeroCryptBuilder.DeriveKey();

    // ═══════════════════════════════════════════════════════════════════════════
    // Hybrid Post-Quantum Builders
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Creates an X-Wing hybrid post-quantum KEM builder combining X25519 and ML-KEM-768
    /// per IETF <c>draft-connolly-cfrg-xwing-kem</c>.
    /// </summary>
    /// <param name="policy">Optional security policy options. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>An <see cref="XWingBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XWingBuilder XWing(SecurityPolicyOptions? policy = null) => HeroCryptBuilder.XWing(policy);

    /// <summary>
    /// Starts building a hybrid classical + post-quantum authenticated encryption operation
    /// using X-Wing (X25519 + ML-KEM-768) paired with an AEAD cipher.
    /// </summary>
    /// <returns>A <see cref="HybridPqcEncryptionBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HybridPqcEncryptionBuilder HybridPqc() => HeroCryptBuilder.HybridPqc();

    // ═══════════════════════════════════════════════════════════════════════════
    // Primitive Builders
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Creates an AES-GCM AEAD cipher builder.
    /// </summary>
    /// <returns>An <see cref="AesGcmBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static AesGcmBuilder AesGcm() => HeroCryptBuilder.AesGcm();

    /// <summary>
    /// Creates an AES-SIV nonce-misuse-resistant AEAD cipher builder.
    /// </summary>
    /// <returns>An <see cref="AesSivBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static AesSivBuilder AesSiv() => HeroCryptBuilder.AesSiv();

    /// <summary>
    /// Creates a ChaCha20-Poly1305 AEAD cipher builder.
    /// </summary>
    /// <returns>A <see cref="ChaCha20Poly1305Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ChaCha20Poly1305Builder ChaCha20Poly1305() => HeroCryptBuilder.ChaCha20Poly1305();

    /// <summary>
    /// Creates an XChaCha20-Poly1305 AEAD cipher builder.
    /// </summary>
    /// <returns>An <see cref="XChaCha20Poly1305Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XChaCha20Poly1305Builder XChaCha20Poly1305() => HeroCryptBuilder.XChaCha20Poly1305();

    /// <summary>
    /// Creates an Ed25519 signature builder.
    /// </summary>
    /// <returns>An <see cref="Ed25519Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Ed25519Builder Ed25519() => HeroCryptBuilder.Ed25519();

    /// <summary>
    /// Creates an XEdDSA signature builder.
    /// </summary>
    /// <returns>An <see cref="XEdDsaBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static XEdDsaBuilder XEdDsa() => HeroCryptBuilder.XEdDsa();

    /// <summary>
    /// Creates an ECDSA builder for NIST curves (P-256, P-384, P-521).
    /// </summary>
    /// <returns>An <see cref="EcdsaBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static EcdsaBuilder Ecdsa() => HeroCryptBuilder.Ecdsa();

    /// <summary>
    /// Creates a Secp256k1 builder.
    /// </summary>
    /// <returns>A <see cref="Secp256k1Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Secp256k1Builder Secp256k1() => HeroCryptBuilder.Secp256k1();

    /// <summary>
    /// Creates a Curve25519 (X25519) Diffie-Hellman key exchange builder.
    /// </summary>
    /// <returns>A <see cref="Curve25519Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Curve25519Builder Curve25519() => HeroCryptBuilder.Curve25519();

    /// <summary>
    /// Creates an RSA asymmetric encryption and signature builder.
    /// </summary>
    /// <returns>An <see cref="RsaBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static RsaBuilder Rsa() => HeroCryptBuilder.Rsa();

    /// <summary>
    /// Creates an Argon2 password hashing and key derivation builder.
    /// </summary>
    /// <returns>An <see cref="Argon2Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Argon2Builder Argon2() => HeroCryptBuilder.Argon2();

    /// <summary>
    /// Creates an HKDF (RFC 5869) key derivation builder.
    /// </summary>
    /// <returns>An <see cref="HkdfBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HkdfBuilder Hkdf() => HeroCryptBuilder.Hkdf();

    /// <summary>
    /// Creates a PBKDF2 (RFC 8018) key derivation builder.
    /// </summary>
    /// <returns>A <see cref="Pbkdf2Builder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Pbkdf2Builder Pbkdf2() => HeroCryptBuilder.Pbkdf2();

    /// <summary>
    /// Creates a Scrypt memory-hard key derivation builder.
    /// </summary>
    /// <returns>A <see cref="ScryptBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ScryptBuilder Scrypt() => HeroCryptBuilder.Scrypt();

    /// <summary>
    /// Creates a BLAKE2b (RFC 7693) hash and MAC builder.
    /// </summary>
    /// <returns>A <see cref="Blake2bBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Blake2bBuilder Blake2b() => HeroCryptBuilder.Blake2b();

    // ═══════════════════════════════════════════════════════════════════════════
    // Protocol Builders
    // ═══════════════════════════════════════════════════════════════════════════

#if !NETSTANDARD
    /// <summary>
    /// Starts building a hybrid encryption operation (RSA + AEAD).
    /// </summary>
    /// <returns>A <see cref="HybridEncryptionBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HybridEncryptionBuilder HybridEncryption() => HeroCryptBuilder.HybridEncryption();
#endif

#if !NETSTANDARD2_0
    /// <summary>
    /// Starts building an HD wallet operation for BIP32/BIP39 key derivation.
    /// </summary>
    /// <returns>An <see cref="HdWalletBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static HdWalletBuilder HdWallet() => HeroCryptBuilder.HdWallet();

    /// <summary>
    /// Starts building a Shamir's Secret Sharing operation.
    /// </summary>
    /// <returns>A <see cref="SecretSharingBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static SecretSharingBuilder SecretSharing() => HeroCryptBuilder.SecretSharing();
#endif

    // ═══════════════════════════════════════════════════════════════════════════
    // Post-Quantum Builders (.NET 10+)
    // ═══════════════════════════════════════════════════════════════════════════

#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006 // Post-quantum cryptography types are experimental
    /// <summary>
    /// Creates an ML-KEM (FIPS 203) post-quantum key encapsulation builder.
    /// </summary>
    /// <returns>An <see cref="MLKemBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static MLKemBuilder MLKem() => HeroCryptBuilder.MLKem();

    /// <summary>
    /// Creates an ML-DSA (FIPS 204) post-quantum digital signature builder.
    /// </summary>
    /// <returns>An <see cref="MLDsaBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static MLDsaBuilder MLDsa() => HeroCryptBuilder.MLDsa();
#pragma warning restore SYSLIB5006
#endif

    /// <summary>
    /// Creates an SLH-DSA (FIPS 205) stateless hash-based post-quantum signature builder.
    /// </summary>
    /// <returns>An <see cref="SlhDsaBuilder"/> instance.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static SlhDsaBuilder SlhDsa() => HeroCryptBuilder.SlhDsa();
}
