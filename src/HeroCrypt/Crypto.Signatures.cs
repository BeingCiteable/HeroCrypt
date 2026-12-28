using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Operations;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    // ═══════════════════════════════════════════════════════════════════════════
    // HMAC (HS256 / HS384 / HS512)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Computes an HMAC-SHA256 authentication tag (JOSE HS256).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <returns>The 32-byte HMAC-SHA256 tag.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ComputeHmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        => CryptoSignatures.ComputeHmacSha256(key, data);

    /// <summary>
    /// Computes an HMAC-SHA384 authentication tag (JOSE HS384).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <returns>The 48-byte HMAC-SHA384 tag.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ComputeHmacSha384(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        => CryptoSignatures.ComputeHmacSha384(key, data);

    /// <summary>
    /// Computes an HMAC-SHA512 authentication tag (JOSE HS512).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <returns>The 64-byte HMAC-SHA512 tag.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ComputeHmacSha512(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
        => CryptoSignatures.ComputeHmacSha512(key, data);

    /// <summary>
    /// Computes an HMAC-SHA256 authentication tag into a caller-provided buffer (JOSE HS256).
    /// Zero-allocation on .NET 8+.
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <param name="destination">The destination buffer (must be at least 32 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of bytes written (32 on success, 0 on failure).</param>
    /// <returns><see langword="true"/> if the tag was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryComputeHmacSha256(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TryComputeHmacSha256(key, data, destination, out bytesWritten);

    /// <summary>
    /// Computes an HMAC-SHA384 authentication tag into a caller-provided buffer (JOSE HS384).
    /// Zero-allocation on .NET 8+.
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <param name="destination">The destination buffer (must be at least 48 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of bytes written (48 on success, 0 on failure).</param>
    /// <returns><see langword="true"/> if the tag was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryComputeHmacSha384(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TryComputeHmacSha384(key, data, destination, out bytesWritten);

    /// <summary>
    /// Computes an HMAC-SHA512 authentication tag into a caller-provided buffer (JOSE HS512).
    /// Zero-allocation on .NET 8+.
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <param name="destination">The destination buffer (must be at least 64 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of bytes written (64 on success, 0 on failure).</param>
    /// <returns><see langword="true"/> if the tag was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryComputeHmacSha512(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TryComputeHmacSha512(key, data, destination, out bytesWritten);

    /// <summary>
    /// Verifies an HMAC-SHA256 authentication tag in constant time (JOSE HS256).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes that were authenticated.</param>
    /// <param name="expectedMac">The expected MAC tag bytes.</param>
    /// <returns><see langword="true"/> if the MAC is valid; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyHmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
        => CryptoSignatures.VerifyHmacSha256(key, data, expectedMac);

    /// <summary>
    /// Verifies an HMAC-SHA384 authentication tag in constant time (JOSE HS384).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes that were authenticated.</param>
    /// <param name="expectedMac">The expected MAC tag bytes.</param>
    /// <returns><see langword="true"/> if the MAC is valid; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyHmacSha384(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
        => CryptoSignatures.VerifyHmacSha384(key, data, expectedMac);

    /// <summary>
    /// Verifies an HMAC-SHA512 authentication tag in constant time (JOSE HS512).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes that were authenticated.</param>
    /// <param name="expectedMac">The expected MAC tag bytes.</param>
    /// <returns><see langword="true"/> if the MAC is valid; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyHmacSha512(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
        => CryptoSignatures.VerifyHmacSha512(key, data, expectedMac);

    // ═══════════════════════════════════════════════════════════════════════════
    // Ed25519 (JOSE EdDSA)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Signs data using an Ed25519 private key (JOSE EdDSA).
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key, or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <param name="data">The message bytes to sign.</param>
    /// <returns>The 64-byte Ed25519 signature.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] SignEd25519(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
        => CryptoSignatures.SignEd25519(privateKey, data);

    /// <summary>
    /// Signs data using an Ed25519 private key into a caller-provided buffer with zero heap allocations (JOSE EdDSA).
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key, or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <param name="message">The message bytes to sign.</param>
    /// <param name="destination">The destination buffer (must be at least 64 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains 64 on success or 0 if <paramref name="destination"/> is too small.</param>
    /// <returns><see langword="true"/> if the 64-byte signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignEd25519(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> message,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TrySignEd25519(privateKey, message, destination, out bytesWritten);

    /// <summary>
    /// Verifies an Ed25519 signature (JOSE EdDSA).
    /// </summary>
    /// <param name="publicKey">
    /// The Ed25519 public key: a 32-byte raw public key or a canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The 64-byte Ed25519 signature.</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or has an incorrect length.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyEd25519(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        => CryptoSignatures.VerifyEd25519(publicKey, data, signature);

    // ═══════════════════════════════════════════════════════════════════════════
    // Ed448 (RFC 8032 §5.2 EdDSA)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Signs data using an Ed448 private key (RFC 8032 §5.2).
    /// </summary>
    /// <param name="privateKey">
    /// The Ed448 private key: a 57-byte raw seed, a 114-byte expanded key, or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional RFC 8032 domain separation context (0–255 bytes).</param>
    /// <returns>The 114-byte Ed448 signature.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] SignEd448(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
        => CryptoSignatures.SignEd448(privateKey, data, context);

    /// <summary>
    /// Signs data using an Ed448 private key into a caller-provided buffer with zero heap allocations (RFC 8032 §5.2).
    /// </summary>
    /// <param name="privateKey">
    /// The Ed448 private key: a 57-byte raw seed, a 114-byte expanded key, or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <param name="message">The message bytes to sign.</param>
    /// <param name="destination">The destination buffer (must be at least 114 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains 114 on success or 0 if <paramref name="destination"/> is too small.</param>
    /// <param name="context">Optional RFC 8032 domain separation context (0–255 bytes).</param>
    /// <returns><see langword="true"/> if the 114-byte signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignEd448(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> message,
        Span<byte> destination,
        out int bytesWritten,
        ReadOnlySpan<byte> context = default)
        => CryptoSignatures.TrySignEd448(privateKey, message, destination, out bytesWritten, context);

    /// <summary>
    /// Verifies an Ed448 signature (RFC 8032 §5.2).
    /// </summary>
    /// <param name="publicKey">
    /// The Ed448 public key: a 57-byte raw public key or a canonical 69-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The 114-byte Ed448 signature.</param>
    /// <param name="context">Optional RFC 8032 domain separation context (0–255 bytes).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or has an incorrect length.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyEd448(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default)
        => CryptoSignatures.VerifyEd448(publicKey, data, signature, context);

    // ═══════════════════════════════════════════════════════════════════════════
    // ECDSA (ES256 / ES384 / ES512)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Signs data using an ECDSA PKCS#8 or SEC1 DER private key and produces an IEEE P1363 (r || s) signature
    /// using the canonical JOSE hash for the curve (ES256/ES384/ES512).
    /// </summary>
    /// <param name="privateKeyDer">The DER-encoded PKCS#8 or SEC1 ECDSA private key.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>The fixed-length IEEE P1363 signature (64, 96, or 132 bytes).</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] SignEcdsa(ReadOnlySpan<byte> privateKeyDer, ReadOnlySpan<byte> data, int curveSizeBits)
        => CryptoSignatures.SignEcdsa(privateKeyDer, data, curveSizeBits);

    /// <summary>
    /// Signs data using an ECDSA PKCS#8 or SEC1 DER private key and produces an IEEE P1363 (r || s) signature.
    /// </summary>
    /// <param name="privateKeyDer">The DER-encoded PKCS#8 or SEC1 ECDSA private key.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <returns>The fixed-length IEEE P1363 signature (64, 96, or 132 bytes).</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] SignEcdsa(
        ReadOnlySpan<byte> privateKeyDer,
        ReadOnlySpan<byte> data,
        int curveSizeBits,
        HashAlgorithmName hashAlgorithm)
        => CryptoSignatures.SignEcdsa(privateKeyDer, data, curveSizeBits, hashAlgorithm);

    /// <summary>
    /// Signs data using an ECDSA PKCS#8 or SEC1 DER private key into a caller-provided buffer in IEEE P1363 (r || s) format.
    /// </summary>
    /// <param name="privateKey">The DER-encoded PKCS#8 or SEC1 ECDSA private key.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="destination">The destination buffer (at least 64, 96, or 132 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignEcdsa(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> data,
        int curveSizeBits,
        HashAlgorithmName hashAlgorithm,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TrySignEcdsa(privateKey, data, curveSizeBits, hashAlgorithm, destination, out bytesWritten);

    /// <summary>
    /// Signs data using a pre-imported <see cref="ECDsa"/> key instance into a caller-provided buffer in IEEE P1363 (r || s) format
    /// using the canonical JOSE hash for the curve (ES256/ES384/ES512).
    /// </summary>
    /// <param name="key">The pre-imported <see cref="ECDsa"/> private key instance.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="destination">The destination buffer (at least 64, 96, or 132 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignEcdsa(
        ECDsa key,
        ReadOnlySpan<byte> data,
        int curveSizeBits,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TrySignEcdsa(key, data, curveSizeBits, destination, out bytesWritten);

    /// <summary>
    /// Signs data using a pre-imported <see cref="ECDsa"/> key instance into a caller-provided buffer in IEEE P1363 (r || s) format.
    /// </summary>
    /// <param name="key">The pre-imported <see cref="ECDsa"/> private key instance.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="destination">The destination buffer (at least 64, 96, or 132 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignEcdsa(
        ECDsa key,
        ReadOnlySpan<byte> data,
        int curveSizeBits,
        HashAlgorithmName hashAlgorithm,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TrySignEcdsa(key, data, curveSizeBits, hashAlgorithm, destination, out bytesWritten);

    /// <summary>
    /// Verifies an IEEE P1363 ECDSA signature using an ECDSA SubjectPublicKeyInfo DER public key
    /// and the canonical JOSE hash for the curve (ES256/ES384/ES512).
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded SubjectPublicKeyInfo ECDSA public key.</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 (r || s) signature bytes (64, 96, or 132 bytes).</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or does not match.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyEcdsa(
        ReadOnlySpan<byte> publicKeySpki,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        int curveSizeBits)
        => CryptoSignatures.VerifyEcdsa(publicKeySpki, data, signature, curveSizeBits);

    /// <summary>
    /// Verifies an IEEE P1363 ECDSA signature using an ECDSA SubjectPublicKeyInfo DER public key.
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded SubjectPublicKeyInfo ECDSA public key.</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 (r || s) signature bytes (64, 96, or 132 bytes).</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or does not match.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyEcdsa(
        ReadOnlySpan<byte> publicKeySpki,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        int curveSizeBits,
        HashAlgorithmName hashAlgorithm)
        => CryptoSignatures.VerifyEcdsa(publicKeySpki, data, signature, curveSizeBits, hashAlgorithm);

    /// <summary>
    /// Verifies an IEEE P1363 ECDSA signature using a pre-imported <see cref="ECDsa"/> key instance
    /// and the canonical JOSE hash for the curve (ES256/ES384/ES512).
    /// </summary>
    /// <param name="key">The pre-imported <see cref="ECDsa"/> public or private key instance.</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 (r || s) signature bytes (64, 96, or 132 bytes).</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or does not match.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyEcdsa(
        ECDsa key,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        int curveSizeBits)
        => CryptoSignatures.VerifyEcdsa(key, data, signature, curveSizeBits);

    /// <summary>
    /// Verifies an IEEE P1363 ECDSA signature using a pre-imported <see cref="ECDsa"/> key instance.
    /// </summary>
    /// <param name="key">The pre-imported <see cref="ECDsa"/> public or private key instance.</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 (r || s) signature bytes (64, 96, or 132 bytes).</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature is invalid or does not match.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyEcdsa(
        ECDsa key,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        int curveSizeBits,
        HashAlgorithmName hashAlgorithm)
        => CryptoSignatures.VerifyEcdsa(key, data, signature, curveSizeBits, hashAlgorithm);

    // ═══════════════════════════════════════════════════════════════════════════
    // RSA (RS256/384/512 & PS256/384/512)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Signs data using an RSA PKCS#8 DER private key (JOSE RS256/384/512 and PS256/384/512).
    /// </summary>
    /// <param name="privateKeyPkcs8">The RFC 5208 DER-encoded PKCS#8 RSA private key (minimum 2048 bits).</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <returns>The RSA signature bytes.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] SignRsa(
        ReadOnlySpan<byte> privateKeyPkcs8,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
        => CryptoSignatures.SignRsa(privateKeyPkcs8, data, hashAlgorithm, padding);

    /// <summary>
    /// Signs data using an RSA PKCS#8 DER private key into a caller-provided buffer (JOSE RS256/384/512 and PS256/384/512).
    /// </summary>
    /// <param name="privateKeyPkcs8">The RFC 5208 DER-encoded PKCS#8 RSA private key (minimum 2048 bits).</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <param name="destination">The destination buffer for the signature bytes.</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignRsa(
        ReadOnlySpan<byte> privateKeyPkcs8,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TrySignRsa(privateKeyPkcs8, data, hashAlgorithm, padding, destination, out bytesWritten);

    /// <summary>
    /// Signs data using a pre-imported <see cref="RSA"/> key instance into a caller-provided buffer
    /// (JOSE RS256/384/512 and PS256/384/512), enforcing the 2048-bit minimum key size contract.
    /// </summary>
    /// <param name="key">The pre-imported <see cref="RSA"/> private key instance (minimum 2048 bits).</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <param name="destination">The destination buffer for the signature bytes.</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignRsa(
        RSA key,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding,
        Span<byte> destination,
        out int bytesWritten)
        => CryptoSignatures.TrySignRsa(key, data, hashAlgorithm, padding, destination, out bytesWritten);

    /// <summary>
    /// Verifies an RSA signature using an RSA SubjectPublicKeyInfo DER public key (JOSE RS256/384/512 and PS256/384/512).
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded SubjectPublicKeyInfo RSA public key (minimum 2048 bits).</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The RSA signature bytes to verify.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature does not match.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyRsa(
        ReadOnlySpan<byte> publicKeySpki,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
        => CryptoSignatures.VerifyRsa(publicKeySpki, data, signature, hashAlgorithm, padding);

    /// <summary>
    /// Verifies an RSA signature using a pre-imported <see cref="RSA"/> key instance
    /// (JOSE RS256/384/512 and PS256/384/512), enforcing the 2048-bit minimum key size contract.
    /// </summary>
    /// <param name="key">The pre-imported <see cref="RSA"/> public or private key instance (minimum 2048 bits).</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The RSA signature bytes to verify.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the signature does not match.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyRsa(
        RSA key,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
        => CryptoSignatures.VerifyRsa(key, data, signature, hashAlgorithm, padding);

    // ═══════════════════════════════════════════════════════════════════════════
    // ML-DSA (FIPS 204 Post-Quantum Digital Signatures)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Returns <see langword="true"/> if ML-DSA is supported on the current runtime and operating system.
    /// </summary>
    /// <returns><see langword="true"/> across all target frameworks and operating systems.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsMlDsaSupported() => MLDsaOperations.IsSupported();

    /// <summary>
    /// Signs <paramref name="data"/> using a binary ML-DSA private key (PKCS#8 DER, or raw seed / raw private key when <paramref name="expectedLevel"/> is specified).
    /// </summary>
    /// <param name="privateKey">PKCS#8 DER private key, or raw 32-byte seed / raw ML-DSA private key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns>The ML-DSA signature bytes.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] SignMlDsa(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
        => MLDsaOperations.Sign(privateKey, data, context, expectedLevel);

    /// <summary>
    /// Attempts to sign <paramref name="data"/> directly into <paramref name="destination"/> using a binary ML-DSA private key.
    /// </summary>
    /// <param name="privateKey">PKCS#8 DER private key, or raw 32-byte seed / raw ML-DSA private key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="destination">The buffer to receive the signature.</param>
    /// <param name="bytesWritten">The number of signature bytes written on success.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TrySignMlDsa(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
        => MLDsaOperations.TrySign(privateKey, data, destination, out bytesWritten, context, expectedLevel);

    /// <summary>
    /// Verifies an ML-DSA signature using a binary public key (SPKI DER, or raw FIPS 204 public key when <paramref name="expectedLevel"/> is specified).
    /// </summary>
    /// <param name="publicKey">SubjectPublicKeyInfo DER public key, or raw ML-DSA public key when <paramref name="expectedLevel"/> is supplied.</param>
    /// <param name="data">The signed message bytes.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="context">Optional FIPS 204 domain separation context (max 255 bytes).</param>
    /// <param name="expectedLevel">Optional required ML-DSA parameter set. Enforced when provided.</param>
    /// <returns><see langword="true"/> if the signature is valid; <see langword="false"/> if the key is valid and the signature is invalid or wrong length.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool VerifyMlDsa(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default,
        MLDsaSecurityLevel? expectedLevel = null)
        => MLDsaOperations.Verify(publicKey, data, signature, context, expectedLevel);
}
