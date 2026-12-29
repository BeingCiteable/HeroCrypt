using System.Runtime.CompilerServices;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Ed448;

namespace HeroCrypt.Operations;

/// <summary>
/// Stateless key format conversion and coordinate extraction helpers for ECDSA, Ed25519, and Ed448 keys.
/// </summary>
/// <remarks>
/// Designed for JOSE/JWK/COSE and SD-JWT workflows that need to convert between ASN.1 DER
/// (<c>SubjectPublicKeyInfo</c> / <c>PrivateKeyInfo</c>) and raw key representations consistently
/// across all target frameworks (<c>netstandard2.0</c>, <c>netstandard2.1</c>, and <c>net8.0+</c>).
/// </remarks>
public static class CryptoKeyConverter
{
    /// <summary>
    /// Strictly parses an RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> public key,
    /// mathematically validates that the point lies on the expected NIST prime curve,
    /// and extracts its fixed-length big-endian <c>(X, Y)</c> affine coordinates.
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> bytes.</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>
    /// A tuple containing the fixed-length big-endian <c>X</c> and <c>Y</c> coordinates
    /// (32 bytes each for P-256, 48 bytes each for P-384, or 66 bytes each for P-521).
    /// </returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="expectedCurveSizeBits"/> is not 256, 384, or 521.</exception>
    /// <exception cref="KeyFormatException">
    /// Thrown when the SPKI DER is empty, malformed, contains trailing bytes, specifies explicit curve parameters,
    /// mismatches the expected curve OID, or encodes a compressed/hybrid/off-curve/invalid EC point.
    /// </exception>
    public static (byte[] X, byte[] Y) ExtractEcdsaPublicKeyCoordinates(
        ReadOnlySpan<byte> publicKeySpki,
        int expectedCurveSizeBits)
    {
        return Asn1KeyCodec.ExtractEcdsaPublicKeyCoordinates(publicKeySpki, expectedCurveSizeBits);
    }

    /// <summary>
    /// Strictly parses an RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> public key,
    /// mathematically validates that the point lies on the expected NIST prime curve,
    /// and copies its fixed-length big-endian <c>(X, Y)</c> affine coordinates into caller-provided buffers
    /// with zero heap allocations (0 B/op).
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> bytes.</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="xDestination">The destination buffer for the big-endian X coordinate (at least 32, 48, or 66 bytes).</param>
    /// <param name="yDestination">The destination buffer for the big-endian Y coordinate (at least 32, 48, or 66 bytes).</param>
    /// <param name="coordinateLength">When this method returns, contains the coordinate length in bytes (32, 48, or 66) on success, or 0 if either destination is too small.</param>
    /// <returns><see langword="true"/> if coordinates were written; <see langword="false"/> if either destination buffer is too small.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="expectedCurveSizeBits"/> is not 256, 384, or 521.</exception>
    /// <exception cref="KeyFormatException">
    /// Thrown when the SPKI DER is empty, malformed, contains trailing bytes, specifies explicit curve parameters,
    /// mismatches the expected curve OID, or encodes a compressed/hybrid/off-curve/invalid EC point.
    /// </exception>
    public static bool TryExtractEcdsaPublicKeyCoordinates(
        ReadOnlySpan<byte> publicKeySpki,
        int expectedCurveSizeBits,
        Span<byte> xDestination,
        Span<byte> yDestination,
        out int coordinateLength)
    {
        return Asn1KeyCodec.TryExtractEcdsaPublicKeyCoordinates(
            publicKeySpki,
            expectedCurveSizeBits,
            xDestination,
            yDestination,
            out coordinateLength);
    }

    /// <summary>
    /// Mathematically validates fixed-length big-endian ECDSA <c>(X, Y)</c> affine coordinates on the specified
    /// NIST prime curve and encodes them into a canonical RFC 5280 DER-encoded <c>SubjectPublicKeyInfo</c>
    /// using uncompressed point encoding (<c>0x04 || X || Y</c>).
    /// </summary>
    /// <param name="x">The big-endian X coordinate (exact length: 32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="y">The big-endian Y coordinate (exact length: 32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="curveSizeBits">The NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>The canonical RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c>.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="curveSizeBits"/> is not 256, 384, or 521, or when <paramref name="x"/> or
    /// <paramref name="y"/> does not have the exact coordinate length for the specified curve.
    /// </exception>
    /// <exception cref="KeyFormatException">
    /// Thrown with <see cref="KeyValidationFailureReason.NonCanonicalPoint"/> when <c>(x, y)</c> is <c>(0, 0)</c>,
    /// has a coordinate <c>&gt;= p</c>, or does not satisfy the NIST curve equation <c>y^2 === x^3 - 3x + b (mod p)</c>.
    /// </exception>
    public static byte[] EncodeEcdsaSubjectPublicKeyInfo(
        ReadOnlySpan<byte> x,
        ReadOnlySpan<byte> y,
        int curveSizeBits)
    {
        return Asn1KeyCodec.EncodeEcdsaSubjectPublicKeyInfo(x, y, curveSizeBits);
    }

    /// <summary>
    /// Mathematically validates fixed-length big-endian ECDSA <c>(X, Y)</c> affine coordinates on the specified
    /// NIST prime curve and encodes them into a caller-provided buffer as canonical RFC 5280 DER-encoded
    /// <c>SubjectPublicKeyInfo</c> (<c>0x04 || X || Y</c>) with zero heap allocations (0 B/op).
    /// </summary>
    /// <param name="x">The big-endian X coordinate (exact length: 32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="y">The big-endian Y coordinate (exact length: 32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="curveSizeBits">The NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="destination">The destination buffer (at least 91 bytes for P-256, 120 bytes for P-384, or 158 bytes for P-521).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of SPKI bytes written on success, or 0 if <paramref name="destination"/> is too small.</param>
    /// <returns><see langword="true"/> if the SPKI DER was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="curveSizeBits"/> is not 256, 384, or 521, or when <paramref name="x"/> or
    /// <paramref name="y"/> does not have the exact coordinate length for the specified curve.
    /// </exception>
    /// <exception cref="KeyFormatException">
    /// Thrown with <see cref="KeyValidationFailureReason.NonCanonicalPoint"/> when <c>(x, y)</c> is <c>(0, 0)</c>,
    /// has a coordinate <c>&gt;= p</c>, or does not satisfy the NIST curve equation <c>y^2 === x^3 - 3x + b (mod p)</c>.
    /// </exception>
    public static bool TryEncodeEcdsaSubjectPublicKeyInfo(
        ReadOnlySpan<byte> x,
        ReadOnlySpan<byte> y,
        int curveSizeBits,
        Span<byte> destination,
        out int bytesWritten)
    {
        return Asn1KeyCodec.TryEncodeEcdsaSubjectPublicKeyInfo(x, y, curveSizeBits, destination, out bytesWritten);
    }

    /// <summary>
    /// Derives the 32-byte raw Ed25519 public key from a private key.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key (using only the first 32-byte seed),
    /// or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The derived 32-byte raw Ed25519 public key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    public static byte[] DeriveEd25519PublicKey(ReadOnlySpan<byte> privateKey)
    {
        return Ed25519Core.DerivePublicKeyStateless(privateKey);
    }

    /// <summary>
    /// Exports an Ed25519 private key in canonical 48-byte RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c> format.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key (using only the first 32-byte seed),
    /// or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The canonical 48-byte RFC 8410 DER PKCS#8 private key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    public static byte[] ExportEd25519Pkcs8PrivateKey(ReadOnlySpan<byte> privateKey)
    {
        return Ed25519Core.ExportPkcs8PrivateKey(privateKey);
    }

    /// <summary>
    /// Exports an Ed25519 private key in 64-byte expanded format (<c>seed || publicKey</c>),
    /// always freshly deriving the trailing 32-byte public key from the 32-byte seed.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key (using only the first 32-byte seed),
    /// or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The 64-byte expanded Ed25519 private key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    public static byte[] ExportEd25519ExpandedPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        return Ed25519Core.ExportExpandedPrivateKey(privateKey);
    }

    /// <summary>
    /// Exports an Ed25519 public key in canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c> format.
    /// </summary>
    /// <param name="publicKey">
    /// The Ed25519 public key: a 32-byte raw public key or a canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </param>
    /// <returns>The canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="publicKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">
    /// Thrown when a DER SPKI public key is malformed or contains trailing bytes, or when the 32-byte point encoding is non-canonical.
    /// </exception>
    public static byte[] ExportEd25519SubjectPublicKeyInfo(ReadOnlySpan<byte> publicKey)
    {
        return Ed25519Core.ExportSubjectPublicKeyInfo(publicKey);
    }

    /// <summary>
    /// Derives the 57-byte raw Ed448 public key from a private key.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed448 private key: a 57-byte raw seed, a 114-byte expanded key (using only the first 57-byte seed),
    /// or a canonical 73-byte RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The derived 57-byte raw Ed448 public key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] DeriveEd448PublicKey(ReadOnlySpan<byte> privateKey)
    {
        return Ed448Core.DerivePublicKeyStateless(privateKey);
    }

    /// <summary>
    /// Derives the 57-byte raw Ed448 public key into a caller-provided buffer with zero heap allocations (0 B/op).
    /// </summary>
    /// <param name="privateKey">
    /// The Ed448 private key: a 57-byte raw seed, a 114-byte expanded key (using only the first 57-byte seed),
    /// or a canonical 73-byte RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <param name="destination">The destination buffer (must be at least 57 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains 57 on success or 0 if <paramref name="destination"/> is too small.</param>
    /// <returns><see langword="true"/> if the 57-byte public key was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDeriveEd448PublicKey(
        ReadOnlySpan<byte> privateKey,
        Span<byte> destination,
        out int bytesWritten)
    {
        if (!Ed448Core.TryDerivePublicKey(privateKey, destination))
        {
            bytesWritten = 0;
            return false;
        }

        bytesWritten = Ed448Core.PUBLIC_KEY_SIZE;
        return true;
    }

    /// <summary>
    /// Exports an Ed448 private key in canonical 73-byte RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c> format.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed448 private key: a 57-byte raw seed, a 114-byte expanded key (using only the first 57-byte seed),
    /// or a canonical 73-byte RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The canonical 73-byte RFC 8410 DER PKCS#8 private key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ExportEd448Pkcs8PrivateKey(ReadOnlySpan<byte> privateKey)
    {
        return Ed448Core.ExportPkcs8PrivateKey(privateKey);
    }

    /// <summary>
    /// Exports an Ed448 private key in 114-byte expanded format (<c>seed || publicKey</c>),
    /// always freshly deriving the trailing 57-byte public key from the 57-byte seed.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed448 private key: a 57-byte raw seed, a 114-byte expanded key (using only the first 57-byte seed),
    /// or a canonical 73-byte RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The 114-byte expanded Ed448 private key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ExportEd448ExpandedPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        return Ed448Core.ExportExpandedPrivateKey(privateKey);
    }

    /// <summary>
    /// Exports an Ed448 public key in canonical 69-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c> format.
    /// </summary>
    /// <param name="publicKey">
    /// The Ed448 public key: a 57-byte raw public key or a canonical 69-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </param>
    /// <returns>The canonical 69-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="publicKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">
    /// Thrown when a DER SPKI public key is malformed or contains trailing bytes, or when the 57-byte point encoding is non-canonical.
    /// </exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ExportEd448SubjectPublicKeyInfo(ReadOnlySpan<byte> publicKey)
    {
        return Ed448Core.ExportSubjectPublicKeyInfo(publicKey);
    }
}
