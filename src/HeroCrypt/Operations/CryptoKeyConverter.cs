using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ed25519;

namespace HeroCrypt.Operations;

/// <summary>
/// Stateless key format conversion and coordinate extraction helpers for ECDSA and Ed25519 keys.
/// </summary>
/// <remarks>
/// Designed for JOSE/JWK/COSE and SD-JWT workflows that need to convert between ASN.1 DER
/// (<c>SubjectPublicKeyInfo</c> / <c>PrivateKeyInfo</c>) and raw key representations consistently
/// across all target frameworks (<c>netstandard2.0</c>, <c>netstandard2.1</c>, and <c>net8.0+</c>).
/// </remarks>
public static class CryptoKeyConverter
{
    /// <summary>
    /// Strictly parses an RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> public key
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
    /// mismatches the expected curve OID, or encodes a compressed/hybrid/invalid EC point.
    /// </exception>
    public static (byte[] X, byte[] Y) ExtractEcdsaPublicKeyCoordinates(
        ReadOnlySpan<byte> publicKeySpki,
        int expectedCurveSizeBits)
    {
        return Asn1KeyCodec.ExtractEcdsaPublicKeyCoordinates(publicKeySpki, expectedCurveSizeBits);
    }

    /// <summary>
    /// Encodes fixed-length big-endian ECDSA <c>(X, Y)</c> affine coordinates into a canonical
    /// RFC 5280 DER-encoded <c>SubjectPublicKeyInfo</c> using uncompressed point encoding (<c>0x04 || X || Y</c>).
    /// </summary>
    /// <param name="x">The big-endian X coordinate (exact length: 32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="y">The big-endian Y coordinate (exact length: 32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="curveSizeBits">The NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>The canonical RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c>.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="curveSizeBits"/> is not 256, 384, or 521, or when <paramref name="x"/> or
    /// <paramref name="y"/> does not have the exact coordinate length for the specified curve.
    /// </exception>
    public static byte[] EncodeEcdsaSubjectPublicKeyInfo(
        ReadOnlySpan<byte> x,
        ReadOnlySpan<byte> y,
        int curveSizeBits)
    {
        return Asn1KeyCodec.EncodeEcdsaSubjectPublicKeyInfo(x, y, curveSizeBits);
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
}
