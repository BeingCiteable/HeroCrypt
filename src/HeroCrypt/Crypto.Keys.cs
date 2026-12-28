using System.Runtime.CompilerServices;
using HeroCrypt.Operations;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    // ═══════════════════════════════════════════════════════════════════════════
    // Key Generation
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Generates a cryptographically random HMAC secret key.
    /// </summary>
    /// <param name="bits">The key length in bits (must be at least 256 and a multiple of 8).</param>
    /// <returns>A newly generated random key byte array.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] GenerateHmacKey(int bits = 256)
        => CryptoKeyGenerator.GenerateHmacKey(bits);

    /// <summary>
    /// Generates an RSA key pair encoded as RFC 5208 DER PKCS#8 private key and RFC 5280 DER SPKI public key.
    /// </summary>
    /// <param name="keySizeBits">The RSA modulus size in bits (default: 2048; minimum: 2048).</param>
    /// <returns>A tuple containing the DER-encoded PKCS#8 private key and SPKI public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey) GenerateRsaKeyPair(int keySizeBits = 2048)
        => CryptoKeyGenerator.GenerateRsaKeyPair(keySizeBits);

    /// <summary>
    /// Generates a NIST ECDSA key pair encoded as RFC 5208 DER PKCS#8 private key and RFC 5280 DER SPKI public key.
    /// </summary>
    /// <param name="curveSizeBits">The NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>A tuple containing the DER-encoded PKCS#8 private key and SPKI public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey) GenerateEcdsaKeyPair(int curveSizeBits)
        => CryptoKeyGenerator.GenerateEcdsaKeyPair(curveSizeBits);

    /// <summary>
    /// Generates an RFC 8032 Ed25519 key pair.
    /// </summary>
    /// <returns>A tuple containing the 32-byte private key seed and the 32-byte public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static (byte[] PrivateKeySeed, byte[] PublicKey) GenerateEd25519KeyPair()
        => CryptoKeyGenerator.GenerateEd25519KeyPair();

    /// <summary>
    /// Generates an RFC 8032 Ed448 key pair.
    /// </summary>
    /// <returns>A tuple containing the 57-byte private key seed and the 57-byte public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static (byte[] PrivateKeySeed, byte[] PublicKey) GenerateEd448KeyPair()
        => CryptoKeyGenerator.GenerateEd448KeyPair();

    /// <summary>
    /// Generates a new binary ML-DSA key pair returning PKCS#8 DER, SPKI DER, raw public key, and 32-byte private seed.
    /// </summary>
    /// <param name="level">The FIPS 204 parameter set (default: <see cref="MLDsaSecurityLevel.MLDsa65"/>).</param>
    /// <returns>A disposable <see cref="MLDsaBinaryKeyPair"/> whose <see cref="MLDsaBinaryKeyPair.Dispose"/> clears private material.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static MLDsaBinaryKeyPair GenerateMlDsaKeyPair(MLDsaSecurityLevel level = MLDsaSecurityLevel.MLDsa65)
        => MLDsaOperations.GenerateKeyPair(level);

    // ═══════════════════════════════════════════════════════════════════════════
    // Key Conversion & Coordinate Extraction
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Strictly parses an RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> public key
    /// and extracts its fixed-length big-endian <c>(X, Y)</c> affine coordinates.
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c> bytes.</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>A tuple containing the fixed-length big-endian <c>X</c> and <c>Y</c> coordinates.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static (byte[] X, byte[] Y) ExtractEcdsaPublicKeyCoordinates(
        ReadOnlySpan<byte> publicKeySpki,
        int expectedCurveSizeBits)
        => CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(publicKeySpki, expectedCurveSizeBits);

    /// <summary>
    /// Encodes fixed-length big-endian ECDSA <c>(X, Y)</c> affine coordinates into a canonical
    /// RFC 5280 DER-encoded <c>SubjectPublicKeyInfo</c> using uncompressed point encoding (<c>0x04 || X || Y</c>).
    /// </summary>
    /// <param name="x">The big-endian X coordinate (32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="y">The big-endian Y coordinate (32 bytes for P-256, 48 bytes for P-384, or 66 bytes for P-521).</param>
    /// <param name="curveSizeBits">The NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>The canonical RFC 5280 DER-encoded ECDSA <c>SubjectPublicKeyInfo</c>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] EncodeEcdsaSubjectPublicKeyInfo(
        ReadOnlySpan<byte> x,
        ReadOnlySpan<byte> y,
        int curveSizeBits)
        => CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(x, y, curveSizeBits);

    /// <summary>
    /// Derives the 32-byte raw Ed25519 public key from a private key.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key, or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The derived 32-byte raw Ed25519 public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] DeriveEd25519PublicKey(ReadOnlySpan<byte> privateKey)
        => CryptoKeyConverter.DeriveEd25519PublicKey(privateKey);

    /// <summary>
    /// Exports an Ed25519 private key in canonical 48-byte RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c> format.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key, or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The canonical 48-byte RFC 8410 DER PKCS#8 private key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ExportEd25519Pkcs8PrivateKey(ReadOnlySpan<byte> privateKey)
        => CryptoKeyConverter.ExportEd25519Pkcs8PrivateKey(privateKey);

    /// <summary>
    /// Exports an Ed25519 private key in 64-byte expanded format (<c>seed || publicKey</c>),
    /// freshly deriving the trailing 32-byte public key from the 32-byte seed.
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key, or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <returns>The 64-byte expanded Ed25519 private key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ExportEd25519ExpandedPrivateKey(ReadOnlySpan<byte> privateKey)
        => CryptoKeyConverter.ExportEd25519ExpandedPrivateKey(privateKey);

    /// <summary>
    /// Exports an Ed25519 public key in canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c> format.
    /// </summary>
    /// <param name="publicKey">
    /// The Ed25519 public key: a 32-byte raw public key or a canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </param>
    /// <returns>The canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ExportEd25519SubjectPublicKeyInfo(ReadOnlySpan<byte> publicKey)
        => CryptoKeyConverter.ExportEd25519SubjectPublicKeyInfo(publicKey);

    // ═══════════════════════════════════════════════════════════════════════════
    // JWK Export / Import / Thumbprint (RFC 7517, 7518, 7638, 8037, 9864)
    // ═══════════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Exports an ASN.1 DER SubjectPublicKeyInfo (SPKI) public key as a JWK JSON string.
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="subjectPublicKeyInfoDer">The DER-encoded SubjectPublicKeyInfo bytes.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact JWK JSON string.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ExportPublicKeyJwk(
        ReadOnlySpan<byte> subjectPublicKeyInfoDer,
        string? kid = null,
        string? alg = null,
        string? use = null)
        => JwkCodec.ExportPublicKeyJwk(subjectPublicKeyInfoDer, kid, alg, use);

    /// <summary>
    /// Exports an ASN.1 DER PKCS#8 PrivateKeyInfo private key as a JWK JSON string containing both public and private parameters.
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="pkcs8PrivateKeyDer">The DER-encoded PKCS#8 PrivateKeyInfo bytes.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact private JWK JSON string.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ExportPrivateKeyJwk(
        ReadOnlySpan<byte> pkcs8PrivateKeyDer,
        string? kid = null,
        string? alg = null,
        string? use = null)
        => JwkCodec.ExportPrivateKeyJwk(pkcs8PrivateKeyDer, kid, alg, use);

    /// <summary>
    /// Exports an Ed25519 public key (32-byte raw or 44-byte RFC 8410 DER SPKI) as an RFC 8037 OKP JWK JSON string.
    /// </summary>
    /// <param name="publicKey">The 32-byte raw Ed25519 public key or 44-byte RFC 8410 DER SubjectPublicKeyInfo.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact OKP JWK JSON string.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ExportEd25519PublicKeyJwk(
        ReadOnlySpan<byte> publicKey,
        string? kid = null,
        string? alg = null,
        string? use = null)
        => JwkCodec.ExportEd25519PublicKeyJwk(publicKey, kid, alg, use);

    /// <summary>
    /// Exports an Ed25519 private key (32-byte raw seed, 64-byte expanded key, or 48-byte RFC 8410 DER PKCS#8)
    /// as an RFC 8037 OKP private JWK JSON string.
    /// </summary>
    /// <param name="privateKey">The 32-byte seed, 64-byte expanded key, or 48-byte RFC 8410 DER PKCS#8 private key.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact OKP private JWK JSON string.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ExportEd25519PrivateKeyJwk(
        ReadOnlySpan<byte> privateKey,
        string? kid = null,
        string? alg = null,
        string? use = null)
        => JwkCodec.ExportEd25519PrivateKeyJwk(privateKey, kid, alg, use);

    /// <summary>
    /// Exports an ML-DSA public key (raw FIPS 204 bytes or RFC 9881 DER SPKI) as an RFC 9864 AKP JWK JSON string.
    /// </summary>
    /// <param name="publicKey">The raw FIPS 204 public key (1312, 1952, or 2592 bytes) or DER-encoded SPKI.</param>
    /// <param name="level">The FIPS 204 ML-DSA parameter set.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact AKP JWK JSON string.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ExportMlDsaPublicKeyJwk(
        ReadOnlySpan<byte> publicKey,
        MLDsaSecurityLevel level,
        string? kid = null,
        string? use = null)
        => JwkCodec.ExportMlDsaPublicKeyJwk(publicKey, level, kid, use);

    /// <summary>
    /// Exports an ML-DSA key pair (raw FIPS 204 public key or SPKI DER, plus 32-byte private seed or PKCS#8 DER)
    /// as an RFC 9864 AKP private JWK JSON string.
    /// </summary>
    /// <param name="publicKey">The raw FIPS 204 public key (1312, 1952, or 2592 bytes) or DER-encoded SPKI.</param>
    /// <param name="privateKey">The 32-byte FIPS 204 private seed or DER-encoded PKCS#8 private key containing a seed.</param>
    /// <param name="level">The FIPS 204 ML-DSA parameter set.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact AKP private JWK JSON string.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ExportMlDsaPrivateKeyJwk(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> privateKey,
        MLDsaSecurityLevel level,
        string? kid = null,
        string? use = null)
        => JwkCodec.ExportMlDsaPrivateKeyJwk(publicKey, privateKey, level, kid, use);

    /// <summary>
    /// Imports a JWK JSON string and encodes its public key as ASN.1 DER SubjectPublicKeyInfo (SPKI).
    /// </summary>
    /// <param name="jwkJson">The JWK JSON string.</param>
    /// <returns>The DER-encoded SubjectPublicKeyInfo bytes.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportPublicKeySpki(string jwkJson)
        => JwkCodec.ImportPublicKeySpki(jwkJson);

    /// <summary>
    /// Imports a UTF-8 JWK JSON payload and encodes its public key as ASN.1 DER SubjectPublicKeyInfo (SPKI).
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded JWK JSON bytes.</param>
    /// <returns>The DER-encoded SubjectPublicKeyInfo bytes.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportPublicKeySpki(ReadOnlySpan<byte> jwkUtf8)
        => JwkCodec.ImportPublicKeySpki(jwkUtf8);

    /// <summary>
    /// Imports a private JWK JSON string and encodes its private key as ASN.1 DER PKCS#8 PrivateKeyInfo.
    /// </summary>
    /// <param name="jwkJson">The private JWK JSON string.</param>
    /// <returns>The DER-encoded PKCS#8 PrivateKeyInfo bytes.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportPrivateKeyPkcs8(string jwkJson)
        => JwkCodec.ImportPrivateKeyPkcs8(jwkJson);

    /// <summary>
    /// Imports a UTF-8 private JWK JSON payload and encodes its private key as ASN.1 DER PKCS#8 PrivateKeyInfo.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded private JWK JSON bytes.</param>
    /// <returns>The DER-encoded PKCS#8 PrivateKeyInfo bytes.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportPrivateKeyPkcs8(ReadOnlySpan<byte> jwkUtf8)
        => JwkCodec.ImportPrivateKeyPkcs8(jwkUtf8);

    /// <summary>
    /// Imports an RFC 8037 Ed25519 OKP JWK JSON string and returns the 32-byte raw Ed25519 public key.
    /// </summary>
    /// <param name="jwkJson">The Ed25519 OKP JWK JSON string.</param>
    /// <returns>The 32-byte raw Ed25519 public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportEd25519PublicKey(string jwkJson)
        => JwkCodec.ImportEd25519PublicKey(jwkJson);

    /// <summary>
    /// Imports a UTF-8 RFC 8037 Ed25519 OKP JWK JSON payload and returns the 32-byte raw Ed25519 public key.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded Ed25519 OKP JWK JSON bytes.</param>
    /// <returns>The 32-byte raw Ed25519 public key.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportEd25519PublicKey(ReadOnlySpan<byte> jwkUtf8)
        => JwkCodec.ImportEd25519PublicKey(jwkUtf8);

    /// <summary>
    /// Imports an RFC 8037 Ed25519 OKP private JWK JSON string, validates consistency between <c>d</c> and <c>x</c>,
    /// and returns the 32-byte raw Ed25519 private seed.
    /// </summary>
    /// <param name="jwkJson">The Ed25519 OKP private JWK JSON string.</param>
    /// <returns>The 32-byte raw Ed25519 private seed.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportEd25519PrivateKeySeed(string jwkJson)
        => JwkCodec.ImportEd25519PrivateKeySeed(jwkJson);

    /// <summary>
    /// Imports a UTF-8 RFC 8037 Ed25519 OKP private JWK JSON payload, validates consistency between <c>d</c> and <c>x</c>,
    /// and returns the 32-byte raw Ed25519 private seed.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded Ed25519 OKP private JWK JSON bytes.</param>
    /// <returns>The 32-byte raw Ed25519 private seed.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportEd25519PrivateKeySeed(ReadOnlySpan<byte> jwkUtf8)
        => JwkCodec.ImportEd25519PrivateKeySeed(jwkUtf8);

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA JWK JSON string and returns the raw FIPS 204 public key and its security level.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA JWK JSON string.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPublicKey(string jwkJson, out MLDsaSecurityLevel level)
        => JwkCodec.ImportMlDsaPublicKey(jwkJson, out level);

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA JWK JSON payload and returns the raw FIPS 204 public key and its security level.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA JWK JSON bytes.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPublicKey(ReadOnlySpan<byte> jwkUtf8, out MLDsaSecurityLevel level)
        => JwkCodec.ImportMlDsaPublicKey(jwkUtf8, out level);

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA JWK JSON string, enforcing the expected parameter set, and returns the raw FIPS 204 public key.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA JWK JSON string.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPublicKey(string jwkJson, MLDsaSecurityLevel expectedLevel)
        => JwkCodec.ImportMlDsaPublicKey(jwkJson, expectedLevel);

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA JWK JSON payload, enforcing the expected parameter set, and returns the raw FIPS 204 public key.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA JWK JSON bytes.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPublicKey(ReadOnlySpan<byte> jwkUtf8, MLDsaSecurityLevel expectedLevel)
        => JwkCodec.ImportMlDsaPublicKey(jwkUtf8, expectedLevel);

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA private JWK JSON string and returns the 32-byte FIPS 204 private seed and its security level.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA private JWK JSON string.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPrivateSeed(string jwkJson, out MLDsaSecurityLevel level)
        => JwkCodec.ImportMlDsaPrivateSeed(jwkJson, out level);

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA private JWK JSON payload and returns the 32-byte FIPS 204 private seed and its security level.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA private JWK JSON bytes.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPrivateSeed(ReadOnlySpan<byte> jwkUtf8, out MLDsaSecurityLevel level)
        => JwkCodec.ImportMlDsaPrivateSeed(jwkUtf8, out level);

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA private JWK JSON string, enforcing the expected parameter set, and returns the 32-byte FIPS 204 private seed.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA private JWK JSON string.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPrivateSeed(string jwkJson, MLDsaSecurityLevel expectedLevel)
        => JwkCodec.ImportMlDsaPrivateSeed(jwkJson, expectedLevel);

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA private JWK JSON payload, enforcing the expected parameter set, and returns the 32-byte FIPS 204 private seed.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA private JWK JSON bytes.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ImportMlDsaPrivateSeed(ReadOnlySpan<byte> jwkUtf8, MLDsaSecurityLevel expectedLevel)
        => JwkCodec.ImportMlDsaPrivateSeed(jwkUtf8, expectedLevel);

    /// <summary>
    /// Computes the RFC 7638 SHA-256 JWK Thumbprint as an unpadded Base64Url string (43 characters).
    /// </summary>
    /// <param name="jwkJson">The JWK JSON string.</param>
    /// <returns>The Base64Url-encoded SHA-256 JWK Thumbprint.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ComputeJwkThumbprint(string jwkJson)
        => JwkCodec.ComputeJwkThumbprint(jwkJson);

    /// <summary>
    /// Computes the RFC 7638 SHA-256 JWK Thumbprint as an unpadded Base64Url string (43 characters) from UTF-8 JSON bytes.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded JWK JSON bytes.</param>
    /// <returns>The Base64Url-encoded SHA-256 JWK Thumbprint.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string ComputeJwkThumbprint(ReadOnlySpan<byte> jwkUtf8)
        => JwkCodec.ComputeJwkThumbprint(jwkUtf8);

    /// <summary>
    /// Computes the raw 32-byte RFC 7638 SHA-256 JWK Thumbprint digest.
    /// </summary>
    /// <param name="jwkJson">The JWK JSON string.</param>
    /// <returns>The 32-byte SHA-256 thumbprint digest.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ComputeJwkThumbprintBytes(string jwkJson)
        => JwkCodec.ComputeJwkThumbprintBytes(jwkJson);

    /// <summary>
    /// Computes the raw 32-byte RFC 7638 SHA-256 JWK Thumbprint digest from UTF-8 JSON bytes.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded JWK JSON bytes.</param>
    /// <returns>The 32-byte SHA-256 thumbprint digest.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte[] ComputeJwkThumbprintBytes(ReadOnlySpan<byte> jwkUtf8)
        => JwkCodec.ComputeJwkThumbprintBytes(jwkUtf8);
}
