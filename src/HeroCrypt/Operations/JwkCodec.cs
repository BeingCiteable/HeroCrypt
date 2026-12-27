using System.Buffers;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Security;
#if NET10_0_OR_GREATER
#if !NET11_0_OR_GREATER
#pragma warning disable SYSLIB5006 // .NET 10 marks ML-DSA PKCS#8/SPKI import/export as SYSLIB5006 (stabilized in .NET 11)
#endif
using SystemMLDsa = System.Security.Cryptography.MLDsa;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// Strict JSON Web Key (JWK) interoperability codec supporting RFC 7517, RFC 7518 (EC &amp; RSA),
/// RFC 8037 (OKP / Ed25519), RFC 9864 (AKP / ML-DSA), and RFC 7638 (SHA-256 JWK Thumbprints).
/// </summary>
/// <remarks>
/// <para>
/// All parsing operations enforce strict RFC 8259 JSON grammar (rejecting duplicate keys including
/// Unicode-escaped equivalents, comments, trailing commas, trailing tokens, and invalid surrogates),
/// strict RFC 4648 §5 Base64Url decoding (rejecting padding, standard Base64 characters, whitespace,
/// and non-canonical trailing bits), and cryptographic key validation (on-curve EC points, exact
/// coordinate lengths, Ed25519 canonical points and seed-to-public-key consistency, RSA &gt;= 2048 bits
/// with complete CRT parameters, and exact FIPS 204 ML-DSA sizes and NIST OIDs).
/// </para>
/// <para>
/// All private key intermediate buffers are securely cleared in <see langword="finally"/> blocks via
/// <see cref="SecureMemoryOperations.SecureClear(byte[])"/>.
/// </para>
/// </remarks>
public static class JwkCodec
{
    private const string Ed25519Oid = "1.3.101.112";
    private const string MlDsa44Oid = "2.16.840.1.101.3.4.3.17";
    private const string MlDsa65Oid = "2.16.840.1.101.3.4.3.18";
    private const string MlDsa87Oid = "2.16.840.1.101.3.4.3.19";

    private const int MlDsaSeedSize = 32;
    private const int MlDsa44PublicKeySize = 1312;
    private const int MlDsa65PublicKeySize = 1952;
    private const int MlDsa87PublicKeySize = 2592;
    private const int MlDsa44ExpandedKeySize = 2560;
    private const int MlDsa65ExpandedKeySize = 4032;
    private const int MlDsa87ExpandedKeySize = 4896;

    private static readonly Asn1Tag MlDsaSeedTag = new(TagClass.ContextSpecific, 0, isConstructed: false);
    private static readonly Asn1Tag Pkcs8AttributesTag = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag OneAsymmetricKeyPublicKeyTag = new(TagClass.ContextSpecific, 1, isConstructed: false);

    // NIST FIPS 186-4 prime curve domain parameters for deterministic cross-TFM point & scalar validation
    private static readonly BigInteger P256P = ParseHexUnsigned("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
    private static readonly BigInteger P256B = ParseHexUnsigned("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
    private static readonly BigInteger P256N = ParseHexUnsigned("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

    private static readonly BigInteger P384P = ParseHexUnsigned("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF");
    private static readonly BigInteger P384B = ParseHexUnsigned("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF");
    private static readonly BigInteger P384N = ParseHexUnsigned("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973");

    private static readonly BigInteger P521P = ParseHexUnsigned("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    private static readonly BigInteger P521B = ParseHexUnsigned("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00");
    private static readonly BigInteger P521N = ParseHexUnsigned("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409");

    /// <summary>
    /// Exports an ASN.1 DER SubjectPublicKeyInfo (SPKI) public key as a JWK JSON string.
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="subjectPublicKeyInfoDer">The DER-encoded SubjectPublicKeyInfo bytes.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter. For ML-DSA (AKP), if specified it must match the key's parameter set.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter (for example, <c>"sig"</c>).</param>
    /// <returns>The compact JWK JSON string.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="subjectPublicKeyInfoDer"/> is empty or <paramref name="alg"/> conflicts with the key type.</exception>
    /// <exception cref="CryptographicException">Thrown when the DER encoding or key parameters are invalid or unsupported.</exception>
    public static string ExportPublicKeyJwk(
        ReadOnlySpan<byte> subjectPublicKeyInfoDer,
        string? kid = null,
        string? alg = null,
        string? use = null)
    {
        if (subjectPublicKeyInfoDer.IsEmpty)
        {
            throw new ArgumentException("SubjectPublicKeyInfo DER cannot be empty.", nameof(subjectPublicKeyInfoDer));
        }

        InspectSpkiAlgorithm(subjectPublicKeyInfoDer, out var algOid, out var curveOid);

        if (string.Equals(algOid, Asn1KeyCodec.EcPublicKeyOid, StringComparison.Ordinal))
        {
            var curveSizeBits = CurveOidToBits(curveOid);
            var ecParams = Asn1KeyCodec.DecodeEcdsaSubjectPublicKeyInfo(subjectPublicKeyInfoDer, curveSizeBits);
            var crv = CurveBitsToName(curveSizeBits);
            ValidateEcAlgCompatibility(alg, crv, throwArgumentException: true);
            ValidateEcPointOnCurve(ecParams.Q.X!, ecParams.Q.Y!, curveSizeBits);

            using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false);
            writer.WriteString("kty", "EC");
            writer.WriteString("crv", crv);
            writer.WriteBase64Url("x", ecParams.Q.X!, isSensitive: false);
            writer.WriteBase64Url("y", ecParams.Q.Y!, isSensitive: false);
            WriteOptionalMetadata(writer, use, alg, kid);
            return writer.FinishAndGetString();
        }

        if (string.Equals(algOid, Ed25519Oid, StringComparison.Ordinal))
        {
            return ExportEd25519PublicKeyJwk(subjectPublicKeyInfoDer, kid, alg, use);
        }

        if (string.Equals(algOid, Asn1KeyCodec.RsaEncryptionOid, StringComparison.Ordinal))
        {
            var rsaParams = Asn1KeyCodec.DecodeRsaSubjectPublicKeyInfo(subjectPublicKeyInfoDer);
            var n = StripLeadingZeros(rsaParams.Modulus!);
            var e = StripLeadingZeros(rsaParams.Exponent!);
            ValidateRsaExponent(e);

            using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false);
            writer.WriteString("kty", "RSA");
            writer.WriteBase64Url("n", n, isSensitive: false);
            writer.WriteBase64Url("e", e, isSensitive: false);
            WriteOptionalMetadata(writer, use, alg, kid);
            return writer.FinishAndGetString();
        }

        if (TryMlDsaOidToLevel(algOid, out var mlDsaLevel))
        {
            var expectedAlg = MlDsaLevelToAlg(mlDsaLevel);
            if (alg is not null && !string.Equals(alg, expectedAlg, StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"Algorithm '{alg}' does not match ML-DSA key parameter set '{expectedAlg}'.",
                    nameof(alg));
            }

            var rawPub = DecodeMlDsaSubjectPublicKeyInfo(subjectPublicKeyInfoDer, out _);
            return ExportMlDsaPublicKeyJwkCore(rawPub, mlDsaLevel, kid, use);
        }

        throw new CryptographicException($"Unsupported SubjectPublicKeyInfo algorithm OID '{algOid}'.");
    }

    /// <summary>
    /// Exports an ASN.1 DER PKCS#8 PrivateKeyInfo private key as a JWK JSON string containing both public and private parameters.
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="pkcs8PrivateKeyDer">The DER-encoded PKCS#8 PrivateKeyInfo bytes.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter. For ML-DSA (AKP), if specified it must match the key's parameter set.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact private JWK JSON string.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="pkcs8PrivateKeyDer"/> is empty or <paramref name="alg"/> conflicts with the key type.</exception>
    /// <exception cref="CryptographicException">Thrown when the DER encoding or key parameters are invalid or unsupported.</exception>
    public static string ExportPrivateKeyJwk(
        ReadOnlySpan<byte> pkcs8PrivateKeyDer,
        string? kid = null,
        string? alg = null,
        string? use = null)
    {
        if (pkcs8PrivateKeyDer.IsEmpty)
        {
            throw new ArgumentException("PKCS#8 private key DER cannot be empty.", nameof(pkcs8PrivateKeyDer));
        }

        InspectPkcs8Algorithm(pkcs8PrivateKeyDer, out var algOid, out var curveOid);

        if (string.Equals(algOid, Asn1KeyCodec.EcPublicKeyOid, StringComparison.Ordinal))
        {
            var curveSizeBits = CurveOidToBits(curveOid);
            var format = Asn1KeyCodec.InspectEcdsaPrivateKey(pkcs8PrivateKeyDer, curveSizeBits);
            if (format != EcPrivateKeyFormat.Pkcs8)
            {
                throw new CryptographicException("Expected PKCS#8 PrivateKeyInfo DER for EC private key.");
            }

            var ecParams = Asn1KeyCodec.DecodeEcdsaPrivateKey(pkcs8PrivateKeyDer, curveSizeBits);
            try
            {
                var crv = CurveBitsToName(curveSizeBits);
                ValidateEcAlgCompatibility(alg, crv, throwArgumentException: true);
                var coordLen = Asn1KeyCodec.GetCurveCoordinateLength(curveSizeBits);
                ValidateEcScalarInRange(ecParams.D!, curveSizeBits);

                byte[] x;
                byte[] y;
                if (ecParams.Q.X is not null && ecParams.Q.Y is not null)
                {
                    x = LeftPadCopy(ecParams.Q.X, coordLen);
                    y = LeftPadCopy(ecParams.Q.Y, coordLen);
                    ValidateEcPointOnCurve(x, y, curveSizeBits);
                    VerifyEcPrivateKeyMatchesPublicPoint(ecParams.D!, x, y, curveSizeBits);
                }
                else
                {
                    (x, y) = DeriveEcPublicPoint(ecParams.D!, curveSizeBits);
                }

                Span<byte> paddedD = stackalloc byte[coordLen];
                try
                {
                    CopyLeftPadded(ecParams.D!, paddedD);
                    using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: true);
                    writer.WriteString("kty", "EC");
                    writer.WriteString("crv", crv);
                    writer.WriteBase64Url("x", x, isSensitive: false);
                    writer.WriteBase64Url("y", y, isSensitive: false);
                    writer.WriteBase64Url("d", paddedD, isSensitive: true);
                    WriteOptionalMetadata(writer, use, alg, kid);
                    return writer.FinishAndGetString();
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(paddedD);
                }
            }
            finally
            {
                Asn1KeyCodec.ClearEcParameters(ref ecParams);
            }
        }

        if (string.Equals(algOid, Ed25519Oid, StringComparison.Ordinal))
        {
            return ExportEd25519PrivateKeyJwk(pkcs8PrivateKeyDer, kid, alg, use);
        }

        if (string.Equals(algOid, Asn1KeyCodec.RsaEncryptionOid, StringComparison.Ordinal))
        {
            var rsaParams = Asn1KeyCodec.DecodeRsaPkcs8PrivateKey(pkcs8PrivateKeyDer);
            try
            {
                var n = StripLeadingZeros(rsaParams.Modulus!);
                var e = StripLeadingZeros(rsaParams.Exponent!);
                var d = StripLeadingZeros(rsaParams.D!);
                var p = StripLeadingZeros(rsaParams.P!);
                var q = StripLeadingZeros(rsaParams.Q!);
                var dp = StripLeadingZeros(rsaParams.DP!);
                var dq = StripLeadingZeros(rsaParams.DQ!);
                var qi = StripLeadingZeros(rsaParams.InverseQ!);

                ValidateRsaExponent(e);
                ValidateRsaCrtConsistency(n, e, d, p, q, dp, dq, qi);

                using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: true);
                writer.WriteString("kty", "RSA");
                writer.WriteBase64Url("n", n, isSensitive: false);
                writer.WriteBase64Url("e", e, isSensitive: false);
                writer.WriteBase64Url("d", d, isSensitive: true);
                writer.WriteBase64Url("p", p, isSensitive: true);
                writer.WriteBase64Url("q", q, isSensitive: true);
                writer.WriteBase64Url("dp", dp, isSensitive: true);
                writer.WriteBase64Url("dq", dq, isSensitive: true);
                writer.WriteBase64Url("qi", qi, isSensitive: true);
                WriteOptionalMetadata(writer, use, alg, kid);
                return writer.FinishAndGetString();
            }
            finally
            {
                Asn1KeyCodec.ClearRsaParameters(ref rsaParams);
            }
        }

        if (TryMlDsaOidToLevel(algOid, out var mlDsaLevel))
        {
            var expectedAlg = MlDsaLevelToAlg(mlDsaLevel);
            if (alg is not null && !string.Equals(alg, expectedAlg, StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"Algorithm '{alg}' does not match ML-DSA key parameter set '{expectedAlg}'.",
                    nameof(alg));
            }

            var seed = new byte[MlDsaSeedSize];
            try
            {
                DecodeMlDsaPkcs8PrivateKey(pkcs8PrivateKeyDer, seed, out _, out var embeddedPublicKey);
                var rawPublicKey = embeddedPublicKey ?? DeriveMlDsaPublicKeyIfSupported(seed, mlDsaLevel);
                return ExportMlDsaPrivateKeyJwkCore(rawPublicKey, seed, mlDsaLevel, kid, use);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(seed);
            }
        }

        throw new CryptographicException($"Unsupported PKCS#8 private key algorithm OID '{algOid}'.");
    }

    /// <summary>
    /// Exports an Ed25519 public key (32-byte raw or 44-byte RFC 8410 DER SPKI) as an RFC 8037 OKP JWK JSON string.
    /// </summary>
    /// <param name="publicKey">The 32-byte raw Ed25519 public key or 44-byte RFC 8410 DER SubjectPublicKeyInfo.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter (for example, <c>"EdDSA"</c>).</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact OKP JWK JSON string.</returns>
    public static string ExportEd25519PublicKeyJwk(
        ReadOnlySpan<byte> publicKey,
        string? kid = null,
        string? alg = null,
        string? use = null)
    {
        if (publicKey.IsEmpty)
        {
            throw new ArgumentException("Ed25519 public key cannot be empty.", nameof(publicKey));
        }

        var rawPublicKey = new byte[Ed25519Core.PUBLIC_KEY_SIZE];
        Ed25519Core.ExtractPublicKey(publicKey, rawPublicKey);
        if (!new Ed25519Impl().IsCanonicalPublicKey(rawPublicKey))
        {
            throw new CryptographicException("Ed25519 public key is not a canonical point encoding.");
        }

        using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false);
        writer.WriteString("kty", "OKP");
        writer.WriteString("crv", "Ed25519");
        writer.WriteBase64Url("x", rawPublicKey, isSensitive: false);
        WriteOptionalMetadata(writer, use, alg, kid);
        return writer.FinishAndGetString();
    }

    /// <summary>
    /// Exports an Ed25519 private key (32-byte raw seed, 64-byte expanded key, or 48-byte RFC 8410 DER PKCS#8)
    /// as an RFC 8037 OKP private JWK JSON string. The public key <c>x</c> is always freshly derived from the seed.
    /// </summary>
    /// <param name="privateKey">The 32-byte seed, 64-byte expanded key, or 48-byte RFC 8410 DER PKCS#8 private key.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="alg">Optional JWK Algorithm (<c>alg</c>) parameter (for example, <c>"EdDSA"</c>).</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact OKP private JWK JSON string.</returns>
    public static string ExportEd25519PrivateKeyJwk(
        ReadOnlySpan<byte> privateKey,
        string? kid = null,
        string? alg = null,
        string? use = null)
    {
        if (privateKey.IsEmpty)
        {
            throw new ArgumentException("Ed25519 private key cannot be empty.", nameof(privateKey));
        }

        var seed = new byte[Ed25519Core.PRIVATE_KEY_SIZE];
        try
        {
            Ed25519Core.ExtractSeed(privateKey, seed);
            var publicKey = new Ed25519Impl().DerivePublicKey(seed);

            using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: true);
            writer.WriteString("kty", "OKP");
            writer.WriteString("crv", "Ed25519");
            writer.WriteBase64Url("x", publicKey, isSensitive: false);
            writer.WriteBase64Url("d", seed, isSensitive: true);
            WriteOptionalMetadata(writer, use, alg, kid);
            return writer.FinishAndGetString();
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Exports an ML-DSA public key (raw FIPS 204 bytes or RFC 9881 DER SPKI) as an RFC 9864 AKP JWK JSON string.
    /// Works identically across all target frameworks without requiring native ML-DSA support.
    /// </summary>
    /// <param name="publicKey">The raw FIPS 204 public key (1312, 1952, or 2592 bytes) or DER-encoded SPKI.</param>
    /// <param name="level">The FIPS 204 ML-DSA parameter set.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact AKP JWK JSON string.</returns>
    public static string ExportMlDsaPublicKeyJwk(
        ReadOnlySpan<byte> publicKey,
        MLDsaSecurityLevel level,
        string? kid = null,
        string? use = null)
    {
        ValidateMlDsaLevel(level);
        if (publicKey.IsEmpty)
        {
            throw new ArgumentException("ML-DSA public key cannot be empty.", nameof(publicKey));
        }

        var expectedSize = GetMlDsaPublicKeySize(level);
        if (publicKey.Length == expectedSize)
        {
            return ExportMlDsaPublicKeyJwkCore(publicKey, level, kid, use);
        }

        var decoded = DecodeMlDsaSubjectPublicKeyInfo(publicKey, out var spkiLevel);
        if (spkiLevel != level)
        {
            throw new CryptographicException(
                $"ML-DSA SPKI parameter set '{MlDsaLevelToAlg(spkiLevel)}' does not match expected '{MlDsaLevelToAlg(level)}'.");
        }

        return ExportMlDsaPublicKeyJwkCore(decoded, level, kid, use);
    }

    /// <summary>
    /// Exports an ML-DSA key pair (raw FIPS 204 public key or SPKI DER, plus 32-byte private seed or PKCS#8 DER)
    /// as an RFC 9864 AKP private JWK JSON string. Works identically across all target frameworks.
    /// </summary>
    /// <param name="publicKey">The raw FIPS 204 public key (1312, 1952, or 2592 bytes) or DER-encoded SPKI.</param>
    /// <param name="privateKey">The 32-byte FIPS 204 private seed or DER-encoded PKCS#8 private key containing a seed.</param>
    /// <param name="level">The FIPS 204 ML-DSA parameter set.</param>
    /// <param name="kid">Optional JWK Key ID (<c>kid</c>) parameter.</param>
    /// <param name="use">Optional JWK Public Key Use (<c>use</c>) parameter.</param>
    /// <returns>The compact AKP private JWK JSON string.</returns>
    public static string ExportMlDsaPrivateKeyJwk(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> privateKey,
        MLDsaSecurityLevel level,
        string? kid = null,
        string? use = null)
    {
        ValidateMlDsaLevel(level);
        if (publicKey.IsEmpty)
        {
            throw new ArgumentException("ML-DSA public key cannot be empty.", nameof(publicKey));
        }

        if (privateKey.IsEmpty)
        {
            throw new ArgumentException("ML-DSA private key cannot be empty.", nameof(privateKey));
        }

        var expectedPubSize = GetMlDsaPublicKeySize(level);
        ReadOnlySpan<byte> rawPub;
        byte[]? decodedPub = null;
        if (publicKey.Length == expectedPubSize)
        {
            rawPub = publicKey;
        }
        else
        {
            decodedPub = DecodeMlDsaSubjectPublicKeyInfo(publicKey, out var spkiLevel);
            if (spkiLevel != level)
            {
                throw new CryptographicException(
                    $"ML-DSA SPKI parameter set '{MlDsaLevelToAlg(spkiLevel)}' does not match expected '{MlDsaLevelToAlg(level)}'.");
            }

            rawPub = decodedPub;
        }

        Span<byte> seed = stackalloc byte[MlDsaSeedSize];
        try
        {
            if (privateKey.Length == MlDsaSeedSize)
            {
                privateKey.CopyTo(seed);
            }
            else
            {
                DecodeMlDsaPkcs8PrivateKey(privateKey, seed, out var pkcs8Level, out _);
                if (pkcs8Level != level)
                {
                    throw new CryptographicException(
                        $"ML-DSA PKCS#8 parameter set '{MlDsaLevelToAlg(pkcs8Level)}' does not match expected '{MlDsaLevelToAlg(level)}'.");
                }
            }

            return ExportMlDsaPrivateKeyJwkCore(rawPub, seed, level, kid, use);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    /// <summary>
    /// Imports a JWK JSON string and encodes its public key as ASN.1 DER SubjectPublicKeyInfo (SPKI).
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="jwkJson">The JWK JSON string.</param>
    /// <returns>The DER-encoded SubjectPublicKeyInfo bytes.</returns>
    public static byte[] ImportPublicKeySpki(string jwkJson)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkJson);
        return ImportPublicKeySpkiCore(jwk);
    }

    /// <summary>
    /// Imports a UTF-8 JWK JSON payload and encodes its public key as ASN.1 DER SubjectPublicKeyInfo (SPKI).
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded JWK JSON bytes.</param>
    /// <returns>The DER-encoded SubjectPublicKeyInfo bytes.</returns>
    public static byte[] ImportPublicKeySpki(ReadOnlySpan<byte> jwkUtf8)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkUtf8);
        return ImportPublicKeySpkiCore(jwk);
    }

    /// <summary>
    /// Imports a private JWK JSON string and encodes its private key as ASN.1 DER PKCS#8 PrivateKeyInfo.
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit with full CRT), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="jwkJson">The private JWK JSON string.</param>
    /// <returns>The DER-encoded PKCS#8 PrivateKeyInfo bytes.</returns>
    public static byte[] ImportPrivateKeyPkcs8(string jwkJson)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkJson);
        return ImportPrivateKeyPkcs8Core(jwk);
    }

    /// <summary>
    /// Imports a UTF-8 private JWK JSON payload and encodes its private key as ASN.1 DER PKCS#8 PrivateKeyInfo.
    /// Supports EC (P-256, P-384, P-521), OKP (Ed25519), RSA (&gt;= 2048-bit with full CRT), and AKP (ML-DSA-44/65/87).
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded private JWK JSON bytes.</param>
    /// <returns>The DER-encoded PKCS#8 PrivateKeyInfo bytes.</returns>
    public static byte[] ImportPrivateKeyPkcs8(ReadOnlySpan<byte> jwkUtf8)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkUtf8);
        return ImportPrivateKeyPkcs8Core(jwk);
    }

    /// <summary>
    /// Imports an RFC 8037 Ed25519 OKP JWK JSON string and returns the 32-byte raw Ed25519 public key.
    /// </summary>
    /// <param name="jwkJson">The Ed25519 OKP JWK JSON string.</param>
    /// <returns>The 32-byte raw Ed25519 public key.</returns>
    public static byte[] ImportEd25519PublicKey(string jwkJson)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkJson);
        return ImportEd25519PublicKeyCore(jwk);
    }

    /// <summary>
    /// Imports a UTF-8 RFC 8037 Ed25519 OKP JWK JSON payload and returns the 32-byte raw Ed25519 public key.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded Ed25519 OKP JWK JSON bytes.</param>
    /// <returns>The 32-byte raw Ed25519 public key.</returns>
    public static byte[] ImportEd25519PublicKey(ReadOnlySpan<byte> jwkUtf8)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkUtf8);
        return ImportEd25519PublicKeyCore(jwk);
    }

    /// <summary>
    /// Imports an RFC 8037 Ed25519 OKP private JWK JSON string, validates consistency between <c>d</c> and <c>x</c>,
    /// and returns the 32-byte raw Ed25519 private seed.
    /// </summary>
    /// <param name="jwkJson">The Ed25519 OKP private JWK JSON string.</param>
    /// <returns>The 32-byte raw Ed25519 private seed.</returns>
    public static byte[] ImportEd25519PrivateKeySeed(string jwkJson)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkJson);
        return ImportEd25519PrivateKeySeedCore(jwk);
    }

    /// <summary>
    /// Imports a UTF-8 RFC 8037 Ed25519 OKP private JWK JSON payload, validates consistency between <c>d</c> and <c>x</c>,
    /// and returns the 32-byte raw Ed25519 private seed.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded Ed25519 OKP private JWK JSON bytes.</param>
    /// <returns>The 32-byte raw Ed25519 private seed.</returns>
    public static byte[] ImportEd25519PrivateKeySeed(ReadOnlySpan<byte> jwkUtf8)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkUtf8);
        return ImportEd25519PrivateKeySeedCore(jwk);
    }

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA JWK JSON string and returns the raw FIPS 204 public key and its security level.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA JWK JSON string.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    public static byte[] ImportMlDsaPublicKey(string jwkJson, out MLDsaSecurityLevel level)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkJson);
        return ImportMlDsaPublicKeyCore(jwk, out level);
    }

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA JWK JSON payload and returns the raw FIPS 204 public key and its security level.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA JWK JSON bytes.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    public static byte[] ImportMlDsaPublicKey(ReadOnlySpan<byte> jwkUtf8, out MLDsaSecurityLevel level)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkUtf8);
        return ImportMlDsaPublicKeyCore(jwk, out level);
    }

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA JWK JSON string, enforcing the expected parameter set, and returns the raw FIPS 204 public key.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA JWK JSON string.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    public static byte[] ImportMlDsaPublicKey(string jwkJson, MLDsaSecurityLevel expectedLevel)
    {
        ValidateMlDsaLevel(expectedLevel);
        var pub = ImportMlDsaPublicKey(jwkJson, out var actualLevel);
        if (actualLevel != expectedLevel)
        {
            throw new CryptographicException(
                $"AKP JWK algorithm '{MlDsaLevelToAlg(actualLevel)}' does not match expected '{MlDsaLevelToAlg(expectedLevel)}'.");
        }

        return pub;
    }

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA JWK JSON payload, enforcing the expected parameter set, and returns the raw FIPS 204 public key.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA JWK JSON bytes.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The raw FIPS 204 public key bytes (1312, 1952, or 2592 bytes).</returns>
    public static byte[] ImportMlDsaPublicKey(ReadOnlySpan<byte> jwkUtf8, MLDsaSecurityLevel expectedLevel)
    {
        ValidateMlDsaLevel(expectedLevel);
        var pub = ImportMlDsaPublicKey(jwkUtf8, out var actualLevel);
        if (actualLevel != expectedLevel)
        {
            throw new CryptographicException(
                $"AKP JWK algorithm '{MlDsaLevelToAlg(actualLevel)}' does not match expected '{MlDsaLevelToAlg(expectedLevel)}'.");
        }

        return pub;
    }

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA private JWK JSON string and returns the 32-byte FIPS 204 private seed and its security level.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA private JWK JSON string.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    public static byte[] ImportMlDsaPrivateSeed(string jwkJson, out MLDsaSecurityLevel level)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkJson);
        return ImportMlDsaPrivateSeedCore(jwk, out level);
    }

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA private JWK JSON payload and returns the 32-byte FIPS 204 private seed and its security level.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA private JWK JSON bytes.</param>
    /// <param name="level">Receives the ML-DSA security level declared by the JWK <c>alg</c> parameter.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    public static byte[] ImportMlDsaPrivateSeed(ReadOnlySpan<byte> jwkUtf8, out MLDsaSecurityLevel level)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkUtf8);
        return ImportMlDsaPrivateSeedCore(jwk, out level);
    }

    /// <summary>
    /// Imports an RFC 9864 AKP ML-DSA private JWK JSON string, enforcing the expected parameter set, and returns the 32-byte FIPS 204 private seed.
    /// </summary>
    /// <param name="jwkJson">The AKP ML-DSA private JWK JSON string.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    public static byte[] ImportMlDsaPrivateSeed(string jwkJson, MLDsaSecurityLevel expectedLevel)
    {
        ValidateMlDsaLevel(expectedLevel);
        var seed = ImportMlDsaPrivateSeed(jwkJson, out var actualLevel);
        if (actualLevel != expectedLevel)
        {
            SecureMemoryOperations.SecureClear(seed);
            throw new CryptographicException(
                $"AKP JWK algorithm '{MlDsaLevelToAlg(actualLevel)}' does not match expected '{MlDsaLevelToAlg(expectedLevel)}'.");
        }

        return seed;
    }

    /// <summary>
    /// Imports a UTF-8 RFC 9864 AKP ML-DSA private JWK JSON payload, enforcing the expected parameter set, and returns the 32-byte FIPS 204 private seed.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded AKP ML-DSA private JWK JSON bytes.</param>
    /// <param name="expectedLevel">The required ML-DSA security level.</param>
    /// <returns>The 32-byte FIPS 204 private seed.</returns>
    public static byte[] ImportMlDsaPrivateSeed(ReadOnlySpan<byte> jwkUtf8, MLDsaSecurityLevel expectedLevel)
    {
        ValidateMlDsaLevel(expectedLevel);
        var seed = ImportMlDsaPrivateSeed(jwkUtf8, out var actualLevel);
        if (actualLevel != expectedLevel)
        {
            SecureMemoryOperations.SecureClear(seed);
            throw new CryptographicException(
                $"AKP JWK algorithm '{MlDsaLevelToAlg(actualLevel)}' does not match expected '{MlDsaLevelToAlg(expectedLevel)}'.");
        }

        return seed;
    }

    /// <summary>
    /// Computes the RFC 7638 SHA-256 JWK Thumbprint as an unpadded Base64Url string (43 characters).
    /// Supports EC (RFC 7638), RSA (RFC 7638), OKP / Ed25519 (RFC 8037), and AKP / ML-DSA (RFC 9864).
    /// </summary>
    /// <param name="jwkJson">The JWK JSON string.</param>
    /// <returns>The Base64Url-encoded SHA-256 JWK Thumbprint.</returns>
    public static string ComputeJwkThumbprint(string jwkJson)
    {
        var hash = ComputeJwkThumbprintBytes(jwkJson);
        return JwkJsonCodec.EncodeBase64Url(hash);
    }

    /// <summary>
    /// Computes the RFC 7638 SHA-256 JWK Thumbprint as an unpadded Base64Url string (43 characters) from UTF-8 JSON bytes.
    /// Supports EC (RFC 7638), RSA (RFC 7638), OKP / Ed25519 (RFC 8037), and AKP / ML-DSA (RFC 9864).
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded JWK JSON bytes.</param>
    /// <returns>The Base64Url-encoded SHA-256 JWK Thumbprint.</returns>
    public static string ComputeJwkThumbprint(ReadOnlySpan<byte> jwkUtf8)
    {
        var hash = ComputeJwkThumbprintBytes(jwkUtf8);
        return JwkJsonCodec.EncodeBase64Url(hash);
    }

    /// <summary>
    /// Computes the raw 32-byte RFC 7638 SHA-256 JWK Thumbprint digest.
    /// </summary>
    /// <param name="jwkJson">The JWK JSON string.</param>
    /// <returns>The 32-byte SHA-256 thumbprint digest.</returns>
    public static byte[] ComputeJwkThumbprintBytes(string jwkJson)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkJson);
        return ComputeJwkThumbprintBytesCore(jwk);
    }

    /// <summary>
    /// Computes the raw 32-byte RFC 7638 SHA-256 JWK Thumbprint digest from UTF-8 JSON bytes.
    /// </summary>
    /// <param name="jwkUtf8">The UTF-8 encoded JWK JSON bytes.</param>
    /// <returns>The 32-byte SHA-256 thumbprint digest.</returns>
    public static byte[] ComputeJwkThumbprintBytes(ReadOnlySpan<byte> jwkUtf8)
    {
        using var jwk = JwkJsonCodec.ParseJwk(jwkUtf8);
        return ComputeJwkThumbprintBytesCore(jwk);
    }

    private static byte[] ImportPublicKeySpkiCore(ParsedJwk jwk)
    {
        var kty = RequireNonEmpty(jwk.Kty, "kty");
        return kty switch
        {
            "EC" => ImportEcSpki(jwk),
            "OKP" => Ed25519Core.ExportSubjectPublicKeyInfo(ImportEd25519PublicKeyCore(jwk)),
            "RSA" => ImportRsaSpki(jwk),
            "AKP" => EncodeMlDsaSubjectPublicKeyInfo(ImportMlDsaPublicKeyCore(jwk, out var level), level),
            _ => throw new CryptographicException($"Unsupported JWK key type '{kty}'.")
        };
    }

    private static byte[] ImportPrivateKeyPkcs8Core(ParsedJwk jwk)
    {
        var kty = RequireNonEmpty(jwk.Kty, "kty");
        return kty switch
        {
            "EC" => ImportEcPkcs8(jwk),
            "OKP" => ImportEd25519Pkcs8(jwk),
            "RSA" => ImportRsaPkcs8(jwk),
            "AKP" => ImportMlDsaPkcs8(jwk),
            _ => throw new CryptographicException($"Unsupported JWK key type '{kty}'.")
        };
    }

    private static byte[] ComputeJwkThumbprintBytesCore(ParsedJwk jwk)
    {
        var kty = RequireNonEmpty(jwk.Kty, "kty");
        string canonicalJson;

        switch (kty)
        {
            case "EC":
                ValidateEcJwk(jwk, requirePrivateKey: false, out var curveSizeBits, out var x, out var y, out var d);
                try
                {
                    var crv = CurveBitsToName(curveSizeBits);
                    // RFC 7638 §3.2 lexicographical order: crv, kty, x, y
                    using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false);
                    writer.WriteString("crv", crv);
                    writer.WriteString("kty", "EC");
                    writer.WriteBase64Url("x", x, isSensitive: false);
                    writer.WriteBase64Url("y", y, isSensitive: false);
                    canonicalJson = writer.FinishAndGetString();
                }
                finally
                {
                    if (d is not null)
                    {
                        SecureMemoryOperations.SecureClear(d);
                    }
                }

                break;

            case "RSA":
                ValidateRsaJwk(
                    jwk,
                    requirePrivateKey: false,
                    out var n,
                    out var e,
                    out var rsaD,
                    out var p,
                    out var q,
                    out var dp,
                    out var dq,
                    out var qi);
                try
                {
                    // RFC 7638 §3.2 lexicographical order: e, kty, n
                    using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false);
                    writer.WriteBase64Url("e", e, isSensitive: false);
                    writer.WriteString("kty", "RSA");
                    writer.WriteBase64Url("n", n, isSensitive: false);
                    canonicalJson = writer.FinishAndGetString();
                }
                finally
                {
                    ClearBuffers(rsaD, p, q, dp, dq, qi);
                }

                break;

            case "OKP":
                var edPub = ImportEd25519PublicKeyCore(jwk);
                // RFC 8037 §2 lexicographical order: crv, kty, x
                using (var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false))
                {
                    writer.WriteString("crv", "Ed25519");
                    writer.WriteString("kty", "OKP");
                    writer.WriteBase64Url("x", edPub, isSensitive: false);
                    canonicalJson = writer.FinishAndGetString();
                }

                break;

            case "AKP":
                var mlPub = ImportMlDsaPublicKeyCore(jwk, out var mlLevel);
                var mlAlg = MlDsaLevelToAlg(mlLevel);
                // RFC 9864 §3.3 lexicographical order: alg, kty, pub
                using (var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false))
                {
                    writer.WriteString("alg", mlAlg);
                    writer.WriteString("kty", "AKP");
                    writer.WriteBase64Url("pub", mlPub, isSensitive: false);
                    canonicalJson = writer.FinishAndGetString();
                }

                break;

            default:
                throw new CryptographicException($"Unsupported JWK key type '{kty}'.");
        }

        var canonicalUtf8 = Encoding.ASCII.GetBytes(canonicalJson);
        return JwkJsonCodec.ComputeSha256(canonicalUtf8);
    }

    private static byte[] ImportEcSpki(ParsedJwk jwk)
    {
        ValidateEcJwk(jwk, requirePrivateKey: false, out var curveSizeBits, out var x, out var y, out var d);
        try
        {
            var ecParams = new ECParameters
            {
                Curve = EccCurveSelector.GetECCurve(curveSizeBits),
                Q = new ECPoint { X = x, Y = y }
            };

            return Asn1KeyCodec.EncodeEcdsaSubjectPublicKeyInfo(ecParams, curveSizeBits);
        }
        finally
        {
            if (d is not null)
            {
                SecureMemoryOperations.SecureClear(d);
            }
        }
    }

    private static byte[] ImportEcPkcs8(ParsedJwk jwk)
    {
        ValidateEcJwk(jwk, requirePrivateKey: true, out var curveSizeBits, out var x, out var y, out var d);
        try
        {
            var ecParams = new ECParameters
            {
                Curve = EccCurveSelector.GetECCurve(curveSizeBits),
                Q = new ECPoint { X = x, Y = y },
                D = d
            };

            return Asn1KeyCodec.EncodeEcdsaPkcs8PrivateKey(ecParams, curveSizeBits);
        }
        finally
        {
            if (d is not null)
            {
                SecureMemoryOperations.SecureClear(d);
            }
        }
    }

    private static void ValidateEcJwk(
        ParsedJwk jwk,
        bool requirePrivateKey,
        out int curveSizeBits,
        out byte[] x,
        out byte[] y,
        out byte[]? d)
    {
        var crv = RequireNonEmpty(jwk.Crv, "crv");
        curveSizeBits = CurveNameToBits(crv);
        ValidateEcAlgCompatibility(jwk.Alg, crv, throwArgumentException: false);

        var coordLen = Asn1KeyCodec.GetCurveCoordinateLength(curveSizeBits);
        var xStr = RequireNonEmpty(jwk.X, "x");
        var yStr = RequireNonEmpty(jwk.Y, "y");

        x = JwkJsonCodec.DecodeBase64UrlStrict(xStr, "x");
        if (x.Length != coordLen)
        {
            throw new CryptographicException(
                $"EC JWK coordinate 'x' length {x.Length} bytes does not match {crv} expected length {coordLen} bytes.");
        }

        y = JwkJsonCodec.DecodeBase64UrlStrict(yStr, "y");
        if (y.Length != coordLen)
        {
            throw new CryptographicException(
                $"EC JWK coordinate 'y' length {y.Length} bytes does not match {crv} expected length {coordLen} bytes.");
        }

        ValidateEcPointOnCurve(x, y, curveSizeBits);

        d = null;
        if (jwk.D is not null)
        {
            d = JwkJsonCodec.DecodeBase64UrlStrict(jwk.D, "d");
            try
            {
                if (d.Length != coordLen)
                {
                    throw new CryptographicException(
                        $"EC JWK private scalar 'd' length {d.Length} bytes does not match {crv} expected length {coordLen} bytes.");
                }

                ValidateEcScalarInRange(d, curveSizeBits);
                VerifyEcPrivateKeyMatchesPublicPoint(d, x, y, curveSizeBits);
            }
            catch
            {
                SecureMemoryOperations.SecureClear(d);
                d = null;
                throw;
            }
        }
        else if (requirePrivateKey)
        {
            throw new CryptographicException("EC JWK does not contain private key parameter 'd'.");
        }
    }

    private static byte[] ImportEd25519PublicKeyCore(ParsedJwk jwk)
    {
        var kty = RequireNonEmpty(jwk.Kty, "kty");
        if (!string.Equals(kty, "OKP", StringComparison.Ordinal))
        {
            throw new CryptographicException($"Expected JWK key type 'OKP' for Ed25519, got '{kty}'.");
        }

        var crv = RequireNonEmpty(jwk.Crv, "crv");
        if (!string.Equals(crv, "Ed25519", StringComparison.Ordinal))
        {
            throw new CryptographicException($"Unsupported OKP curve '{crv}'. Only 'Ed25519' is supported.");
        }

        var xStr = RequireNonEmpty(jwk.X, "x");
        var x = JwkJsonCodec.DecodeBase64UrlStrict(xStr, "x");
        if (x.Length != Ed25519Core.PUBLIC_KEY_SIZE)
        {
            throw new CryptographicException(
                $"Ed25519 JWK 'x' length must be exactly {Ed25519Core.PUBLIC_KEY_SIZE} bytes, got {x.Length} bytes.");
        }

        var impl = new Ed25519Impl();
        if (!impl.IsCanonicalPublicKey(x))
        {
            throw new CryptographicException("Ed25519 JWK public key 'x' is not a canonical point encoding.");
        }

        if (jwk.D is not null)
        {
            var d = JwkJsonCodec.DecodeBase64UrlStrict(jwk.D, "d");
            byte[]? derived = null;
            try
            {
                if (d.Length != Ed25519Core.PRIVATE_KEY_SIZE)
                {
                    throw new CryptographicException(
                        $"Ed25519 JWK 'd' length must be exactly {Ed25519Core.PRIVATE_KEY_SIZE} bytes, got {d.Length} bytes.");
                }

                derived = impl.DerivePublicKey(d);
                if (!SecureMemoryOperations.ConstantTimeEquals(derived, x))
                {
                    throw new CryptographicException("Ed25519 JWK private seed 'd' does not match public key 'x'.");
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(d);
                if (derived is not null)
                {
                    SecureMemoryOperations.SecureClear(derived);
                }
            }
        }

        return x;
    }

    private static byte[] ImportEd25519PrivateKeySeedCore(ParsedJwk jwk)
    {
        var kty = RequireNonEmpty(jwk.Kty, "kty");
        if (!string.Equals(kty, "OKP", StringComparison.Ordinal))
        {
            throw new CryptographicException($"Expected JWK key type 'OKP' for Ed25519, got '{kty}'.");
        }

        var crv = RequireNonEmpty(jwk.Crv, "crv");
        if (!string.Equals(crv, "Ed25519", StringComparison.Ordinal))
        {
            throw new CryptographicException($"Unsupported OKP curve '{crv}'. Only 'Ed25519' is supported.");
        }

        var xStr = RequireNonEmpty(jwk.X, "x");
        var x = JwkJsonCodec.DecodeBase64UrlStrict(xStr, "x");
        if (x.Length != Ed25519Core.PUBLIC_KEY_SIZE)
        {
            throw new CryptographicException(
                $"Ed25519 JWK 'x' length must be exactly {Ed25519Core.PUBLIC_KEY_SIZE} bytes, got {x.Length} bytes.");
        }

        if (jwk.D is null)
        {
            throw new CryptographicException("Ed25519 JWK does not contain private key parameter 'd'.");
        }

        var d = JwkJsonCodec.DecodeBase64UrlStrict(jwk.D, "d");
        byte[]? derived = null;
        try
        {
            if (d.Length != Ed25519Core.PRIVATE_KEY_SIZE)
            {
                throw new CryptographicException(
                    $"Ed25519 JWK 'd' length must be exactly {Ed25519Core.PRIVATE_KEY_SIZE} bytes, got {d.Length} bytes.");
            }

            var impl = new Ed25519Impl();
            if (!impl.IsCanonicalPublicKey(x))
            {
                throw new CryptographicException("Ed25519 JWK public key 'x' is not a canonical point encoding.");
            }

            derived = impl.DerivePublicKey(d);
            if (!SecureMemoryOperations.ConstantTimeEquals(derived, x))
            {
                throw new CryptographicException("Ed25519 JWK private seed 'd' does not match public key 'x'.");
            }

            var result = d;
            d = null!;
            return result;
        }
        finally
        {
            if (d is not null)
            {
                SecureMemoryOperations.SecureClear(d);
            }

            if (derived is not null)
            {
                SecureMemoryOperations.SecureClear(derived);
            }
        }
    }

    private static byte[] ImportEd25519Pkcs8(ParsedJwk jwk)
    {
        var seed = ImportEd25519PrivateKeySeedCore(jwk);
        try
        {
            return Ed25519Core.ExportPkcs8PrivateKey(seed);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    private static byte[] ImportRsaSpki(ParsedJwk jwk)
    {
        ValidateRsaJwk(
            jwk,
            requirePrivateKey: false,
            out var n,
            out var e,
            out var d,
            out var p,
            out var q,
            out var dp,
            out var dq,
            out var qi);
        try
        {
            var rsaParams = new RSAParameters { Modulus = n, Exponent = e };
            return Asn1KeyCodec.EncodeRsaSubjectPublicKeyInfo(rsaParams);
        }
        finally
        {
            ClearBuffers(d, p, q, dp, dq, qi);
        }
    }

    private static byte[] ImportRsaPkcs8(ParsedJwk jwk)
    {
        ValidateRsaJwk(
            jwk,
            requirePrivateKey: true,
            out var n,
            out var e,
            out var d,
            out var p,
            out var q,
            out var dp,
            out var dq,
            out var qi);
        try
        {
            var rsaParams = new RSAParameters
            {
                Modulus = n,
                Exponent = e,
                D = d,
                P = p,
                Q = q,
                DP = dp,
                DQ = dq,
                InverseQ = qi
            };
            return Asn1KeyCodec.EncodeRsaPkcs8PrivateKey(rsaParams);
        }
        finally
        {
            ClearBuffers(d, p, q, dp, dq, qi);
        }
    }

    private static void ValidateRsaJwk(
        ParsedJwk jwk,
        bool requirePrivateKey,
        out byte[] n,
        out byte[] e,
        out byte[]? d,
        out byte[]? p,
        out byte[]? q,
        out byte[]? dp,
        out byte[]? dq,
        out byte[]? qi)
    {
        if (jwk.HasOth)
        {
            throw new CryptographicException("Multi-prime RSA JWK parameter 'oth' is not supported.");
        }

        n = DecodeBase64UrlUIntStrict(RequireNonEmpty(jwk.N, "n"), "n");
        e = DecodeBase64UrlUIntStrict(RequireNonEmpty(jwk.E, "e"), "e");

        var bitLength = GetUnsignedBitLength(n);
        if (bitLength < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new CryptographicException(
                $"RSA JWK key size {bitLength} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.");
        }

        if (bitLength > InputValidator.MAX_KEY_SIZE_BITS)
        {
            throw new CryptographicException(
                $"RSA JWK key size {bitLength} bits exceeds the maximum supported {InputValidator.MAX_KEY_SIZE_BITS} bits.");
        }

        ValidateRsaExponent(e);

        var privateCount =
            (jwk.D is not null ? 1 : 0) +
            (jwk.P is not null ? 1 : 0) +
            (jwk.Q is not null ? 1 : 0) +
            (jwk.Dp is not null ? 1 : 0) +
            (jwk.Dq is not null ? 1 : 0) +
            (jwk.Qi is not null ? 1 : 0);

        d = null;
        p = null;
        q = null;
        dp = null;
        dq = null;
        qi = null;

        if (privateCount == 0)
        {
            if (requirePrivateKey)
            {
                throw new CryptographicException("RSA JWK does not contain private key CRT parameters.");
            }

            return;
        }

        if (privateCount != 6)
        {
            throw new CryptographicException(
                "Partial RSA private key parameters are not allowed; all of 'd', 'p', 'q', 'dp', 'dq', and 'qi' must be present together.");
        }

        try
        {
            d = DecodeBase64UrlUIntStrict(jwk.D!, "d");
            p = DecodeBase64UrlUIntStrict(jwk.P!, "p");
            q = DecodeBase64UrlUIntStrict(jwk.Q!, "q");
            dp = DecodeBase64UrlUIntStrict(jwk.Dp!, "dp");
            dq = DecodeBase64UrlUIntStrict(jwk.Dq!, "dq");
            qi = DecodeBase64UrlUIntStrict(jwk.Qi!, "qi");

            var modLen = n.Length;
            var halfLen = (modLen + 1) / 2;
            if (d.Length > modLen)
            {
                throw new CryptographicException("RSA JWK private exponent 'd' exceeds modulus length.");
            }

            if (p.Length > halfLen || q.Length > halfLen || dp.Length > halfLen || dq.Length > halfLen || qi.Length > halfLen)
            {
                throw new CryptographicException("RSA JWK CRT parameter exceeds half modulus length.");
            }

            ValidateRsaCrtConsistency(n, e, d, p, q, dp, dq, qi);
        }
        catch
        {
            ClearBuffers(d, p, q, dp, dq, qi);
            d = p = q = dp = dq = qi = null;
            throw;
        }
    }

    private static byte[] ImportMlDsaPublicKeyCore(ParsedJwk jwk, out MLDsaSecurityLevel level)
    {
        var kty = RequireNonEmpty(jwk.Kty, "kty");
        if (!string.Equals(kty, "AKP", StringComparison.Ordinal))
        {
            throw new CryptographicException($"Expected JWK key type 'AKP' for ML-DSA, got '{kty}'.");
        }

        var alg = RequireNonEmpty(jwk.Alg, "alg");
        level = AlgToMlDsaLevel(alg);
        var expectedPubLen = GetMlDsaPublicKeySize(level);

        var pubStr = RequireNonEmpty(jwk.Pub, "pub");
        var pub = JwkJsonCodec.DecodeBase64UrlStrict(pubStr, "pub");
        if (pub.Length != expectedPubLen)
        {
            throw new CryptographicException(
                $"AKP JWK 'pub' length {pub.Length} bytes does not match {alg} expected length {expectedPubLen} bytes.");
        }

        if (jwk.Priv is not null)
        {
            var priv = JwkJsonCodec.DecodeBase64UrlStrict(jwk.Priv, "priv");
            try
            {
                if (priv.Length != MlDsaSeedSize)
                {
                    throw new CryptographicException(
                        $"AKP JWK 'priv' seed length must be exactly {MlDsaSeedSize} bytes, got {priv.Length} bytes.");
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(priv);
            }
        }

        return pub;
    }

    private static byte[] ImportMlDsaPrivateSeedCore(ParsedJwk jwk, out MLDsaSecurityLevel level)
    {
        var kty = RequireNonEmpty(jwk.Kty, "kty");
        if (!string.Equals(kty, "AKP", StringComparison.Ordinal))
        {
            throw new CryptographicException($"Expected JWK key type 'AKP' for ML-DSA, got '{kty}'.");
        }

        var alg = RequireNonEmpty(jwk.Alg, "alg");
        level = AlgToMlDsaLevel(alg);
        var expectedPubLen = GetMlDsaPublicKeySize(level);

        var pubStr = RequireNonEmpty(jwk.Pub, "pub");
        var pub = JwkJsonCodec.DecodeBase64UrlStrict(pubStr, "pub");
        if (pub.Length != expectedPubLen)
        {
            throw new CryptographicException(
                $"AKP JWK 'pub' length {pub.Length} bytes does not match {alg} expected length {expectedPubLen} bytes.");
        }

        if (jwk.Priv is null)
        {
            throw new CryptographicException("AKP JWK does not contain private key parameter 'priv'.");
        }

        var priv = JwkJsonCodec.DecodeBase64UrlStrict(jwk.Priv, "priv");
        try
        {
            if (priv.Length != MlDsaSeedSize)
            {
                throw new CryptographicException(
                    $"AKP JWK 'priv' seed length must be exactly {MlDsaSeedSize} bytes, got {priv.Length} bytes.");
            }

            var result = priv;
            priv = null!;
            return result;
        }
        finally
        {
            if (priv is not null)
            {
                SecureMemoryOperations.SecureClear(priv);
            }
        }
    }

    private static byte[] ImportMlDsaPkcs8(ParsedJwk jwk)
    {
        var seed = ImportMlDsaPrivateSeedCore(jwk, out var level);
        try
        {
            return EncodeMlDsaPkcs8PrivateKey(seed, level);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(seed);
        }
    }

    private static string ExportMlDsaPublicKeyJwkCore(
        ReadOnlySpan<byte> rawPublicKey,
        MLDsaSecurityLevel level,
        string? kid,
        string? use)
    {
        var alg = MlDsaLevelToAlg(level);
        using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: false);
        writer.WriteString("kty", "AKP");
        writer.WriteString("alg", alg);
        writer.WriteBase64Url("pub", rawPublicKey, isSensitive: false);
        WriteOptionalMetadata(writer, use, alg: null, kid);
        return writer.FinishAndGetString();
    }

    private static string ExportMlDsaPrivateKeyJwkCore(
        ReadOnlySpan<byte> rawPublicKey,
        ReadOnlySpan<byte> privateSeed,
        MLDsaSecurityLevel level,
        string? kid,
        string? use)
    {
        var alg = MlDsaLevelToAlg(level);
        using var writer = new JwkJsonCodec.JwkObjectWriter(containsSensitiveMaterial: true);
        writer.WriteString("kty", "AKP");
        writer.WriteString("alg", alg);
        writer.WriteBase64Url("pub", rawPublicKey, isSensitive: false);
        writer.WriteBase64Url("priv", privateSeed, isSensitive: true);
        WriteOptionalMetadata(writer, use, alg: null, kid);
        return writer.FinishAndGetString();
    }

    private static byte[] EncodeMlDsaSubjectPublicKeyInfo(ReadOnlySpan<byte> rawPublicKey, MLDsaSecurityLevel level)
    {
        var expectedLen = GetMlDsaPublicKeySize(level);
        if (rawPublicKey.Length != expectedLen)
        {
            throw new CryptographicException(
                $"ML-DSA public key length {rawPublicKey.Length} does not match expected {expectedLen} bytes.");
        }

        var oid = MlDsaLevelToOid(level);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }

            writer.WriteBitString(rawPublicKey, unusedBitCount: 0);
        }

        return writer.Encode();
    }

    private static byte[] DecodeMlDsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki, out MLDsaSecurityLevel level)
    {
        var rented = ArrayPool<byte>.Shared.Rent(spki.Length);
        try
        {
            spki.CopyTo(rented);
            var reader = new AsnReader(rented.AsMemory(0, spki.Length), AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("ML-DSA SubjectPublicKeyInfo contains trailing bytes.");
            }

            var algReader = seqReader.ReadSequence();
            var oid = algReader.ReadObjectIdentifier();
            algReader.ThrowIfNotEmpty();

            if (!TryMlDsaOidToLevel(oid, out level))
            {
                throw new CryptographicException($"Unsupported ML-DSA SPKI OID '{oid}'.");
            }

            if (!seqReader.TryReadPrimitiveBitString(out var unusedBitCount, out var pubBits))
            {
                throw new CryptographicException("ML-DSA SubjectPublicKeyInfo BIT STRING must be primitive DER.");
            }

            if (unusedBitCount != 0)
            {
                throw new CryptographicException($"ML-DSA SubjectPublicKeyInfo BIT STRING must have 0 unused bits, got {unusedBitCount}.");
            }

            seqReader.ThrowIfNotEmpty();

            var expectedLen = GetMlDsaPublicKeySize(level);
            if (pubBits.Length != expectedLen)
            {
                throw new CryptographicException(
                    $"ML-DSA SPKI public key length {pubBits.Length} does not match expected {expectedLen} bytes.");
            }

            return pubBits.ToArray();
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid ML-DSA SubjectPublicKeyInfo ASN.1 DER encoding.", ex);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static byte[] EncodeMlDsaPkcs8PrivateKey(ReadOnlySpan<byte> seed, MLDsaSecurityLevel level)
    {
        if (seed.Length != MlDsaSeedSize)
        {
            throw new CryptographicException($"ML-DSA private seed must be exactly {MlDsaSeedSize} bytes.");
        }

        var oid = MlDsaLevelToOid(level);
        Span<byte> inner = stackalloc byte[2 + MlDsaSeedSize];
        try
        {
            // RFC 9881 §6: ML-DSA-PrivateKey ::= seed [0] IMPLICIT OCTET STRING (SIZE (32))
            inner[0] = 0x80;
            inner[1] = MlDsaSeedSize;
            seed.CopyTo(inner.Slice(2));

            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                }

                writer.WriteOctetString(inner);
            }

            return writer.Encode();
        }
        finally
        {
            SecureMemoryOperations.SecureClear(inner);
        }
    }

    private static void DecodeMlDsaPkcs8PrivateKey(
        ReadOnlySpan<byte> pkcs8,
        Span<byte> seedDestination,
        out MLDsaSecurityLevel level,
        out byte[]? embeddedPublicKey)
    {
        var rented = ArrayPool<byte>.Shared.Rent(pkcs8.Length);
        try
        {
            pkcs8.CopyTo(rented);
            var reader = new AsnReader(rented.AsMemory(0, pkcs8.Length), AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("ML-DSA PKCS#8 PrivateKeyInfo contains trailing bytes.");
            }

            if (!seqReader.TryReadInt32(out var version) || version is not (0 or 1))
            {
                throw new CryptographicException("ML-DSA PKCS#8 PrivateKeyInfo version must be 0 or 1.");
            }

            var algReader = seqReader.ReadSequence();
            var oid = algReader.ReadObjectIdentifier();
            algReader.ThrowIfNotEmpty();

            if (!TryMlDsaOidToLevel(oid, out level))
            {
                throw new CryptographicException($"Unsupported ML-DSA PKCS#8 OID '{oid}'.");
            }

            if (!seqReader.TryReadPrimitiveOctetString(out var keyOctets))
            {
                throw new CryptographicException("ML-DSA PKCS#8 privateKey OCTET STRING must be primitive DER.");
            }

            if (seqReader.HasData && seqReader.PeekTag() == Pkcs8AttributesTag)
            {
                _ = seqReader.ReadSetOf(Pkcs8AttributesTag);
            }

            embeddedPublicKey = null;
            if (seqReader.HasData && seqReader.PeekTag() == OneAsymmetricKeyPublicKeyTag)
            {
                if (version != 1)
                {
                    throw new CryptographicException("PKCS#8 publicKey [1] is only permitted in OneAsymmetricKey version 1.");
                }

                if (!seqReader.TryReadPrimitiveBitString(out var unusedBitCount, out var pubBits, OneAsymmetricKeyPublicKeyTag))
                {
                    throw new CryptographicException("ML-DSA PKCS#8 publicKey BIT STRING must be primitive DER.");
                }

                var expectedPubLen = GetMlDsaPublicKeySize(level);
                if (unusedBitCount != 0 || pubBits.Length != expectedPubLen)
                {
                    throw new CryptographicException("Invalid ML-DSA PKCS#8 embedded publicKey length or unused bits.");
                }

                embeddedPublicKey = pubBits.ToArray();
            }

            seqReader.ThrowIfNotEmpty();

            var innerReader = new AsnReader(keyOctets, AsnEncodingRules.DER);
            var innerTag = innerReader.PeekTag();
            if (innerTag == MlDsaSeedTag)
            {
                if (!innerReader.TryReadPrimitiveOctetString(out var seedBytes, MlDsaSeedTag) || seedBytes.Length != MlDsaSeedSize)
                {
                    throw new CryptographicException($"ML-DSA PKCS#8 seed must be exactly {MlDsaSeedSize} bytes.");
                }

                innerReader.ThrowIfNotEmpty();
                seedBytes.Span.CopyTo(seedDestination);
            }
            else if (innerTag == Asn1Tag.Sequence)
            {
                var bothReader = innerReader.ReadSequence();
                innerReader.ThrowIfNotEmpty();

                if (!bothReader.TryReadPrimitiveOctetString(out var seedBytes) || seedBytes.Length != MlDsaSeedSize)
                {
                    throw new CryptographicException($"ML-DSA PKCS#8 'both' seed must be exactly {MlDsaSeedSize} bytes.");
                }

                var expectedExpandedLen = GetMlDsaExpandedKeySize(level);
                if (!bothReader.TryReadPrimitiveOctetString(out var expandedBytes) || expandedBytes.Length != expectedExpandedLen)
                {
                    throw new CryptographicException(
                        $"ML-DSA PKCS#8 'both' expandedKey must be exactly {expectedExpandedLen} bytes.");
                }

                bothReader.ThrowIfNotEmpty();
                seedBytes.Span.CopyTo(seedDestination);
            }
            else if (innerTag == Asn1Tag.PrimitiveOctetString)
            {
                throw new CryptographicException(
                    "ML-DSA PKCS#8 private key contains only an expanded private key without a 32-byte seed, which cannot be exported as an RFC 9864 AKP JWK 'priv' seed.");
            }
            else
            {
                throw new CryptographicException("Unsupported ML-DSA-PrivateKey ASN.1 CHOICE encoding.");
            }
        }
        catch (AsnContentException ex)
        {
            seedDestination.Clear();
            throw new CryptographicException("Invalid ML-DSA PKCS#8 PrivateKeyInfo ASN.1 DER encoding.", ex);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, pkcs8.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static byte[] DeriveMlDsaPublicKeyIfSupported(ReadOnlySpan<byte> seed, MLDsaSecurityLevel level)
    {
#if NET10_0_OR_GREATER
        if (SystemMLDsa.IsSupported)
        {
            var algorithm = level switch
            {
                MLDsaSecurityLevel.MLDsa44 => MLDsaAlgorithm.MLDsa44,
                MLDsaSecurityLevel.MLDsa65 => MLDsaAlgorithm.MLDsa65,
                MLDsaSecurityLevel.MLDsa87 => MLDsaAlgorithm.MLDsa87,
                _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
            };

            using var key = SystemMLDsa.ImportMLDsaPrivateSeed(algorithm, seed);
            return key.ExportMLDsaPublicKey();
        }
#endif
        var parameters = level switch
        {
            MLDsaSecurityLevel.MLDsa44 => ManagedMLDsa.Parameters.MLDsa44,
            MLDsaSecurityLevel.MLDsa65 => ManagedMLDsa.Parameters.MLDsa65,
            MLDsaSecurityLevel.MLDsa87 => ManagedMLDsa.Parameters.MLDsa87,
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
        };

        var publicKey = new byte[parameters.PublicKeySize];
        var rentedSecretKey = ArrayPool<byte>.Shared.Rent(parameters.PrivateKeySize);
        try
        {
            ManagedMLDsa.KeyGenInternal(parameters, seed, publicKey, rentedSecretKey.AsSpan(0, parameters.PrivateKeySize));
            return publicKey;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rentedSecretKey.AsSpan(0, parameters.PrivateKeySize));
            ArrayPool<byte>.Shared.Return(rentedSecretKey);
        }
    }

    private static void InspectSpkiAlgorithm(ReadOnlySpan<byte> spki, out string algOid, out string? curveOid)
    {
        var rented = ArrayPool<byte>.Shared.Rent(spki.Length);
        try
        {
            spki.CopyTo(rented);
            var reader = new AsnReader(rented.AsMemory(0, spki.Length), AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("SubjectPublicKeyInfo contains trailing bytes.");
            }

            var algReader = seqReader.ReadSequence();
            algOid = algReader.ReadObjectIdentifier();
            curveOid = null;
            if (string.Equals(algOid, Asn1KeyCodec.EcPublicKeyOid, StringComparison.Ordinal))
            {
                if (!algReader.HasData || algReader.PeekTag() != Asn1Tag.ObjectIdentifier)
                {
                    throw new CryptographicException("EC SubjectPublicKeyInfo must specify a named curve OID.");
                }

                curveOid = algReader.ReadObjectIdentifier();
                algReader.ThrowIfNotEmpty();
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid SubjectPublicKeyInfo ASN.1 DER encoding.", ex);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static void InspectPkcs8Algorithm(ReadOnlySpan<byte> pkcs8, out string algOid, out string? curveOid)
    {
        var rented = ArrayPool<byte>.Shared.Rent(pkcs8.Length);
        try
        {
            pkcs8.CopyTo(rented);
            var reader = new AsnReader(rented.AsMemory(0, pkcs8.Length), AsnEncodingRules.DER);
            var seqReader = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("PKCS#8 PrivateKeyInfo contains trailing bytes.");
            }

            if (!seqReader.TryReadInt32(out var version) || version is not (0 or 1))
            {
                throw new CryptographicException("PKCS#8 PrivateKeyInfo version must be 0 or 1.");
            }

            var algReader = seqReader.ReadSequence();
            algOid = algReader.ReadObjectIdentifier();
            curveOid = null;
            if (string.Equals(algOid, Asn1KeyCodec.EcPublicKeyOid, StringComparison.Ordinal))
            {
                if (!algReader.HasData || algReader.PeekTag() != Asn1Tag.ObjectIdentifier)
                {
                    throw new CryptographicException("EC PKCS#8 PrivateKeyInfo must specify a named curve OID.");
                }

                curveOid = algReader.ReadObjectIdentifier();
                algReader.ThrowIfNotEmpty();
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo ASN.1 DER encoding.", ex);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, pkcs8.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static void ValidateEcPointOnCurve(ReadOnlySpan<byte> xBytes, ReadOnlySpan<byte> yBytes, int curveSizeBits)
    {
        GetNistCurveParameters(curveSizeBits, out var p, out var b, out _);

        var x = FromBigEndianUnsigned(xBytes, isSensitive: false);
        var y = FromBigEndianUnsigned(yBytes, isSensitive: false);

        if (x < BigInteger.Zero || x >= p || y < BigInteger.Zero || y >= p)
        {
            throw new CryptographicException($"EC point coordinates are out of field range for P-{curveSizeBits}.");
        }

        // NIST short Weierstrass curve: y^2 === x^3 - 3x + b (mod p)
        var lhs = BigInteger.ModPow(y, 2, p);
        var xCubed = BigInteger.ModPow(x, 3, p);
        var rhs = (xCubed - (3 * x) + b) % p;
        if (rhs.Sign < 0)
        {
            rhs += p;
        }

        if (lhs != rhs)
        {
            throw new CryptographicException($"EC public key point does not lie on NIST curve P-{curveSizeBits}.");
        }
    }

    private static void ValidateEcScalarInRange(ReadOnlySpan<byte> dBytes, int curveSizeBits)
    {
        GetNistCurveParameters(curveSizeBits, out _, out _, out var n);
        var d = FromBigEndianUnsigned(dBytes, isSensitive: true);
        if (d <= BigInteger.Zero || d >= n)
        {
            throw new CryptographicException($"EC private scalar 'd' is out of valid range [1, n-1] for P-{curveSizeBits}.");
        }
    }

    private static (byte[] X, byte[] Y) DeriveEcPublicPoint(byte[] dBytes, int curveSizeBits)
    {
        var coordLen = Asn1KeyCodec.GetCurveCoordinateLength(curveSizeBits);
        var paddedD = LeftPadCopy(dBytes, coordLen);
        try
        {
            var ecParams = new ECParameters
            {
                Curve = EccCurveSelector.GetECCurve(curveSizeBits),
                D = paddedD
            };

            using var ecdsa = ECDsa.Create(ecParams);
            var pub = ecdsa.ExportParameters(includePrivateParameters: false);
            var x = LeftPadCopy(pub.Q.X!, coordLen);
            var y = LeftPadCopy(pub.Q.Y!, coordLen);
            ValidateEcPointOnCurve(x, y, curveSizeBits);
            return (x, y);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(paddedD);
        }
    }

    private static void VerifyEcPrivateKeyMatchesPublicPoint(
        byte[] dBytes,
        ReadOnlySpan<byte> expectedX,
        ReadOnlySpan<byte> expectedY,
        int curveSizeBits)
    {
        var (derivedX, derivedY) = DeriveEcPublicPoint(dBytes, curveSizeBits);
        if (!SecureMemoryOperations.ConstantTimeEquals(derivedX, expectedX) ||
            !SecureMemoryOperations.ConstantTimeEquals(derivedY, expectedY))
        {
            throw new CryptographicException(
                $"EC private scalar 'd' does not match public key point (x, y) for P-{curveSizeBits}.");
        }
    }

    private static void ValidateRsaExponent(ReadOnlySpan<byte> exponent)
    {
        if (exponent.IsEmpty || (exponent.Length == 1 && exponent[0] < 3) || (exponent[exponent.Length - 1] & 1) == 0)
        {
            throw new CryptographicException("RSA public exponent 'e' must be an odd integer greater than or equal to 3.");
        }
    }

    private static void ValidateRsaCrtConsistency(
        ReadOnlySpan<byte> nBytes,
        ReadOnlySpan<byte> eBytes,
        ReadOnlySpan<byte> dBytes,
        ReadOnlySpan<byte> pBytes,
        ReadOnlySpan<byte> qBytes,
        ReadOnlySpan<byte> dpBytes,
        ReadOnlySpan<byte> dqBytes,
        ReadOnlySpan<byte> qiBytes)
    {
        var n = FromBigEndianUnsigned(nBytes, isSensitive: false);
        var e = FromBigEndianUnsigned(eBytes, isSensitive: false);
        var d = FromBigEndianUnsigned(dBytes, isSensitive: true);
        var p = FromBigEndianUnsigned(pBytes, isSensitive: true);
        var q = FromBigEndianUnsigned(qBytes, isSensitive: true);
        var dp = FromBigEndianUnsigned(dpBytes, isSensitive: true);
        var dq = FromBigEndianUnsigned(dqBytes, isSensitive: true);
        var qi = FromBigEndianUnsigned(qiBytes, isSensitive: true);

        if (p <= BigInteger.One || q <= BigInteger.One || p * q != n)
        {
            throw new CryptographicException("RSA private key factors 'p' and 'q' do not multiply to modulus 'n'.");
        }

        var pMinus1 = p - BigInteger.One;
        var qMinus1 = q - BigInteger.One;

        if ((e * d) % pMinus1 != BigInteger.One || (e * d) % qMinus1 != BigInteger.One)
        {
            throw new CryptographicException("RSA private exponent 'd' is inconsistent with public exponent 'e' and factors 'p', 'q'.");
        }

        if (d % pMinus1 != dp || d % qMinus1 != dq)
        {
            throw new CryptographicException("RSA CRT exponents 'dp' or 'dq' are inconsistent with 'd', 'p', and 'q'.");
        }

        if ((qi * q) % p != BigInteger.One)
        {
            throw new CryptographicException("RSA CRT coefficient 'qi' is inconsistent with 'p' and 'q'.");
        }
    }

    private static byte[] DecodeBase64UrlUIntStrict(string value, string fieldName)
    {
        var bytes = JwkJsonCodec.DecodeBase64UrlStrict(value, fieldName);
        if (bytes.Length == 0 || bytes[0] == 0)
        {
            throw new CryptographicException(
                $"JWK Base64urlUInt parameter '{fieldName}' must be positive and use minimal big-endian encoding without leading zero octets.");
        }

        return bytes;
    }

    private static byte[] DecodeBase64UrlUIntStrict(ReadOnlySpan<byte> utf8Value, string fieldName)
    {
        var bytes = JwkJsonCodec.DecodeBase64UrlStrict(utf8Value, fieldName);
        if (bytes.Length == 0 || bytes[0] == 0)
        {
            SecureMemoryOperations.SecureClear(bytes);
            throw new CryptographicException(
                $"JWK Base64urlUInt parameter '{fieldName}' must be positive and use minimal big-endian encoding without leading zero octets.");
        }

        return bytes;
    }

    private static void WriteOptionalMetadata(JwkJsonCodec.JwkObjectWriter writer, string? use, string? alg, string? kid)
    {
        if (use is not null)
        {
            writer.WriteString("use", use);
        }

        if (alg is not null)
        {
            writer.WriteString("alg", alg);
        }

        if (kid is not null)
        {
            writer.WriteString("kid", kid);
        }
    }

    private static void ValidateEcAlgCompatibility(string? alg, string crv, bool throwArgumentException)
    {
        if (alg is null)
        {
            return;
        }

        var expectedCrv = alg switch
        {
            "ES256" => "P-256",
            "ES384" => "P-384",
            "ES512" => "P-521",
            _ => null
        };

        if (expectedCrv is not null && !string.Equals(expectedCrv, crv, StringComparison.Ordinal))
        {
            var message = $"EC algorithm '{alg}' requires curve '{expectedCrv}', but key uses curve '{crv}'.";
            if (throwArgumentException)
            {
                throw new ArgumentException(message, nameof(alg));
            }

            throw new CryptographicException(message);
        }
    }

    private static string RequireNonEmpty(string? value, string fieldName)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new CryptographicException($"Required JWK parameter '{fieldName}' is missing or empty.");
        }

        return value!;
    }

    private static int CurveNameToBits(string crv) => crv switch
    {
        "P-256" => 256,
        "P-384" => 384,
        "P-521" => 521,
        _ => throw new CryptographicException($"Unsupported EC curve '{crv}'. Supported curves are P-256, P-384, and P-521.")
    };

    private static string CurveBitsToName(int curveSizeBits) => curveSizeBits switch
    {
        256 => "P-256",
        384 => "P-384",
        521 => "P-521",
        _ => throw new CryptographicException($"Unsupported EC curve size {curveSizeBits} bits.")
    };

    private static int CurveOidToBits(string? oid) => oid switch
    {
        Asn1KeyCodec.NistP256Oid => 256,
        Asn1KeyCodec.NistP384Oid => 384,
        Asn1KeyCodec.NistP521Oid => 521,
        _ => throw new CryptographicException($"Unsupported EC named curve OID '{oid}'.")
    };

    private static void GetNistCurveParameters(int curveSizeBits, out BigInteger p, out BigInteger b, out BigInteger n)
    {
        switch (curveSizeBits)
        {
            case 256:
                p = P256P;
                b = P256B;
                n = P256N;
                return;
            case 384:
                p = P384P;
                b = P384B;
                n = P384N;
                return;
            case 521:
                p = P521P;
                b = P521B;
                n = P521N;
                return;
            default:
                throw new CryptographicException($"Unsupported EC curve size {curveSizeBits} bits.");
        }
    }

    private static void ValidateMlDsaLevel(MLDsaSecurityLevel level)
    {
        if (level is not (MLDsaSecurityLevel.MLDsa44 or MLDsaSecurityLevel.MLDsa65 or MLDsaSecurityLevel.MLDsa87))
        {
            throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.");
        }
    }

    private static bool TryMlDsaOidToLevel(string oid, out MLDsaSecurityLevel level)
    {
        switch (oid)
        {
            case MlDsa44Oid:
                level = MLDsaSecurityLevel.MLDsa44;
                return true;
            case MlDsa65Oid:
                level = MLDsaSecurityLevel.MLDsa65;
                return true;
            case MlDsa87Oid:
                level = MLDsaSecurityLevel.MLDsa87;
                return true;
            default:
                level = default;
                return false;
        }
    }

    private static string MlDsaLevelToOid(MLDsaSecurityLevel level) => level switch
    {
        MLDsaSecurityLevel.MLDsa44 => MlDsa44Oid,
        MLDsaSecurityLevel.MLDsa65 => MlDsa65Oid,
        MLDsaSecurityLevel.MLDsa87 => MlDsa87Oid,
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
    };

    private static string MlDsaLevelToAlg(MLDsaSecurityLevel level) => level switch
    {
        MLDsaSecurityLevel.MLDsa44 => "ML-DSA-44",
        MLDsaSecurityLevel.MLDsa65 => "ML-DSA-65",
        MLDsaSecurityLevel.MLDsa87 => "ML-DSA-87",
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
    };

    private static MLDsaSecurityLevel AlgToMlDsaLevel(string alg) => alg switch
    {
        "ML-DSA-44" => MLDsaSecurityLevel.MLDsa44,
        "ML-DSA-65" => MLDsaSecurityLevel.MLDsa65,
        "ML-DSA-87" => MLDsaSecurityLevel.MLDsa87,
        _ => throw new CryptographicException($"Unsupported AKP algorithm '{alg}'. Supported algorithms are ML-DSA-44, ML-DSA-65, and ML-DSA-87.")
    };

    private static int GetMlDsaPublicKeySize(MLDsaSecurityLevel level) => level switch
    {
        MLDsaSecurityLevel.MLDsa44 => MlDsa44PublicKeySize,
        MLDsaSecurityLevel.MLDsa65 => MlDsa65PublicKeySize,
        MLDsaSecurityLevel.MLDsa87 => MlDsa87PublicKeySize,
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
    };

    private static int GetMlDsaExpandedKeySize(MLDsaSecurityLevel level) => level switch
    {
        MLDsaSecurityLevel.MLDsa44 => MlDsa44ExpandedKeySize,
        MLDsaSecurityLevel.MLDsa65 => MlDsa65ExpandedKeySize,
        MLDsaSecurityLevel.MLDsa87 => MlDsa87ExpandedKeySize,
        _ => throw new ArgumentOutOfRangeException(nameof(level), level, "Unknown ML-DSA security level.")
    };

    private static BigInteger FromBigEndianUnsigned(ReadOnlySpan<byte> bigEndian, bool isSensitive)
    {
        var littleEndian = new byte[bigEndian.Length + 1];
        try
        {
            for (var i = 0; i < bigEndian.Length; i++)
            {
                littleEndian[i] = bigEndian[bigEndian.Length - 1 - i];
            }

            littleEndian[bigEndian.Length] = 0x00;
            return new BigInteger(littleEndian);
        }
        finally
        {
            if (isSensitive)
            {
                SecureMemoryOperations.SecureClear(littleEndian);
            }
        }
    }

    private static BigInteger ParseHexUnsigned(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
        {
            var hi = ParseHexNibble(hex[i * 2]);
            var lo = ParseHexNibble(hex[(i * 2) + 1]);
            bytes[i] = (byte)((hi << 4) | lo);
        }

        return FromBigEndianUnsigned(bytes, isSensitive: false);
    }

    private static int ParseHexNibble(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'A' and <= 'F' => c - 'A' + 10,
        >= 'a' and <= 'f' => c - 'a' + 10,
        _ => throw new FormatException($"Invalid hex character '{c}'.")
    };

    private static ReadOnlySpan<byte> StripLeadingZeros(ReadOnlySpan<byte> bytes)
    {
        var i = 0;
        while (i < bytes.Length - 1 && bytes[i] == 0)
        {
            i++;
        }

        return bytes.Slice(i);
    }

    private static int GetUnsignedBitLength(ReadOnlySpan<byte> unsignedBigEndian)
    {
        var stripped = StripLeadingZeros(unsignedBigEndian);
        if (stripped.Length == 0 || (stripped.Length == 1 && stripped[0] == 0))
        {
            return 0;
        }

        var topBits = 0;
        var leading = stripped[0];
        while (leading != 0)
        {
            topBits++;
            leading >>= 1;
        }

        return ((stripped.Length - 1) * 8) + topBits;
    }

    private static byte[] LeftPadCopy(ReadOnlySpan<byte> source, int targetLength)
    {
        if (source.Length > targetLength)
        {
            throw new CryptographicException($"Buffer length {source.Length} exceeds expected {targetLength} bytes.");
        }

        var result = new byte[targetLength];
        CopyLeftPadded(source, result);
        return result;
    }

    private static void CopyLeftPadded(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        destination.Clear();
        source.CopyTo(destination.Slice(destination.Length - source.Length));
    }

    private static void ClearBuffers(params byte[]?[] buffers)
    {
        foreach (var buffer in buffers)
        {
            if (buffer is not null)
            {
                SecureMemoryOperations.SecureClear(buffer);
            }
        }
    }
}
#if NET10_0_OR_GREATER
#if !NET11_0_OR_GREATER
#pragma warning restore SYSLIB5006
#endif
#endif
