using System.Formats.Asn1;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Common;

/// <summary>
/// Format of an ECDSA private key encoded in ASN.1 DER.
/// </summary>
internal enum EcPrivateKeyFormat
{
    /// <summary>RFC 5208 PKCS#8 PrivateKeyInfo wrapping an RFC 5915 ECPrivateKey.</summary>
    Pkcs8,

    /// <summary>RFC 5915 / SEC1 standalone ECPrivateKey.</summary>
    Sec1
}

/// <summary>
/// Pure-managed strict ASN.1 DER codec for RFC 5280 SPKI, RFC 5208 PKCS#8, and RFC 5915 SEC1 keys.
/// </summary>
internal static class Asn1KeyCodec
{
    /// <summary>OID for rsaEncryption (PKCS#1 / RFC 3279 / RFC 8017).</summary>
    public const string RsaEncryptionOid = "1.2.840.113549.1.1.1";

    /// <summary>OID for id-ecPublicKey (RFC 5480).</summary>
    public const string EcPublicKeyOid = "1.2.840.10045.2.1";

    /// <summary>OID for NIST P-256 / secp256r1 / prime256v1.</summary>
    public const string NistP256Oid = "1.2.840.10045.3.1.7";

    /// <summary>OID for NIST P-384 / secp384r1.</summary>
    public const string NistP384Oid = "1.3.132.0.34";

    /// <summary>OID for NIST P-521 / secp521r1.</summary>
    public const string NistP521Oid = "1.3.132.0.35";

    private static readonly Asn1Tag Pkcs8AttributesTag = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag EcParametersTag = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag EcPublicKeyTag = new(TagClass.ContextSpecific, 1, isConstructed: true);

    // Pre-encoded DER OID value bytes (without 0x06 tag and length) for zero-allocation SequenceEqual comparisons.
    private static ReadOnlySpan<byte> RsaEncryptionOidContent => [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    private static ReadOnlySpan<byte> EcPublicKeyOidContent => [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    private static ReadOnlySpan<byte> NistP256OidContent => [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    private static ReadOnlySpan<byte> NistP384OidContent => [0x2B, 0x81, 0x04, 0x00, 0x22];
    private static ReadOnlySpan<byte> NistP521OidContent => [0x2B, 0x81, 0x04, 0x00, 0x23];

    // Canonical RFC 5280 DER SPKI prefixes up to and including the uncompressed point marker 0x04.
    private static ReadOnlySpan<byte> EcdsaP256SpkiPrefix =>
    [
        0x30, 0x59,
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00, 0x04
    ];

    private static ReadOnlySpan<byte> EcdsaP384SpkiPrefix =>
    [
        0x30, 0x76,
        0x30, 0x10,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22,
        0x03, 0x62, 0x00, 0x04
    ];

    private static ReadOnlySpan<byte> EcdsaP521SpkiPrefix =>
    [
        0x30, 0x81, 0x9B,
        0x30, 0x10,
        0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23,
        0x03, 0x81, 0x86, 0x00, 0x04
    ];

    /// <summary>
    /// Gets the canonical NIST named curve OID for the given curve size in bits.
    /// </summary>
    public static string GetExpectedCurveOid(int curveSizeBits) => curveSizeBits switch
    {
        256 => NistP256Oid,
        384 => NistP384Oid,
        521 => NistP521Oid,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    /// <summary>
    /// Gets the exact coordinate length in bytes for a supported NIST curve.
    /// </summary>
    public static int GetCurveCoordinateLength(int curveSizeBits) => curveSizeBits switch
    {
        256 => 32,
        384 => 48,
        521 => 66,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    /// <summary>
    /// Gets the exact IEEE P1363 signature length (r || s) in bytes for a supported NIST curve.
    /// </summary>
    public static int GetEcdsaSignatureLength(int curveSizeBits) => GetCurveCoordinateLength(curveSizeBits) * 2;

    /// <summary>
    /// Gets the canonical JOSE hash algorithm for a supported NIST curve.
    /// </summary>
    public static HashAlgorithmName GetRecommendedEcdsaHashAlgorithm(int curveSizeBits) => curveSizeBits switch
    {
        256 => HashAlgorithmName.SHA256,
        384 => HashAlgorithmName.SHA384,
        521 => HashAlgorithmName.SHA512,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    /// <summary>
    /// Securely clears all sensitive private RSA parameter buffers.
    /// </summary>
    public static void ClearRsaParameters(ref RSAParameters parameters)
    {
        if (parameters.D is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.D);
            parameters.D = null;
        }

        if (parameters.P is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.P);
            parameters.P = null;
        }

        if (parameters.Q is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.Q);
            parameters.Q = null;
        }

        if (parameters.DP is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.DP);
            parameters.DP = null;
        }

        if (parameters.DQ is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.DQ);
            parameters.DQ = null;
        }

        if (parameters.InverseQ is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.InverseQ);
            parameters.InverseQ = null;
        }
    }

    /// <summary>
    /// Securely clears sensitive private EC parameter buffers.
    /// </summary>
    public static void ClearEcParameters(ref ECParameters parameters)
    {
        if (parameters.D is not null)
        {
            SecureMemoryOperations.SecureClear(parameters.D);
            parameters.D = null;
        }
    }

    /// <summary>
    /// Validates an RSA RFC 5280 SubjectPublicKeyInfo DER buffer without allocating heap objects or key parameter arrays,
    /// returning the validated RSA modulus size in bits.
    /// </summary>
    public static int ValidateRsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki)
    {
        _ = ParseRsaSubjectPublicKeyInfoCore(spki, extractParameters: false, out var modulusBitLength);
        return modulusBitLength;
    }

    /// <summary>
    /// Decodes and strictly validates an RSA RFC 5280 SubjectPublicKeyInfo DER buffer.
    /// </summary>
    public static RSAParameters DecodeRsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki)
    {
        return ParseRsaSubjectPublicKeyInfoCore(spki, extractParameters: true, out _);
    }

    /// <summary>
    /// Validates an RSA RFC 5208 PKCS#8 PrivateKeyInfo DER buffer without allocating heap objects or key parameter arrays,
    /// returning the validated RSA modulus size in bits.
    /// </summary>
    public static int ValidateRsaPkcs8PrivateKey(ReadOnlySpan<byte> pkcs8)
    {
        _ = ParseRsaPkcs8PrivateKeyCore(pkcs8, extractParameters: false, out var modulusBitLength);
        return modulusBitLength;
    }

    /// <summary>
    /// Decodes and strictly validates an RSA RFC 5208 PKCS#8 PrivateKeyInfo DER buffer.
    /// </summary>
    public static RSAParameters DecodeRsaPkcs8PrivateKey(ReadOnlySpan<byte> pkcs8)
    {
        return ParseRsaPkcs8PrivateKeyCore(pkcs8, extractParameters: true, out _);
    }

    /// <summary>
    /// Encodes RSA public parameters into RFC 5280 SubjectPublicKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeRsaSubjectPublicKeyInfo(RSAParameters parameters)
    {
        if (parameters.Modulus is null || parameters.Modulus.Length == 0)
        {
            throw new ArgumentException("RSA modulus is required.", nameof(parameters));
        }

        if (parameters.Exponent is null || parameters.Exponent.Length == 0)
        {
            throw new ArgumentException("RSA public exponent is required.", nameof(parameters));
        }

        var bitLength = GetUnsignedBitLength(parameters.Modulus);
        if (bitLength < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.WeakKeySize,
                $"RSA key size {bitLength} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.",
                actualKeySizeBits: bitLength,
                expectedKeySizeBits: InputValidator.MIN_SECURE_KEY_SIZE_BITS);
        }

        var innerWriter = new AsnWriter(AsnEncodingRules.DER);
        using (innerWriter.PushSequence())
        {
            innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Modulus));
            innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Exponent));
        }

        var rsaPublicKeyBytes = innerWriter.Encode();

        var outerWriter = new AsnWriter(AsnEncodingRules.DER);
        using (outerWriter.PushSequence())
        {
            using (outerWriter.PushSequence())
            {
                outerWriter.WriteObjectIdentifier(RsaEncryptionOid);
                outerWriter.WriteNull();
            }

            outerWriter.WriteBitString(rsaPublicKeyBytes, unusedBitCount: 0);
        }

        return outerWriter.Encode();
    }

    /// <summary>
    /// Encodes RSA private parameters into RFC 5208 PKCS#8 PrivateKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeRsaPkcs8PrivateKey(RSAParameters parameters)
    {
        if (parameters.Modulus is null || parameters.Exponent is null ||
            parameters.D is null || parameters.P is null || parameters.Q is null ||
            parameters.DP is null || parameters.DQ is null || parameters.InverseQ is null)
        {
            throw new ArgumentException("All RSA private CRT parameters are required.", nameof(parameters));
        }

        var bitLength = GetUnsignedBitLength(parameters.Modulus);
        if (bitLength < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.WeakKeySize,
                $"RSA key size {bitLength} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.",
                actualKeySizeBits: bitLength,
                expectedKeySizeBits: InputValidator.MIN_SECURE_KEY_SIZE_BITS);
        }

        var innerWriter = new AsnWriter(AsnEncodingRules.DER);
        byte[]? innerBytes = null;
        try
        {
            using (innerWriter.PushSequence())
            {
                innerWriter.WriteInteger(0);
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Modulus));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Exponent));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.D));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.P));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.Q));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.DP));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.DQ));
                innerWriter.WriteIntegerUnsigned(StripLeadingZeros(parameters.InverseQ));
            }

            innerBytes = new byte[innerWriter.GetEncodedLength()];
            innerWriter.Encode(innerBytes);

            var outerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (outerWriter.PushSequence())
            {
                outerWriter.WriteInteger(0);
                using (outerWriter.PushSequence())
                {
                    outerWriter.WriteObjectIdentifier(RsaEncryptionOid);
                    outerWriter.WriteNull();
                }

                outerWriter.WriteOctetString(innerBytes);
            }

            return outerWriter.Encode();
        }
        finally
        {
            if (innerBytes is not null)
            {
                SecureMemoryOperations.SecureClear(innerBytes);
            }
        }
    }

    /// <summary>
    /// Validates an ECDSA RFC 5280 SubjectPublicKeyInfo DER buffer for the specified NIST curve without heap allocations.
    /// </summary>
    public static void ValidateEcdsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki, int expectedCurveSizeBits)
    {
        _ = ValidateAndExtractEcdsaSpkiPoint(spki, expectedCurveSizeBits, out _);
    }

    /// <summary>
    /// Strictly parses an ECDSA RFC 5280 SubjectPublicKeyInfo DER buffer and extracts its fixed-length big-endian (X, Y) coordinates.
    /// </summary>
    public static (byte[] X, byte[] Y) ExtractEcdsaPublicKeyCoordinates(ReadOnlySpan<byte> spki, int expectedCurveSizeBits)
    {
        var pointSpan = ValidateAndExtractEcdsaSpkiPoint(spki, expectedCurveSizeBits, out var coordLen);
        return (
            pointSpan.Slice(1, coordLen).ToArray(),
            pointSpan.Slice(1 + coordLen, coordLen).ToArray());
    }

    /// <summary>
    /// Strictly parses an ECDSA RFC 5280 SubjectPublicKeyInfo DER buffer and copies its validated fixed-length
    /// big-endian (X, Y) coordinates into caller-provided buffers with zero heap allocations.
    /// </summary>
    public static bool TryExtractEcdsaPublicKeyCoordinates(
        ReadOnlySpan<byte> spki,
        int expectedCurveSizeBits,
        Span<byte> xDestination,
        Span<byte> yDestination,
        out int coordinateLength)
    {
        var pointSpan = ValidateAndExtractEcdsaSpkiPoint(spki, expectedCurveSizeBits, out var coordLen);
        if (xDestination.Length < coordLen || yDestination.Length < coordLen)
        {
            coordinateLength = 0;
            return false;
        }

        pointSpan.Slice(1, coordLen).CopyTo(xDestination);
        pointSpan.Slice(1 + coordLen, coordLen).CopyTo(yDestination);
        coordinateLength = coordLen;
        return true;
    }

    /// <summary>
    /// Decodes and strictly validates an ECDSA RFC 5280 SubjectPublicKeyInfo DER buffer.
    /// </summary>
    public static ECParameters DecodeEcdsaSubjectPublicKeyInfo(ReadOnlySpan<byte> spki, int expectedCurveSizeBits)
    {
        var pointSpan = ValidateAndExtractEcdsaSpkiPoint(spki, expectedCurveSizeBits, out var coordLen);
        return new ECParameters
        {
            Curve = EccCurveSelector.GetECCurve(expectedCurveSizeBits),
            Q = new ECPoint
            {
                X = pointSpan.Slice(1, coordLen).ToArray(),
                Y = pointSpan.Slice(1 + coordLen, coordLen).ToArray()
            }
        };
    }

    /// <summary>
    /// Strictly validates an ECDSA private key (PKCS#8 or SEC1) for the expected NIST curve and reports its format without heap allocations.
    /// </summary>
    public static EcPrivateKeyFormat InspectEcdsaPrivateKey(ReadOnlySpan<byte> privateKey, int expectedCurveSizeBits)
    {
        _ = ParseEcdsaPrivateKeyCore(privateKey, expectedCurveSizeBits, extractParameters: false, out var format);
        return format;
    }

    /// <summary>
    /// Decodes and strictly validates an ECDSA private key (PKCS#8 or SEC1) for the expected NIST curve.
    /// </summary>
    public static ECParameters DecodeEcdsaPrivateKey(ReadOnlySpan<byte> privateKey, int expectedCurveSizeBits)
    {
        return ParseEcdsaPrivateKeyCore(privateKey, expectedCurveSizeBits, extractParameters: true, out _);
    }

    /// <summary>
    /// Encodes fixed-length big-endian ECDSA (X, Y) coordinates into canonical RFC 5280 SubjectPublicKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeEcdsaSubjectPublicKeyInfo(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, int curveSizeBits)
    {
        var coordLen = GetCurveCoordinateLength(curveSizeBits);
        var prefix = GetEcdsaSpkiPrefix(curveSizeBits);

        if (x.Length != coordLen)
        {
            throw new ArgumentException(
                $"ECDSA X coordinate must be exactly {coordLen} bytes for P-{curveSizeBits}, got {x.Length} bytes.",
                nameof(x));
        }

        if (y.Length != coordLen)
        {
            throw new ArgumentException(
                $"ECDSA Y coordinate must be exactly {coordLen} bytes for P-{curveSizeBits}, got {y.Length} bytes.",
                nameof(y));
        }

        NistCurveMath.ValidatePointOnCurve(x, y, curveSizeBits);

        var spki = new byte[prefix.Length + (2 * coordLen)];
        prefix.CopyTo(spki);
        x.CopyTo(spki.AsSpan(prefix.Length, coordLen));
        y.CopyTo(spki.AsSpan(prefix.Length + coordLen, coordLen));
        return spki;
    }

    /// <summary>
    /// Encodes fixed-length big-endian ECDSA (X, Y) coordinates into canonical RFC 5280 SubjectPublicKeyInfo DER format
    /// into a caller-provided buffer with zero heap allocations.
    /// </summary>
    public static bool TryEncodeEcdsaSubjectPublicKeyInfo(
        ReadOnlySpan<byte> x,
        ReadOnlySpan<byte> y,
        int curveSizeBits,
        Span<byte> destination,
        out int bytesWritten)
    {
        var coordLen = GetCurveCoordinateLength(curveSizeBits);
        var prefix = GetEcdsaSpkiPrefix(curveSizeBits);

        if (x.Length != coordLen)
        {
            throw new ArgumentException(
                $"ECDSA X coordinate must be exactly {coordLen} bytes for P-{curveSizeBits}, got {x.Length} bytes.",
                nameof(x));
        }

        if (y.Length != coordLen)
        {
            throw new ArgumentException(
                $"ECDSA Y coordinate must be exactly {coordLen} bytes for P-{curveSizeBits}, got {y.Length} bytes.",
                nameof(y));
        }

        NistCurveMath.ValidatePointOnCurve(x, y, curveSizeBits);

        var totalLength = prefix.Length + (2 * coordLen);
        if (destination.Length < totalLength)
        {
            bytesWritten = 0;
            return false;
        }

        prefix.CopyTo(destination);
        x.CopyTo(destination.Slice(prefix.Length, coordLen));
        y.CopyTo(destination.Slice(prefix.Length + coordLen, coordLen));
        bytesWritten = totalLength;
        return true;
    }

    /// <summary>
    /// Encodes ECDSA public parameters into RFC 5280 SubjectPublicKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeEcdsaSubjectPublicKeyInfo(ECParameters parameters, int curveSizeBits)
    {
        var coordLen = GetCurveCoordinateLength(curveSizeBits);
        var prefix = GetEcdsaSpkiPrefix(curveSizeBits);

        if (parameters.Q.X is null || parameters.Q.Y is null)
        {
            throw new ArgumentException("ECDSA public key point coordinates X and Y are required.", nameof(parameters));
        }

        if (parameters.Q.X.Length == 0 || parameters.Q.X.Length > coordLen ||
            parameters.Q.Y.Length == 0 || parameters.Q.Y.Length > coordLen)
        {
            throw new ArgumentException($"ECDSA point coordinates must be at most {coordLen} bytes.", nameof(parameters));
        }

        Span<byte> paddedX = stackalloc byte[coordLen];
        Span<byte> paddedY = stackalloc byte[coordLen];
        CopyLeftPadded(parameters.Q.X, paddedX);
        CopyLeftPadded(parameters.Q.Y, paddedY);
        NistCurveMath.ValidatePointOnCurve(paddedX, paddedY, curveSizeBits);

        var spki = new byte[prefix.Length + (2 * coordLen)];
        prefix.CopyTo(spki);
        paddedX.CopyTo(spki.AsSpan(prefix.Length, coordLen));
        paddedY.CopyTo(spki.AsSpan(prefix.Length + coordLen, coordLen));
        return spki;
    }

    /// <summary>
    /// Encodes ECDSA private parameters into RFC 5208 PKCS#8 PrivateKeyInfo DER format.
    /// </summary>
    public static byte[] EncodeEcdsaPkcs8PrivateKey(ECParameters parameters, int curveSizeBits)
    {
        var curveOid = GetExpectedCurveOid(curveSizeBits);
        var coordLen = GetCurveCoordinateLength(curveSizeBits);

        if (parameters.D is null || parameters.D.Length == 0 || parameters.D.Length > coordLen)
        {
            throw new ArgumentException("ECDSA private scalar D is missing or has an invalid length.", nameof(parameters));
        }

        Span<byte> paddedD = stackalloc byte[coordLen];
        byte[]? innerBytes = null;
        try
        {
            CopyLeftPadded(parameters.D, paddedD);

            var innerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (innerWriter.PushSequence())
            {
                innerWriter.WriteInteger(1);
                innerWriter.WriteOctetString(paddedD);

                if (parameters.Q.X is not null && parameters.Q.Y is not null)
                {
                    var point = EncodeUncompressedPoint(parameters.Q.X, parameters.Q.Y, coordLen);
                    using (innerWriter.PushSequence(EcPublicKeyTag))
                    {
                        innerWriter.WriteBitString(point, unusedBitCount: 0);
                    }
                }
            }

            innerBytes = new byte[innerWriter.GetEncodedLength()];
            innerWriter.Encode(innerBytes);

            var outerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (outerWriter.PushSequence())
            {
                outerWriter.WriteInteger(0);
                using (outerWriter.PushSequence())
                {
                    outerWriter.WriteObjectIdentifier(EcPublicKeyOid);
                    outerWriter.WriteObjectIdentifier(curveOid);
                }

                outerWriter.WriteOctetString(innerBytes);
            }

            return outerWriter.Encode();
        }
        finally
        {
            SecureMemoryOperations.SecureClear(paddedD);
            if (innerBytes is not null)
            {
                SecureMemoryOperations.SecureClear(innerBytes);
            }
        }
    }

    /// <summary>
    /// Encodes ECDSA private parameters into RFC 5915 / SEC1 ECPrivateKey DER format.
    /// </summary>
    public static byte[] EncodeEcdsaSec1PrivateKey(ECParameters parameters, int curveSizeBits)
    {
        var curveOid = GetExpectedCurveOid(curveSizeBits);
        var coordLen = GetCurveCoordinateLength(curveSizeBits);

        if (parameters.D is null || parameters.D.Length == 0 || parameters.D.Length > coordLen)
        {
            throw new ArgumentException("ECDSA private scalar D is missing or has an invalid length.", nameof(parameters));
        }

        Span<byte> paddedD = stackalloc byte[coordLen];
        try
        {
            CopyLeftPadded(parameters.D, paddedD);

            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.WriteOctetString(paddedD);

                using (writer.PushSequence(EcParametersTag))
                {
                    writer.WriteObjectIdentifier(curveOid);
                }

                if (parameters.Q.X is not null && parameters.Q.Y is not null)
                {
                    var point = EncodeUncompressedPoint(parameters.Q.X, parameters.Q.Y, coordLen);
                    using (writer.PushSequence(EcPublicKeyTag))
                    {
                        writer.WriteBitString(point, unusedBitCount: 0);
                    }
                }
            }

            return writer.Encode();
        }
        finally
        {
            SecureMemoryOperations.SecureClear(paddedD);
        }
    }

    private static ReadOnlySpan<byte> GetExpectedCurveOidContent(int curveSizeBits) => curveSizeBits switch
    {
        256 => NistP256OidContent,
        384 => NistP384OidContent,
        521 => NistP521OidContent,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    private static ReadOnlySpan<byte> GetEcdsaSpkiPrefix(int curveSizeBits) => curveSizeBits switch
    {
        256 => EcdsaP256SpkiPrefix,
        384 => EcdsaP384SpkiPrefix,
        521 => EcdsaP521SpkiPrefix,
        _ => throw new ArgumentException(
            $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
            nameof(curveSizeBits))
    };

    private static int? GetRecognizedNistCurveSizeBits(ReadOnlySpan<byte> curveOidContent)
    {
        if (curveOidContent.SequenceEqual(NistP256OidContent))
        {
            return 256;
        }

        if (curveOidContent.SequenceEqual(NistP384OidContent))
        {
            return 384;
        }

        if (curveOidContent.SequenceEqual(NistP521OidContent))
        {
            return 521;
        }

        return null;
    }

    private static RSAParameters ParseRsaSubjectPublicKeyInfoCore(
        ReadOnlySpan<byte> spki,
        bool extractParameters,
        out int modulusBitLength)
    {
        if (spki.IsEmpty)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "RSA SubjectPublicKeyInfo cannot be empty.");
        }

        try
        {
            var seq = ReadSequenceContent(spki, out var outer);
            if (!outer.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSA SubjectPublicKeyInfo contains trailing bytes.");
            }

            var alg = ReadSequenceContent(seq, out seq);
            var algOid = ReadOidContent(alg, out alg, "RSA AlgorithmIdentifier must start with an algorithm OID.");
            if (!algOid.SequenceEqual(RsaEncryptionOidContent))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"Expected RSA algorithm OID '{RsaEncryptionOid}'.");
            }

            if (alg.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA AlgorithmIdentifier is missing mandatory NULL parameter.");
            }

            AsnDecoder.ReadNull(alg, AsnEncodingRules.DER, out var nullConsumed);
            alg = alg.Slice(nullConsumed);
            if (!alg.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA AlgorithmIdentifier contains unexpected extra parameters.");
            }

            if (!AsnDecoder.TryReadPrimitiveBitString(
                    seq,
                    AsnEncodingRules.DER,
                    out var unusedBitCount,
                    out var pubKeyBits,
                    out var bitStringConsumed))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA SubjectPublicKeyInfo BIT STRING must be primitive DER.");
            }

            if (unusedBitCount != 0)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"RSA SubjectPublicKeyInfo BIT STRING must have 0 unused bits, got {unusedBitCount}.");
            }

            seq = seq.Slice(bitStringConsumed);
            if (!seq.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSA SubjectPublicKeyInfo SEQUENCE contains trailing bytes.");
            }

            var rsaPub = ReadSequenceContent(pubKeyBits, out var inner);
            if (!inner.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSAPublicKey contains trailing bytes.");
            }

            var modulusSpan = ReadPositiveUnsignedInteger(rsaPub, out rsaPub, "modulus");
            var exponentSpan = ReadPositiveUnsignedInteger(rsaPub, out rsaPub, "publicExponent");
            if (!rsaPub.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSAPublicKey SEQUENCE contains trailing bytes.");
            }

            modulusBitLength = ValidateRsaModulusBitLength(modulusSpan);

            if (!extractParameters)
            {
                return default;
            }

            return new RSAParameters
            {
                Modulus = modulusSpan.ToArray(),
                Exponent = exponentSpan.ToArray()
            };
        }
        catch (AsnContentException ex)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid RSA SubjectPublicKeyInfo ASN.1 DER encoding.",
                ex);
        }
    }

    private static RSAParameters ParseRsaPkcs8PrivateKeyCore(
        ReadOnlySpan<byte> pkcs8,
        bool extractParameters,
        out int modulusBitLength)
    {
        if (pkcs8.IsEmpty)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "RSA PKCS#8 private key cannot be empty.");
        }

        byte[]? d = null;
        byte[]? p = null;
        byte[]? q = null;
        byte[]? dp = null;
        byte[]? dq = null;
        byte[]? inverseQ = null;

        try
        {
            var seq = ReadSequenceContent(pkcs8, out var outer);
            if (!outer.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSA PKCS#8 PrivateKeyInfo contains trailing bytes.");
            }

            if (!AsnDecoder.TryReadInt32(seq, AsnEncodingRules.DER, out var version, out var verConsumed) || version != 0)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA PKCS#8 PrivateKeyInfo version must be 0.");
            }

            seq = seq.Slice(verConsumed);

            var alg = ReadSequenceContent(seq, out seq);
            var algOid = ReadOidContent(alg, out alg, "RSA AlgorithmIdentifier must start with an algorithm OID.");
            if (!algOid.SequenceEqual(RsaEncryptionOidContent))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"Expected RSA algorithm OID '{RsaEncryptionOid}'.");
            }

            if (alg.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA AlgorithmIdentifier is missing mandatory NULL parameter.");
            }

            AsnDecoder.ReadNull(alg, AsnEncodingRules.DER, out var nullConsumed);
            alg = alg.Slice(nullConsumed);
            if (!alg.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA AlgorithmIdentifier contains unexpected extra parameters.");
            }

            if (!AsnDecoder.TryReadPrimitiveOctetString(seq, AsnEncodingRules.DER, out var keyOctets, out var octConsumed))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA PKCS#8 privateKey OCTET STRING must be primitive DER.");
            }

            seq = seq.Slice(octConsumed);

            if (!seq.IsEmpty && Asn1Tag.TryDecode(seq, out var nextTag, out _) && nextTag == Pkcs8AttributesTag)
            {
                AsnDecoder.ReadSetOf(seq, AsnEncodingRules.DER, out _, out _, out var attrsConsumed, expectedTag: Pkcs8AttributesTag);
                seq = seq.Slice(attrsConsumed);
            }

            if (!seq.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSA PKCS#8 PrivateKeyInfo SEQUENCE contains trailing bytes.");
            }

            var rsa = ReadSequenceContent(keyOctets, out var inner);
            if (!inner.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSAPrivateKey contains trailing bytes.");
            }

            if (!AsnDecoder.TryReadInt32(rsa, AsnEncodingRules.DER, out var rsaVersion, out var rsaVerConsumed) || rsaVersion != 0)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "PKCS#1 RSAPrivateKey version must be 0.");
            }

            rsa = rsa.Slice(rsaVerConsumed);

            var modulusSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "modulus");
            var exponentSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "publicExponent");
            var dSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "privateExponent");
            var pSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "prime1");
            var qSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "prime2");
            var dpSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "exponent1");
            var dqSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "exponent2");
            var inverseQSpan = ReadPositiveUnsignedInteger(rsa, out rsa, "coefficient");
            if (!rsa.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSAPrivateKey SEQUENCE contains trailing bytes.");
            }

            modulusBitLength = ValidateRsaModulusBitLength(modulusSpan);

            var modLen = modulusSpan.Length;
            var halfLen = (modLen + 1) / 2;

            if (dSpan.Length > modLen)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA private exponent exceeds modulus length.");
            }

            if (pSpan.Length > halfLen || qSpan.Length > halfLen ||
                dpSpan.Length > halfLen || dqSpan.Length > halfLen || inverseQSpan.Length > halfLen)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "RSA CRT parameter exceeds half modulus length.");
            }

            if (!extractParameters)
            {
                return default;
            }

            d = AllocateLeftPadded(dSpan, modLen);
            p = AllocateLeftPadded(pSpan, halfLen);
            q = AllocateLeftPadded(qSpan, halfLen);
            dp = AllocateLeftPadded(dpSpan, halfLen);
            dq = AllocateLeftPadded(dqSpan, halfLen);
            inverseQ = AllocateLeftPadded(inverseQSpan, halfLen);

            return new RSAParameters
            {
                Modulus = modulusSpan.ToArray(),
                Exponent = exponentSpan.ToArray(),
                D = d,
                P = p,
                Q = q,
                DP = dp,
                DQ = dq,
                InverseQ = inverseQ
            };
        }
        catch (AsnContentException ex)
        {
            ClearBuffers(d, p, q, dp, dq, inverseQ);
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid RSA PKCS#8 PrivateKeyInfo ASN.1 DER encoding.",
                ex);
        }
        catch
        {
            ClearBuffers(d, p, q, dp, dq, inverseQ);
            throw;
        }
    }

    private static ReadOnlySpan<byte> ValidateAndExtractEcdsaSpkiPoint(
        ReadOnlySpan<byte> spki,
        int expectedCurveSizeBits,
        out int coordLen)
    {
        var expectedCurveOidContent = GetExpectedCurveOidContent(expectedCurveSizeBits);
        coordLen = GetCurveCoordinateLength(expectedCurveSizeBits);

        if (spki.IsEmpty)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "ECDSA SubjectPublicKeyInfo cannot be empty.");
        }

        try
        {
            var seq = ReadSequenceContent(spki, out var outer);
            if (!outer.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "ECDSA SubjectPublicKeyInfo contains trailing bytes.");
            }

            var alg = ReadSequenceContent(seq, out seq);
            var algOid = ReadOidContent(alg, out alg, "ECDSA AlgorithmIdentifier must start with an algorithm OID.");
            if (!algOid.SequenceEqual(EcPublicKeyOidContent))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"Expected EC public key OID '{EcPublicKeyOid}'.");
            }

            if (alg.IsEmpty || !Asn1Tag.TryDecode(alg, out var paramTag, out _) || paramTag != Asn1Tag.ObjectIdentifier)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "ECDSA AlgorithmIdentifier must specify a named curve OID; explicit parameters are rejected.");
            }

            var curveOid = ReadOidContent(
                alg,
                out alg,
                "ECDSA AlgorithmIdentifier must specify a named curve OID; explicit parameters are rejected.");
            if (!alg.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "ECDSA AlgorithmIdentifier contains unexpected extra parameters.");
            }

            if (!curveOid.SequenceEqual(expectedCurveOidContent))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.CurveMismatch,
                    $"ECDSA curve OID mismatch: expected P-{expectedCurveSizeBits} ('{GetExpectedCurveOid(expectedCurveSizeBits)}').",
                    actualKeySizeBits: GetRecognizedNistCurveSizeBits(curveOid),
                    expectedKeySizeBits: expectedCurveSizeBits);
            }

            if (!AsnDecoder.TryReadPrimitiveBitString(
                    seq,
                    AsnEncodingRules.DER,
                    out var unusedBitCount,
                    out var pointBits,
                    out var bitStringConsumed))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "ECDSA SubjectPublicKeyInfo BIT STRING must be primitive DER.");
            }

            if (unusedBitCount != 0)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"ECDSA SubjectPublicKeyInfo BIT STRING must have 0 unused bits, got {unusedBitCount}.");
            }

            seq = seq.Slice(bitStringConsumed);
            if (!seq.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "ECDSA SubjectPublicKeyInfo SEQUENCE contains trailing bytes.");
            }

            ValidateUncompressedPoint(pointBits, coordLen, expectedCurveSizeBits);
            return pointBits;
        }
        catch (AsnContentException ex)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid ECDSA SubjectPublicKeyInfo ASN.1 DER encoding.",
                ex);
        }
    }

    private static ECParameters ParseEcdsaPrivateKeyCore(
        ReadOnlySpan<byte> privateKey,
        int expectedCurveSizeBits,
        bool extractParameters,
        out EcPrivateKeyFormat format)
    {
        var expectedCurveOidContent = GetExpectedCurveOidContent(expectedCurveSizeBits);
        var coordLen = GetCurveCoordinateLength(expectedCurveSizeBits);

        if (privateKey.IsEmpty)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "ECDSA private key cannot be empty.");
        }

        try
        {
            var seq = ReadSequenceContent(privateKey, out var outer);
            if (!outer.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "ECDSA private key contains trailing bytes.");
            }

            if (!AsnDecoder.TryReadInt32(seq, AsnEncodingRules.DER, out var version, out var verConsumed))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "ECDSA private key has invalid version integer.");
            }

            seq = seq.Slice(verConsumed);

            if (version == 0)
            {
                format = EcPrivateKeyFormat.Pkcs8;
                return ParseEcdsaPkcs8Body(seq, expectedCurveSizeBits, expectedCurveOidContent, coordLen, extractParameters);
            }

            if (version == 1)
            {
                format = EcPrivateKeyFormat.Sec1;
                return ParseSec1Body(
                    seq,
                    outerCurveOidContent: default,
                    hasOuterCurveOid: false,
                    expectedCurveSizeBits,
                    expectedCurveOidContent,
                    coordLen,
                    extractParameters);
            }

            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"Unsupported ECDSA private key version: {version}. Expected 0 (PKCS#8) or 1 (SEC1).");
        }
        catch (AsnContentException ex)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid ECDSA private key ASN.1 DER encoding.",
                ex);
        }
    }

    private static ECParameters ParseEcdsaPkcs8Body(
        ReadOnlySpan<byte> pkcs8Seq,
        int expectedCurveSizeBits,
        ReadOnlySpan<byte> expectedCurveOidContent,
        int coordLen,
        bool extractParameters)
    {
        var alg = ReadSequenceContent(pkcs8Seq, out pkcs8Seq);
        var algOid = ReadOidContent(alg, out alg, "ECDSA PKCS#8 AlgorithmIdentifier must start with an algorithm OID.");
        if (!algOid.SequenceEqual(EcPublicKeyOidContent))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"Expected EC private key algorithm OID '{EcPublicKeyOid}'.");
        }

        if (alg.IsEmpty || !Asn1Tag.TryDecode(alg, out var paramTag, out _) || paramTag != Asn1Tag.ObjectIdentifier)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "ECDSA PKCS#8 AlgorithmIdentifier must specify a named curve OID; explicit parameters are rejected.");
        }

        var curveOid = ReadOidContent(
            alg,
            out alg,
            "ECDSA PKCS#8 AlgorithmIdentifier must specify a named curve OID; explicit parameters are rejected.");
        if (!alg.IsEmpty)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "ECDSA PKCS#8 AlgorithmIdentifier contains unexpected extra parameters.");
        }

        if (!curveOid.SequenceEqual(expectedCurveOidContent))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.CurveMismatch,
                $"ECDSA curve OID mismatch: expected P-{expectedCurveSizeBits} ('{GetExpectedCurveOid(expectedCurveSizeBits)}').",
                actualKeySizeBits: GetRecognizedNistCurveSizeBits(curveOid),
                expectedKeySizeBits: expectedCurveSizeBits);
        }

        if (!AsnDecoder.TryReadPrimitiveOctetString(pkcs8Seq, AsnEncodingRules.DER, out var keyOctets, out var octConsumed))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "ECDSA PKCS#8 privateKey OCTET STRING must be primitive DER.");
        }

        pkcs8Seq = pkcs8Seq.Slice(octConsumed);

        if (!pkcs8Seq.IsEmpty && Asn1Tag.TryDecode(pkcs8Seq, out var nextTag, out _) && nextTag == Pkcs8AttributesTag)
        {
            AsnDecoder.ReadSetOf(pkcs8Seq, AsnEncodingRules.DER, out _, out _, out var attrsConsumed, expectedTag: Pkcs8AttributesTag);
            pkcs8Seq = pkcs8Seq.Slice(attrsConsumed);
        }

        if (!pkcs8Seq.IsEmpty)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.TrailingBytes,
                "ECDSA PKCS#8 PrivateKeyInfo SEQUENCE contains trailing bytes.");
        }

        var ecSeq = ReadSequenceContent(keyOctets, out var inner);
        if (!inner.IsEmpty)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.TrailingBytes,
                "Inner RFC 5915 ECPrivateKey contains trailing bytes.");
        }

        if (!AsnDecoder.TryReadInt32(ecSeq, AsnEncodingRules.DER, out var innerVersion, out var innerVerConsumed) || innerVersion != 1)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Inner RFC 5915 ECPrivateKey version must be 1.");
        }

        ecSeq = ecSeq.Slice(innerVerConsumed);

        return ParseSec1Body(
            ecSeq,
            curveOid,
            hasOuterCurveOid: true,
            expectedCurveSizeBits,
            expectedCurveOidContent,
            coordLen,
            extractParameters);
    }

    private static ECParameters ParseSec1Body(
        ReadOnlySpan<byte> ecSeq,
        ReadOnlySpan<byte> outerCurveOidContent,
        bool hasOuterCurveOid,
        int expectedCurveSizeBits,
        ReadOnlySpan<byte> expectedCurveOidContent,
        int coordLen,
        bool extractParameters)
    {
        byte[]? d = null;
        try
        {
            if (!AsnDecoder.TryReadPrimitiveOctetString(ecSeq, AsnEncodingRules.DER, out var rawDSpan, out var dConsumed))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    "ECPrivateKey privateKey OCTET STRING must be primitive DER.");
            }

            ecSeq = ecSeq.Slice(dConsumed);

            if (rawDSpan.Length == 0 || IsAllZero(rawDSpan))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"ECPrivateKey scalar length {rawDSpan.Length} is invalid for P-{expectedCurveSizeBits}.");
            }

            ReadOnlySpan<byte> innerCurveOid = default;
            var hasInnerCurveOid = false;
            if (!ecSeq.IsEmpty && Asn1Tag.TryDecode(ecSeq, out var paramWrapperTag, out _) && paramWrapperTag == EcParametersTag)
            {
                var paramContent = ReadSequenceContent(ecSeq, out ecSeq, EcParametersTag);
                if (paramContent.IsEmpty || !Asn1Tag.TryDecode(paramContent, out var innerParamTag, out _) || innerParamTag != Asn1Tag.ObjectIdentifier)
                {
                    throw new KeyFormatException(
                        KeyValidationFailureReason.MalformedEncoding,
                        "ECPrivateKey parameters must specify a named curve OID; explicit parameters are rejected.");
                }

                innerCurveOid = ReadOidContent(
                    paramContent,
                    out paramContent,
                    "ECPrivateKey parameters must specify a named curve OID; explicit parameters are rejected.");
                if (!paramContent.IsEmpty)
                {
                    throw new KeyFormatException(
                        KeyValidationFailureReason.MalformedEncoding,
                        "ECPrivateKey parameters contain unexpected extra data.");
                }

                hasInnerCurveOid = true;
            }

            if (!hasOuterCurveOid)
            {
                if (!hasInnerCurveOid)
                {
                    throw new KeyFormatException(
                        KeyValidationFailureReason.MalformedEncoding,
                        "Standalone SEC1 ECPrivateKey must specify a named curve OID in [0] parameters.");
                }

                if (!innerCurveOid.SequenceEqual(expectedCurveOidContent))
                {
                    throw new KeyFormatException(
                        KeyValidationFailureReason.CurveMismatch,
                        $"ECDSA curve OID mismatch: expected P-{expectedCurveSizeBits} ('{GetExpectedCurveOid(expectedCurveSizeBits)}').",
                        actualKeySizeBits: GetRecognizedNistCurveSizeBits(innerCurveOid),
                        expectedKeySizeBits: expectedCurveSizeBits);
                }
            }
            else if (hasInnerCurveOid && !innerCurveOid.SequenceEqual(outerCurveOidContent))
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.CurveMismatch,
                    "ECDSA inner curve OID does not match outer PKCS#8 curve OID.",
                    actualKeySizeBits: GetRecognizedNistCurveSizeBits(innerCurveOid),
                    expectedKeySizeBits: expectedCurveSizeBits);
            }

            if (rawDSpan.Length > coordLen)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"ECPrivateKey scalar length {rawDSpan.Length} exceeds coordinate length {coordLen} for P-{expectedCurveSizeBits}.");
            }

            ReadOnlySpan<byte> pointSpan = default;
            var hasPublicKey = false;
            if (!ecSeq.IsEmpty && Asn1Tag.TryDecode(ecSeq, out var pubWrapperTag, out _) && pubWrapperTag == EcPublicKeyTag)
            {
                var pubContent = ReadSequenceContent(ecSeq, out ecSeq, EcPublicKeyTag);
                if (!AsnDecoder.TryReadPrimitiveBitString(
                        pubContent,
                        AsnEncodingRules.DER,
                        out var unusedBitCount,
                        out var pubBits,
                        out var pubBitsConsumed))
                {
                    throw new KeyFormatException(
                        KeyValidationFailureReason.MalformedEncoding,
                        "ECPrivateKey publicKey BIT STRING must be primitive DER.");
                }

                if (unusedBitCount != 0)
                {
                    throw new KeyFormatException(
                        KeyValidationFailureReason.MalformedEncoding,
                        $"ECPrivateKey publicKey BIT STRING must have 0 unused bits, got {unusedBitCount}.");
                }

                pubContent = pubContent.Slice(pubBitsConsumed);
                if (!pubContent.IsEmpty)
                {
                    throw new KeyFormatException(
                        KeyValidationFailureReason.TrailingBytes,
                        "ECPrivateKey publicKey wrapper contains trailing bytes.");
                }

                ValidateUncompressedPoint(pubBits, coordLen, expectedCurveSizeBits);
                pointSpan = pubBits;
                hasPublicKey = true;
            }

            if (!ecSeq.IsEmpty)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "ECPrivateKey SEQUENCE contains trailing bytes.");
            }

            if (!extractParameters)
            {
                return default;
            }

            d = AllocateLeftPadded(rawDSpan, coordLen);

            var ecParams = new ECParameters
            {
                Curve = EccCurveSelector.GetECCurve(expectedCurveSizeBits),
                D = d
            };

            if (hasPublicKey)
            {
                ecParams.Q = new ECPoint
                {
                    X = pointSpan.Slice(1, coordLen).ToArray(),
                    Y = pointSpan.Slice(1 + coordLen, coordLen).ToArray()
                };
            }

            return ecParams;
        }
        catch
        {
            if (d is not null)
            {
                SecureMemoryOperations.SecureClear(d);
            }

            throw;
        }
    }

    private static ReadOnlySpan<byte> ReadSequenceContent(
        ReadOnlySpan<byte> source,
        out ReadOnlySpan<byte> remaining,
        Asn1Tag? expectedTag = null)
    {
        AsnDecoder.ReadSequence(source, AsnEncodingRules.DER, out var contentOffset, out var contentLength, out var bytesConsumed, expectedTag);
        remaining = source.Slice(bytesConsumed);
        return source.Slice(contentOffset, contentLength);
    }

    private static ReadOnlySpan<byte> ReadOidContent(
        ReadOnlySpan<byte> source,
        out ReadOnlySpan<byte> remaining,
        string wrongTagMessage)
    {
        if (source.IsEmpty)
        {
            throw new KeyFormatException(KeyValidationFailureReason.MalformedEncoding, wrongTagMessage);
        }

        var tag = AsnDecoder.ReadEncodedValue(source, AsnEncodingRules.DER, out var contentOffset, out var contentLength, out var bytesConsumed);
        if (tag != Asn1Tag.ObjectIdentifier)
        {
            throw new KeyFormatException(KeyValidationFailureReason.MalformedEncoding, wrongTagMessage);
        }

        var oidContent = source.Slice(contentOffset, contentLength);
        if (!IsValidDerOidContent(oidContent))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                "Invalid ASN.1 OBJECT IDENTIFIER DER encoding.");
        }

        remaining = source.Slice(bytesConsumed);
        return oidContent;
    }

    private static bool IsValidDerOidContent(ReadOnlySpan<byte> content)
    {
        if (content.IsEmpty || (content[content.Length - 1] & 0x80) != 0)
        {
            return false;
        }

        var index = 0;
        while (index < content.Length)
        {
            // X.690 §8.19.2: subidentifier must be encoded in the fewest possible octets (leading 0x80 is forbidden).
            if (content[index] == 0x80)
            {
                return false;
            }

            while ((content[index] & 0x80) != 0)
            {
                index++;
            }

            index++;
        }

        return true;
    }

    private static ReadOnlySpan<byte> ReadPositiveUnsignedInteger(
        ReadOnlySpan<byte> source,
        out ReadOnlySpan<byte> remaining,
        string fieldName)
    {
        var raw = AsnDecoder.ReadIntegerBytes(source, AsnEncodingRules.DER, out var bytesConsumed);
        remaining = source.Slice(bytesConsumed);
        if (raw.Length == 0)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"ASN.1 INTEGER '{fieldName}' is empty.");
        }

        if ((raw[0] & 0x80) != 0)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"ASN.1 INTEGER '{fieldName}' must be positive.");
        }

        if (raw[0] == 0)
        {
            if (raw.Length == 1)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.MalformedEncoding,
                    $"ASN.1 INTEGER '{fieldName}' must be strictly positive.");
            }

            raw = raw.Slice(1);
        }

        if (raw.Length == 0 || IsAllZero(raw))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"ASN.1 INTEGER '{fieldName}' must be strictly positive.");
        }

        return raw;
    }

    private static int ValidateRsaModulusBitLength(ReadOnlySpan<byte> modulus)
    {
        var bitLength = GetUnsignedBitLength(modulus);
        if (bitLength < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.WeakKeySize,
                $"RSA key size {bitLength} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.",
                actualKeySizeBits: bitLength,
                expectedKeySizeBits: InputValidator.MIN_SECURE_KEY_SIZE_BITS);
        }

        if (bitLength > InputValidator.MAX_KEY_SIZE_BITS)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"RSA key size {bitLength} bits exceeds the maximum supported {InputValidator.MAX_KEY_SIZE_BITS} bits.");
        }

        return bitLength;
    }

    private static void ValidateUncompressedPoint(ReadOnlySpan<byte> point, int coordLen, int curveSizeBits)
    {
        var expectedLength = 1 + (2 * coordLen);
        if (point.Length > 0 && point[0] is 0x02 or 0x03 or 0x06 or 0x07)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                $"ECDSA public key uses compressed or hybrid point encoding (0x{point[0]:X2}); uncompressed point (0x04 || X || Y) of exact length {expectedLength} bytes is required.");
        }

        if (point.Length != expectedLength || point[0] != 0x04)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.MalformedEncoding,
                $"ECDSA public key must be an uncompressed point (0x04 || X || Y) of exact length {expectedLength} bytes.");
        }

        NistCurveMath.ValidatePointOnCurve(
            point.Slice(1, coordLen),
            point.Slice(1 + coordLen, coordLen),
            curveSizeBits);
    }

    private static byte[] EncodeUncompressedPoint(byte[] x, byte[] y, int coordLen)
    {
        if (x.Length == 0 || x.Length > coordLen || y.Length == 0 || y.Length > coordLen)
        {
            throw new ArgumentException($"ECDSA point coordinates must be at most {coordLen} bytes.");
        }

        var point = new byte[1 + (2 * coordLen)];
        point[0] = 0x04;
        CopyLeftPadded(x, point.AsSpan(1, coordLen));
        CopyLeftPadded(y, point.AsSpan(1 + coordLen, coordLen));
        return point;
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

    private static ReadOnlySpan<byte> StripLeadingZeros(ReadOnlySpan<byte> bytes)
    {
        var i = 0;
        while (i < bytes.Length - 1 && bytes[i] == 0)
        {
            i++;
        }

        return bytes.Slice(i);
    }

    private static byte[] AllocateLeftPadded(ReadOnlySpan<byte> source, int targetLength)
    {
        var result = new byte[targetLength];
        CopyLeftPadded(source, result);
        return result;
    }

    private static void CopyLeftPadded(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        destination.Clear();
        source.CopyTo(destination.Slice(destination.Length - source.Length));
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes)
    {
        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] != 0)
            {
                return false;
            }
        }

        return true;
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
