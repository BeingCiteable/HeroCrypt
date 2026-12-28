using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ecdsa;

/// <summary>
/// ECDSA (Elliptic Curve Digital Signature Algorithm) implementation using NIST curves.
/// Supports P-256, P-384, and P-521 curves as used in OpenPGP (RFC 6637).
/// </summary>
/// <remarks>
/// ECDSA provides digital signatures with security levels:
/// - P-256: ~128-bit security (recommended for most applications)
/// - P-384: ~192-bit security (high security)
/// - P-521: ~256-bit security (highest security)
/// </remarks>
internal sealed class EcdsaCore
{
#pragma warning disable IDE0052 // Remove unread private member - policy reserved for future security validation
    private readonly SecurityPolicyOptions policy;
#pragma warning restore IDE0052

    /// <summary>
    /// Initializes a EcdsaCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; uses the current policy when omitted.</param>
    public EcdsaCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }
    /// <summary>
    /// Supported curve sizes in bits.
    /// </summary>
    public static readonly int[] SupportedCurveSizes = [256, 384, 521];

    /// <summary>
    /// Generates a new ECDSA key pair for the specified curve.
    /// </summary>
    /// <param name="curveSizeBits">The curve size in bits (256, 384, or 521).</param>
    /// <returns>The EC parameters containing the key pair.</returns>
    /// <exception cref="ArgumentException">If the curve size is not supported.</exception>
    public ECParameters GenerateKeyPair(int curveSizeBits)
    {
        ValidateCurveSize(curveSizeBits);

        var curve = EccCurveSelector.GetECCurve(curveSizeBits);
        using var ecdsa = ECDsa.Create(curve);

        return ecdsa.ExportParameters(true);
    }

    /// <summary>
    /// Generates an ECDSA key pair encoded as DER PKCS#8 private key and DER SPKI public key.
    /// </summary>
    /// <param name="curveSizeBits">The NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>The DER-encoded PKCS#8 private key and SPKI public key.</returns>
    public static (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey) GenerateDerKeyPair(int curveSizeBits)
    {
        var curve = EccCurveSelector.GetECCurve(curveSizeBits);
        using var ecdsa = ECDsa.Create(curve);
#if NETSTANDARD
        var parameters = ecdsa.ExportParameters(includePrivateParameters: true);
        try
        {
            var pkcs8 = Asn1KeyCodec.EncodeEcdsaPkcs8PrivateKey(parameters, curveSizeBits);
            var spki = Asn1KeyCodec.EncodeEcdsaSubjectPublicKeyInfo(parameters, curveSizeBits);
            return (pkcs8, spki);
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref parameters);
        }
#else
        return (ecdsa.ExportPkcs8PrivateKey(), ecdsa.ExportSubjectPublicKeyInfo());
#endif
    }

    /// <summary>
    /// Signs data using a DER-encoded ECDSA private key (PKCS#8 or SEC1) and returns IEEE P1363 (r || s) bytes.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="privateKeyDer">The DER-encoded PKCS#8 or SEC1 ECDSA private key.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>The IEEE P1363 signature (64, 96, or 132 bytes).</returns>
    public static byte[] SignDer(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyDer,
        HashAlgorithmName hashAlgorithm,
        int expectedCurveSizeBits)
    {
        ValidateHashAlgorithm(hashAlgorithm);
        var expectedSignatureLength = Asn1KeyCodec.GetEcdsaSignatureLength(expectedCurveSizeBits);

        using var ecdsa = ImportPrivateKeyInstance(privateKeyDer, expectedCurveSizeBits);
        return SignValidatedInstance(ecdsa, data, hashAlgorithm, expectedSignatureLength);
    }

    /// <summary>
    /// Signs data using a DER-encoded ECDSA private key (PKCS#8 or SEC1) into a caller-provided buffer in IEEE P1363 (r || s) format.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="privateKeyDer">The DER-encoded PKCS#8 or SEC1 ECDSA private key.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="destination">The destination buffer (at least 64, 96, or 132 bytes).</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    public static bool TrySignDer(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> privateKeyDer,
        HashAlgorithmName hashAlgorithm,
        int expectedCurveSizeBits,
        Span<byte> destination,
        out int bytesWritten)
    {
        ValidateHashAlgorithm(hashAlgorithm);
        var expectedSignatureLength = Asn1KeyCodec.GetEcdsaSignatureLength(expectedCurveSizeBits);

        using var ecdsa = ImportPrivateKeyInstance(privateKeyDer, expectedCurveSizeBits);
        return TrySignValidatedInstance(ecdsa, data, hashAlgorithm, expectedSignatureLength, destination, out bytesWritten);
    }

    /// <summary>
    /// Verifies an IEEE P1363 ECDSA signature using a DER-encoded SubjectPublicKeyInfo public key.
    /// </summary>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 (r || s) signature bytes.</param>
    /// <param name="spkiPublicKey">The RFC 5280 DER SubjectPublicKeyInfo public key.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="expectedCurveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>True if the signature is valid; false if the signature is invalid or does not match.</returns>
    public static bool VerifySpki(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> spkiPublicKey,
        HashAlgorithmName hashAlgorithm,
        int expectedCurveSizeBits)
    {
        ValidateHashAlgorithm(hashAlgorithm);
        var expectedSignatureLength = Asn1KeyCodec.GetEcdsaSignatureLength(expectedCurveSizeBits);

        using var ecdsa = ImportPublicKeyInstance(spkiPublicKey, expectedCurveSizeBits);
        return VerifyValidatedInstance(ecdsa, data, signature, hashAlgorithm, expectedSignatureLength);
    }

    /// <summary>
    /// Imports and strictly validates a DER-encoded ECDSA private key (PKCS#8 or SEC1) into a reusable <see cref="ECDsa"/> instance.
    /// </summary>
    internal static ECDsa ImportPrivateKeyInstance(ReadOnlySpan<byte> privateKeyDer, int expectedCurveSizeBits)
    {
        _ = Asn1KeyCodec.GetEcdsaSignatureLength(expectedCurveSizeBits);

        if (privateKeyDer.IsEmpty)
        {
            throw new ArgumentException("ECDSA private key cannot be empty.", nameof(privateKeyDer));
        }

#if NETSTANDARD
        var parameters = Asn1KeyCodec.DecodeEcdsaPrivateKey(privateKeyDer, expectedCurveSizeBits);
        try
        {
            return ECDsa.Create(parameters);
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref parameters);
        }
#else
        var format = Asn1KeyCodec.InspectEcdsaPrivateKey(privateKeyDer, expectedCurveSizeBits);
        var ecdsa = ECDsa.Create();
        try
        {
            int bytesRead;
            if (format == EcPrivateKeyFormat.Pkcs8)
            {
                ecdsa.ImportPkcs8PrivateKey(privateKeyDer, out bytesRead);
            }
            else
            {
                ecdsa.ImportECPrivateKey(privateKeyDer, out bytesRead);
            }

            if (bytesRead != privateKeyDer.Length)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "ECDSA private key contains trailing bytes.");
            }

            return ecdsa;
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
#endif
    }

    /// <summary>
    /// Imports and strictly validates a DER-encoded ECDSA SubjectPublicKeyInfo public key into a reusable <see cref="ECDsa"/> instance.
    /// </summary>
    internal static ECDsa ImportPublicKeyInstance(ReadOnlySpan<byte> spkiPublicKey, int expectedCurveSizeBits)
    {
        _ = Asn1KeyCodec.GetEcdsaSignatureLength(expectedCurveSizeBits);

        if (spkiPublicKey.IsEmpty)
        {
            throw new ArgumentException("ECDSA public key cannot be empty.", nameof(spkiPublicKey));
        }

#if NETSTANDARD
        var parameters = Asn1KeyCodec.DecodeEcdsaSubjectPublicKeyInfo(spkiPublicKey, expectedCurveSizeBits);
        return ECDsa.Create(parameters);
#else
        Asn1KeyCodec.ValidateEcdsaSubjectPublicKeyInfo(spkiPublicKey, expectedCurveSizeBits);
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(spkiPublicKey, out var bytesRead);
            if (bytesRead != spkiPublicKey.Length)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "ECDSA SubjectPublicKeyInfo public key contains trailing bytes.");
            }

            return ecdsa;
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
#endif
    }

    /// <summary>
    /// Validates a caller-provided <see cref="ECDsa"/> instance against the expected NIST curve size.
    /// </summary>
    internal static int ValidateInstanceCurveSize(ECDsa key, int expectedCurveSizeBits, string paramName)
    {
#if NETSTANDARD
        if (key is null)
        {
            throw new ArgumentNullException(paramName);
        }
#else
        ArgumentNullException.ThrowIfNull(key, paramName);
#endif
        var expectedSignatureLength = Asn1KeyCodec.GetEcdsaSignatureLength(expectedCurveSizeBits);
        var actualKeySize = key.KeySize;
        if (actualKeySize != expectedCurveSizeBits)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.CurveMismatch,
                $"ECDSA key curve size mismatch: expected P-{expectedCurveSizeBits}, got {actualKeySize}-bit key.",
                actualKeySizeBits: actualKeySize,
                expectedKeySizeBits: expectedCurveSizeBits);
        }

        return expectedSignatureLength;
    }

    /// <summary>
    /// Signs data using a pre-validated <see cref="ECDsa"/> instance and returns IEEE P1363 signature bytes.
    /// </summary>
    internal static byte[] SignValidatedInstance(
        ECDsa ecdsa,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        int expectedSignatureLength)
    {
        var signature = new byte[expectedSignatureLength];
        if (!TrySignValidatedInstance(ecdsa, data, hashAlgorithm, expectedSignatureLength, signature, out var bytesWritten) ||
            bytesWritten != expectedSignatureLength)
        {
            throw new CryptographicException(
                $"Unexpected ECDSA signature length {bytesWritten}; expected {expectedSignatureLength} bytes (IEEE P1363).");
        }

        return signature;
    }

    /// <summary>
    /// Attempts to sign data using a pre-validated <see cref="ECDsa"/> instance into <paramref name="destination"/>
    /// in IEEE P1363 format. Uses zero-allocation stack hashing + <c>TrySignHash</c> on .NET 8+.
    /// </summary>
    internal static bool TrySignValidatedInstance(
        ECDsa ecdsa,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        int expectedSignatureLength,
        Span<byte> destination,
        out int bytesWritten)
    {
        if (destination.Length < expectedSignatureLength)
        {
            bytesWritten = 0;
            return false;
        }

#if NETSTANDARD2_0
        var signature = ecdsa.SignData(data.ToArray(), hashAlgorithm);
        if (signature.Length != expectedSignatureLength)
        {
            throw new CryptographicException(
                $"Unexpected ECDSA signature length {signature.Length}; expected {expectedSignatureLength} bytes (IEEE P1363).");
        }

        signature.CopyTo(destination);
        bytesWritten = signature.Length;
        return true;
#elif NETSTANDARD2_1
        return ecdsa.TrySignData(data, destination, hashAlgorithm, out bytesWritten);
#else
        Span<byte> hash = stackalloc byte[64];
        var hashLen = ComputeSha2Hash(data, hashAlgorithm, hash);
        return ecdsa.TrySignHash(
            hash.Slice(0, hashLen),
            destination,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation,
            out bytesWritten);
#endif
    }

    /// <summary>
    /// Verifies an IEEE P1363 signature using a pre-validated <see cref="ECDsa"/> instance.
    /// Uses zero-allocation stack hashing + <c>VerifyHash</c> on .NET 8+.
    /// </summary>
    internal static bool VerifyValidatedInstance(
        ECDsa ecdsa,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        int expectedSignatureLength)
    {
        if (signature.Length != expectedSignatureLength)
        {
            return false;
        }

#if NETSTANDARD2_0
        return ecdsa.VerifyData(data.ToArray(), signature.ToArray(), hashAlgorithm);
#elif NETSTANDARD2_1
        return ecdsa.VerifyData(data, signature, hashAlgorithm);
#else
        Span<byte> hash = stackalloc byte[64];
        var hashLen = ComputeSha2Hash(data, hashAlgorithm, hash);
        return ecdsa.VerifyHash(
            hash.Slice(0, hashLen),
            signature,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
#endif
    }

#if !NETSTANDARD
    /// <summary>
    /// Computes SHA-256, SHA-384, or SHA-512 directly into a stack-allocated destination buffer with zero heap allocations.
    /// </summary>
    internal static int ComputeSha2Hash(ReadOnlySpan<byte> data, HashAlgorithmName hashAlgorithm, Span<byte> destination)
    {
        if (hashAlgorithm == HashAlgorithmName.SHA256)
        {
            SHA256.TryHashData(data, destination, out var written);
            return written;
        }

        if (hashAlgorithm == HashAlgorithmName.SHA384)
        {
            SHA384.TryHashData(data, destination, out var written);
            return written;
        }

        if (hashAlgorithm == HashAlgorithmName.SHA512)
        {
            SHA512.TryHashData(data, destination, out var written);
            return written;
        }

        throw new ArgumentException(
            $"Unsupported hash algorithm '{hashAlgorithm.Name}'. Supported algorithms are SHA256, SHA384, and SHA512.",
            nameof(hashAlgorithm));
    }
#endif

    /// <summary>
    /// Validates that <paramref name="hashAlgorithm"/> is SHA-256, SHA-384, or SHA-512.
    /// </summary>
    internal static void ValidateHashAlgorithm(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm != HashAlgorithmName.SHA256 &&
            hashAlgorithm != HashAlgorithmName.SHA384 &&
            hashAlgorithm != HashAlgorithmName.SHA512)
        {
            throw new ArgumentException(
                $"Unsupported hash algorithm '{hashAlgorithm.Name}'. Supported algorithms are SHA256, SHA384, and SHA512.",
                nameof(hashAlgorithm));
        }
    }

    /// <summary>
    /// Signs a message hash using the ECDSA private key.
    /// </summary>
    /// <param name="hash">The hash of the message to sign.</param>
    /// <param name="parameters">The EC parameters containing the private key.</param>
    /// <returns>The signature as raw (r || s) concatenated bytes (IEEE P1363 format).</returns>
    public byte[] SignHash(ReadOnlySpan<byte> hash, ECParameters parameters)
    {
        using var ecdsa = ECDsa.Create(parameters);
#if NETSTANDARD
        return ecdsa.SignHash(hash.ToArray());
#else
        return ecdsa.SignHash(hash.ToArray(), DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
#endif
    }

    /// <summary>
    /// Signs data using the ECDSA private key.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <param name="parameters">The EC parameters containing the private key.</param>
    /// <param name="hashAlgorithm">The hash algorithm to use.</param>
    /// <returns>The signature as raw (r || s) concatenated bytes (IEEE P1363 format).</returns>
    public byte[] SignData(ReadOnlySpan<byte> data, ECParameters parameters, HashAlgorithmName hashAlgorithm)
    {
        using var ecdsa = ECDsa.Create(parameters);
#if NETSTANDARD
        return ecdsa.SignData(data.ToArray(), hashAlgorithm);
#else
        return ecdsa.SignData(data.ToArray(), hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
#endif
    }

    /// <summary>
    /// Verifies a signature against a message hash.
    /// </summary>
    /// <param name="hash">The hash of the message.</param>
    /// <param name="signature">The signature as raw (r || s) bytes.</param>
    /// <param name="parameters">The EC parameters containing the public key.</param>
    /// <returns>True if the signature is valid, false otherwise.</returns>
    public bool VerifyHash(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> signature, ECParameters parameters)
    {
        using var ecdsa = ECDsa.Create(parameters);
        if (signature.Length != GetSignatureSize(ecdsa.KeySize))
        {
            return false;
        }

        try
        {
#if NETSTANDARD
            return ecdsa.VerifyHash(hash.ToArray(), signature.ToArray());
#else
            return ecdsa.VerifyHash(hash, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
#endif
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies a signature against data.
    /// </summary>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature as raw (r || s) bytes.</param>
    /// <param name="parameters">The EC parameters containing the public key.</param>
    /// <param name="hashAlgorithm">The hash algorithm used for signing.</param>
    /// <returns>True if the signature is valid, false otherwise.</returns>
    public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ECParameters parameters, HashAlgorithmName hashAlgorithm)
    {
        using var ecdsa = ECDsa.Create(parameters);
        if (signature.Length != GetSignatureSize(ecdsa.KeySize))
        {
            return false;
        }

        try
        {
#if NETSTANDARD
            return ecdsa.VerifyData(data.ToArray(), signature.ToArray(), hashAlgorithm);
#else
            return ecdsa.VerifyData(data, signature, hashAlgorithm, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
#endif
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>
    /// Extracts the public key parameters from full key parameters.
    /// </summary>
    /// <param name="parameters">The full EC parameters (may include private key).</param>
    /// <returns>EC parameters containing only the public key.</returns>
    public ECParameters ExtractPublicKey(ECParameters parameters)
    {
        return new ECParameters
        {
            Curve = parameters.Curve,
            Q = parameters.Q
        };
    }

    /// <summary>
    /// Creates key parameters from raw components (OpenPGP format).
    /// </summary>
    /// <param name="curveSizeBits">The curve size in bits.</param>
    /// <param name="d">The private key scalar (optional, null for public key only).</param>
    /// <param name="x">The public key X coordinate.</param>
    /// <param name="y">The public key Y coordinate.</param>
    /// <returns>The EC parameters.</returns>
    public ECParameters CreateParameters(int curveSizeBits, byte[]? d, byte[] x, byte[] y)
    {
        ValidateCurveSize(curveSizeBits);

        var curve = EccCurveSelector.GetECCurve(curveSizeBits);
        return new ECParameters
        {
            Curve = curve,
            D = d,
            Q = new ECPoint { X = x, Y = y }
        };
    }

    /// <summary>
    /// Creates public key parameters from raw coordinates (OpenPGP format).
    /// </summary>
    /// <param name="curveSizeBits">The curve size in bits.</param>
    /// <param name="x">The public key X coordinate.</param>
    /// <param name="y">The public key Y coordinate.</param>
    /// <returns>The EC parameters with public key only.</returns>
    public ECParameters CreatePublicKeyParameters(int curveSizeBits, byte[] x, byte[] y)
    {
        return CreateParameters(curveSizeBits, null, x, y);
    }

    /// <summary>
    /// Signs a hash and returns the raw signature components (r, s).
    /// </summary>
    /// <param name="hash">The hash to sign.</param>
    /// <param name="parameters">The EC parameters containing the private key.</param>
    /// <returns>The signature as (r, s) components.</returns>
    public (byte[] r, byte[] s) SignHashRaw(ReadOnlySpan<byte> hash, ECParameters parameters)
    {
        var signature = SignHash(hash, parameters);
        var halfLen = signature.Length / 2;

        var r = new byte[halfLen];
        var s = new byte[halfLen];
        Array.Copy(signature, 0, r, 0, halfLen);
        Array.Copy(signature, halfLen, s, 0, halfLen);

        SecureMemoryOperations.SecureClear(signature);

        return (r, s);
    }

    /// <summary>
    /// Verifies a signature using raw (r, s) format.
    /// </summary>
    /// <param name="hash">The hash that was signed.</param>
    /// <param name="r">The r component of the signature.</param>
    /// <param name="s">The s component of the signature.</param>
    /// <param name="parameters">The EC parameters containing the public key.</param>
    /// <returns>True if valid, false otherwise.</returns>
    public bool VerifyHashRaw(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> r, ReadOnlySpan<byte> s, ECParameters parameters)
    {
        // Combine r and s into IEEE P1363 format
        var signature = new byte[r.Length + s.Length];
        r.CopyTo(signature);
        s.CopyTo(signature.AsSpan(r.Length));

        return VerifyHash(hash, signature, parameters);
    }

    /// <summary>
    /// Gets the recommended hash algorithm for a given curve size.
    /// </summary>
    /// <param name="curveSizeBits">The curve size in bits.</param>
    /// <returns>The recommended hash algorithm name.</returns>
    public HashAlgorithmName GetRecommendedHashAlgorithm(int curveSizeBits)
    {
        return curveSizeBits switch
        {
            256 => HashAlgorithmName.SHA256,
            384 => HashAlgorithmName.SHA384,
            521 => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256
        };
    }

    /// <summary>
    /// Gets the expected coordinate size for a given curve.
    /// </summary>
    /// <param name="curveSizeBits">The curve size in bits.</param>
    /// <returns>The size of each coordinate in bytes.</returns>
    public int GetCoordinateSize(int curveSizeBits)
    {
        return (curveSizeBits + 7) / 8;
    }

    /// <summary>
    /// Gets the signature component size (r or s) for a given curve.
    /// </summary>
    /// <param name="curveSizeBits">The curve size in bits.</param>
    /// <returns>The size of each signature component in bytes.</returns>
    public int GetSignatureComponentSize(int curveSizeBits)
    {
        return GetCoordinateSize(curveSizeBits);
    }

    /// <summary>
    /// Gets the total signature size for a given curve (r + s).
    /// </summary>
    /// <param name="curveSizeBits">The curve size in bits.</param>
    /// <returns>The total signature size in bytes.</returns>
    public int GetSignatureSize(int curveSizeBits)
    {
        return GetCoordinateSize(curveSizeBits) * 2;
    }

    /// <summary>
    /// Validates that the parameters represent a valid key.
    /// </summary>
    /// <param name="parameters">The EC parameters to validate.</param>
    /// <exception cref="CryptographicException">If the parameters are invalid.</exception>
    public void ValidateParameters(ECParameters parameters)
    {
        // Try to create an ECDsa instance to validate
        using var ecdsa = ECDsa.Create(parameters);
        // If we get here, parameters are valid
    }

    private void ValidateCurveSize(int curveSizeBits)
    {
        if (!EccCurveSelector.IsSupportedCurveSize(curveSizeBits))
        {
            throw new ArgumentException(
                $"Unsupported curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
                nameof(curveSizeBits));
        }
    }
}

/// <summary>
/// ECDSA curve identifiers.
/// </summary>
public enum EcdsaCurve
{
    /// <summary>NIST P-256 curve (~128-bit security).</summary>
    P256 = 256,

    /// <summary>NIST P-384 curve (~192-bit security).</summary>
    P384 = 384,

    /// <summary>NIST P-521 curve (~256-bit security).</summary>
    P521 = 521
}
