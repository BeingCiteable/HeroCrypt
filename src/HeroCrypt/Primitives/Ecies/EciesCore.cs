using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.Hpke;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Ecies;

/// <summary>
/// Supported NIST elliptic curves for ECIES hybrid encryption.
/// </summary>
public enum EciesCurve
{
    /// <summary>
    /// NIST P-256 (secp256r1) with HKDF-SHA256 and AES-256-GCM.
    /// </summary>
    P256 = 256,

    /// <summary>
    /// NIST P-384 (secp384r1) with HKDF-SHA384 and AES-256-GCM.
    /// </summary>
    P384 = 384
}

/// <summary>
/// Represents an ECIES NIST curve key pair using raw private scalar and uncompressed SEC1 public key format.
/// </summary>
public sealed class EciesKeyPair : IDisposable
{
    private readonly byte[] privateKey;
    private bool disposed;

    internal EciesKeyPair(EciesCurve curve, byte[] privateKey, byte[] publicKey)
    {
        Curve = curve;
        this.privateKey = privateKey;
        PublicKey = publicKey;
    }

    /// <summary>
    /// Gets the NIST curve for this key pair.
    /// </summary>
    public EciesCurve Curve { get; }

    /// <summary>
    /// Gets a copy of the raw big-endian private key scalar (32 bytes for P-256, 48 bytes for P-384).
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] PrivateKey
    {
        get
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            return [.. privateKey];
        }
    }

    /// <summary>
    /// Gets a copy of the uncompressed SEC1 public key (<c>0x04 || X || Y</c>: 65 bytes for P-256, 97 bytes for P-384).
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if the key pair has been disposed.</exception>
    public byte[] PublicKey
    {
        get
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            return [.. field];
        }
    }

    /// <summary>
    /// Securely clears the private key scalar from memory.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            SecureMemoryOperations.SecureClear(privateKey);
            disposed = true;
            GC.SuppressFinalize(this);
        }
    }
}

/// <summary>
/// Result of an ECIES encryption operation.
/// </summary>
public readonly struct EciesEncryptionResult
{
    /// <summary>
    /// Gets the AES-256-GCM ciphertext followed by the 16-byte authentication tag.
    /// </summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>
    /// Gets the 12-byte AES-256-GCM nonce used for encryption.
    /// </summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>
    /// Gets the ephemeral uncompressed SEC1 public key (<c>0x04 || X || Y</c>).
    /// </summary>
    public readonly byte[] EphemeralPublicKey { get; init; }
}

/// <summary>
/// Core Elliptic Curve Integrated Encryption Scheme (ECIES) implementation for NIST P-256 and P-384.
/// Combines ephemeral ECDH, HKDF-SHA256 (P-256) or HKDF-SHA384 (P-384), and AES-256-GCM with strict
/// uncompressed SEC1 and mathematical on-curve point validation via <see cref="NistCurveMath"/>.
/// </summary>
internal sealed class EciesCore
{
    internal const int AesKeySize = 32;
    internal const int NonceSize = 12;
    internal const int TagSize = 16;

    private static ReadOnlySpan<byte> P256DomainLabel => "HeroCrypt-ECIES-P256-HKDF-SHA256-AES256GCM"u8;
    private static ReadOnlySpan<byte> P384DomainLabel => "HeroCrypt-ECIES-P384-HKDF-SHA384-AES256GCM"u8;

    // NIST P-256 group order n (big-endian)
    private static ReadOnlySpan<byte> P256Order =>
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ];

    // NIST P-384 group order n (big-endian)
    private static ReadOnlySpan<byte> P384Order =>
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
        0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A,
        0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73
    ];

    [AllowNull]
    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(field);

    /// <summary>
    /// Initializes a new <see cref="EciesCore"/> instance.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when null.</param>
    public EciesCore(SecurityPolicyOptions? policy = null)
    {
        EffectivePolicy = policy;
    }

    /// <summary>
    /// Generates a new random ECIES key pair for the specified NIST curve.
    /// </summary>
    /// <param name="curve">The NIST curve (<see cref="EciesCurve.P256"/> or <see cref="EciesCurve.P384"/>).</param>
    /// <returns>A disposable <see cref="EciesKeyPair"/>.</returns>
    public EciesKeyPair GenerateKeyPair(EciesCurve curve)
    {
        var activePolicy = EffectivePolicy;
        ValidateCurveAndPolicy(curve, activePolicy);

        var curveBits = (int)curve;
        var coordLen = GetCoordinateSize(curve);

#if NETSTANDARD
        var privateKey = new byte[coordLen];
        var publicKey = new byte[1 + (2 * coordLen)];
        try
        {
            GenerateValidPrivateScalar(privateKey, curveBits);
            if (!NistCurveMath.TryDerivePublicKey(privateKey, publicKey, curveBits))
            {
                throw new CryptographicException($"Failed to derive NIST P-{curveBits} public key.");
            }

            return new EciesKeyPair(curve, privateKey, publicKey);
        }
        catch
        {
            SecureMemoryOperations.SecureClear(privateKey);
            throw;
        }
#else
        using var ecdh = ECDiffieHellman.Create(EccCurveSelector.GetECCurve(curveBits));
        var parameters = ecdh.ExportParameters(includePrivateParameters: true);
        try
        {
            var d = parameters.D ?? throw new CryptographicException("Failed to export EC private key scalar.");
            var x = parameters.Q.X ?? throw new CryptographicException("Failed to export EC public key X coordinate.");
            var y = parameters.Q.Y ?? throw new CryptographicException("Failed to export EC public key Y coordinate.");

            var privateKey = new byte[coordLen];
            CopyLeftPadded(d, privateKey);

            var publicKey = new byte[1 + (2 * coordLen)];
            publicKey[0] = 0x04;
            CopyLeftPadded(x, publicKey.AsSpan(1, coordLen));
            CopyLeftPadded(y, publicKey.AsSpan(1 + coordLen, coordLen));

            return new EciesKeyPair(curve, privateKey, publicKey);
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref parameters);
        }
#endif
    }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> to <paramref name="recipientPublicKey"/> using ECIES.
    /// </summary>
    /// <param name="plaintext">The plaintext to encrypt.</param>
    /// <param name="recipientPublicKey">The recipient's uncompressed SEC1 public key (<c>0x04 || X || Y</c>).</param>
    /// <param name="curve">The NIST curve (<see cref="EciesCurve.P256"/> or <see cref="EciesCurve.P384"/>).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) for AES-256-GCM.</param>
    /// <param name="sharedInfo">Optional context info bound into the HKDF key derivation.</param>
    /// <param name="nonce">Optional 12-byte AES-GCM nonce; auto-generated via CSPRNG if empty.</param>
    /// <returns>The <see cref="EciesEncryptionResult"/> containing ciphertext, nonce, and ephemeral public key.</returns>
    public EciesEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> recipientPublicKey,
        EciesCurve curve,
        ReadOnlySpan<byte> associatedData = default,
        ReadOnlySpan<byte> sharedInfo = default,
        ReadOnlySpan<byte> nonce = default)
    {
        var activePolicy = EffectivePolicy;
        ValidateCurveAndPolicy(curve, activePolicy);
        ValidateUncompressedPublicKey(recipientPublicKey, curve);

        var curveBits = (int)curve;
        var coordLen = GetCoordinateSize(curve);

#if NETSTANDARD
        Span<byte> ephemeralScalar = stackalloc byte[coordLen];
        var ephemeralPublicKey = new byte[1 + (2 * coordLen)];
        Span<byte> sharedSecret = stackalloc byte[coordLen];
        Span<byte> encryptionKey = stackalloc byte[AesKeySize];

        try
        {
            GenerateValidPrivateScalar(ephemeralScalar, curveBits);
            if (!NistCurveMath.TryDerivePublicKey(ephemeralScalar, ephemeralPublicKey, curveBits))
            {
                throw new CryptographicException($"Failed to derive ephemeral NIST P-{curveBits} public key.");
            }

            if (!NistCurveMath.TryComputeSharedSecret(ephemeralScalar, recipientPublicKey, sharedSecret, curveBits))
            {
                throw new CryptographicException($"Failed to compute NIST P-{curveBits} ECDH shared secret.");
            }

            DeriveEncryptionKey(sharedSecret, ephemeralPublicKey, recipientPublicKey, sharedInfo, curve, activePolicy, encryptionKey);

            var aesResult = new AesGcmCore(activePolicy).Encrypt(
                plaintext,
                encryptionKey,
                nonce,
                associatedData);

            return new EciesEncryptionResult
            {
                Ciphertext = aesResult.Ciphertext,
                Nonce = aesResult.Nonce,
                EphemeralPublicKey = ephemeralPublicKey
            };
        }
        finally
        {
            SecureMemoryOperations.SecureClear(ephemeralScalar);
            SecureMemoryOperations.SecureClear(sharedSecret);
            SecureMemoryOperations.SecureClear(encryptionKey);
        }
#else
        using var ephemeral = ECDiffieHellman.Create(EccCurveSelector.GetECCurve(curveBits));
        using var recipient = ImportPublicKey(recipientPublicKey, curve);

        var ephemeralPublicKey = ExportUncompressedPublicKey(ephemeral, coordLen);
        var sharedSecret = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);
        Span<byte> encryptionKey = stackalloc byte[AesKeySize];

        try
        {
            DeriveEncryptionKey(sharedSecret, ephemeralPublicKey, recipientPublicKey, sharedInfo, curve, activePolicy, encryptionKey);

            var aesResult = new AesGcmCore(activePolicy).Encrypt(
                plaintext,
                encryptionKey,
                nonce,
                associatedData);

            return new EciesEncryptionResult
            {
                Ciphertext = aesResult.Ciphertext,
                Nonce = aesResult.Nonce,
                EphemeralPublicKey = ephemeralPublicKey
            };
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            SecureMemoryOperations.SecureClear(encryptionKey);
        }
#endif
    }

    /// <summary>
    /// Decrypts and authenticates an ECIES ciphertext using the recipient's private key scalar.
    /// </summary>
    /// <param name="ciphertext">The AES-256-GCM ciphertext including the 16-byte authentication tag.</param>
    /// <param name="ephemeralPublicKey">The sender's ephemeral uncompressed SEC1 public key (<c>0x04 || X || Y</c>).</param>
    /// <param name="nonce">The 12-byte AES-256-GCM nonce.</param>
    /// <param name="recipientPrivateKey">The recipient's raw big-endian private scalar (32 bytes for P-256, 48 bytes for P-384).</param>
    /// <param name="curve">The NIST curve (<see cref="EciesCurve.P256"/> or <see cref="EciesCurve.P384"/>).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) for AES-256-GCM.</param>
    /// <param name="sharedInfo">Optional context info bound into the HKDF key derivation.</param>
    /// <returns>The decrypted plaintext.</returns>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> recipientPrivateKey,
        EciesCurve curve,
        ReadOnlySpan<byte> associatedData = default,
        ReadOnlySpan<byte> sharedInfo = default)
    {
        var activePolicy = EffectivePolicy;
        ValidateCurveAndPolicy(curve, activePolicy);
        ValidateUncompressedPublicKey(ephemeralPublicKey, curve);
        ValidatePrivateScalar(recipientPrivateKey, curve);

        if (ciphertext.Length < TagSize)
        {
            throw new CryptographicException($"ECIES ciphertext is too short (minimum {TagSize} bytes).");
        }

        if (nonce.Length != NonceSize)
        {
            throw new ArgumentException($"ECIES nonce must be {NonceSize} bytes, got {nonce.Length}.", nameof(nonce));
        }

        var curveBits = (int)curve;
        var coordLen = GetCoordinateSize(curve);

#if NETSTANDARD
        Span<byte> recipientPublicKey = stackalloc byte[1 + (2 * coordLen)];
        Span<byte> sharedSecret = stackalloc byte[coordLen];
        Span<byte> encryptionKey = stackalloc byte[AesKeySize];

        try
        {
            if (!NistCurveMath.TryDerivePublicKey(recipientPrivateKey, recipientPublicKey, curveBits))
            {
                throw new CryptographicException($"Failed to derive recipient NIST P-{curveBits} public key.");
            }

            if (!NistCurveMath.TryComputeSharedSecret(recipientPrivateKey, ephemeralPublicKey, sharedSecret, curveBits))
            {
                throw new CryptographicException($"Failed to compute NIST P-{curveBits} ECDH shared secret.");
            }

            DeriveEncryptionKey(sharedSecret, ephemeralPublicKey, recipientPublicKey, sharedInfo, curve, activePolicy, encryptionKey);

            return new AesGcmCore(activePolicy).Decrypt(
                ciphertext,
                encryptionKey,
                nonce,
                associatedData);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            SecureMemoryOperations.SecureClear(encryptionKey);
        }
#else
        using var recipient = ImportPrivateKey(recipientPrivateKey, curve);
        using var ephemeralPeer = ImportPublicKey(ephemeralPublicKey, curve);

        var recipientPublicKey = ExportUncompressedPublicKey(recipient, coordLen);
        var sharedSecret = recipient.DeriveRawSecretAgreement(ephemeralPeer.PublicKey);
        Span<byte> encryptionKey = stackalloc byte[AesKeySize];

        try
        {
            DeriveEncryptionKey(sharedSecret, ephemeralPublicKey, recipientPublicKey, sharedInfo, curve, activePolicy, encryptionKey);

            return new AesGcmCore(activePolicy).Decrypt(
                ciphertext,
                encryptionKey,
                nonce,
                associatedData);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            SecureMemoryOperations.SecureClear(encryptionKey);
        }
#endif
    }

    private static void ValidateCurveAndPolicy(EciesCurve curve, SecurityPolicyOptions activePolicy)
    {
        switch (curve)
        {
            case EciesCurve.P256:
                activePolicy.ValidateKeyAgreement("ECDH-P256");
                activePolicy.ValidateHash("SHA256");
                break;
            case EciesCurve.P384:
                activePolicy.ValidateKeyAgreement("ECDH-P384");
                activePolicy.ValidateHash("SHA384");
                break;
            default:
                throw new ArgumentException($"Unsupported ECIES curve: {curve}. Supported curves are P256 and P384.", nameof(curve));
        }

        activePolicy.ValidateSymmetric("AES-GCM");
        activePolicy.ValidateKeySize("AES-GCM", AesKeySize * 8);
    }

    private static int GetCoordinateSize(EciesCurve curve) => curve switch
    {
        EciesCurve.P256 => 32,
        EciesCurve.P384 => 48,
        _ => throw new ArgumentException($"Unsupported ECIES curve: {curve}.", nameof(curve))
    };

    private static HashAlgorithmName GetKdfHash(EciesCurve curve) => curve switch
    {
        EciesCurve.P256 => HashAlgorithmName.SHA256,
        EciesCurve.P384 => HashAlgorithmName.SHA384,
        _ => throw new ArgumentException($"Unsupported ECIES curve: {curve}.", nameof(curve))
    };

    private static ReadOnlySpan<byte> GetDomainLabel(EciesCurve curve) => curve switch
    {
        EciesCurve.P256 => P256DomainLabel,
        EciesCurve.P384 => P384DomainLabel,
        _ => throw new ArgumentException($"Unsupported ECIES curve: {curve}.", nameof(curve))
    };

    private static ReadOnlySpan<byte> GetCurveOrder(EciesCurve curve) => curve switch
    {
        EciesCurve.P256 => P256Order,
        EciesCurve.P384 => P384Order,
        _ => throw new ArgumentException($"Unsupported ECIES curve: {curve}.", nameof(curve))
    };

    private static void ValidateUncompressedPublicKey(ReadOnlySpan<byte> publicKey, EciesCurve curve)
    {
        var curveBits = (int)curve;
        var coordLen = GetCoordinateSize(curve);
        var expectedLen = 1 + (2 * coordLen);

        if (publicKey.Length != expectedLen || publicKey[0] != 0x04)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                $"ECIES P-{curveBits} public key must be a {expectedLen}-byte uncompressed SEC1 point starting with 0x04.");
        }

        var x = publicKey.Slice(1, coordLen);
        var y = publicKey.Slice(1 + coordLen, coordLen);
        NistCurveMath.ValidatePointOnCurve(x, y, curveBits);
    }

    private static void ValidatePrivateScalar(ReadOnlySpan<byte> scalar, EciesCurve curve)
    {
        var coordLen = GetCoordinateSize(curve);
        var order = GetCurveOrder(curve);
        if (scalar.Length != coordLen || !HpkeCore.IsValidNistScalar(scalar, order))
        {
            throw new ArgumentException(
                $"ECIES P-{(int)curve} private key must be a {coordLen}-byte non-zero scalar strictly less than the curve order.",
                nameof(scalar));
        }
    }

#if NETSTANDARD
    private static void GenerateValidPrivateScalar(Span<byte> destination, int curveBits)
    {
        for (var attempt = 0; attempt < 256; attempt++)
        {
            SecureRandomNumberGenerator.Fill(destination);
            if (NistCurveMath.IsValidPrivateScalar(destination, curveBits))
            {
                return;
            }
        }

        throw new CryptographicException($"Failed to sample a valid NIST P-{curveBits} private scalar.");
    }
#else
    private static ECDiffieHellman ImportPublicKey(ReadOnlySpan<byte> uncompressedPoint, EciesCurve curve)
    {
        var curveBits = (int)curve;
        var coordLen = GetCoordinateSize(curve);
        var parameters = new ECParameters
        {
            Curve = EccCurveSelector.GetECCurve(curveBits),
            Q = new ECPoint
            {
                X = uncompressedPoint.Slice(1, coordLen).ToArray(),
                Y = uncompressedPoint.Slice(1 + coordLen, coordLen).ToArray()
            }
        };

        return ECDiffieHellman.Create(parameters);
    }

    private static ECDiffieHellman ImportPrivateKey(ReadOnlySpan<byte> scalar, EciesCurve curve)
    {
        var curveBits = (int)curve;
        var ecParams = new ECParameters
        {
            Curve = EccCurveSelector.GetECCurve(curveBits),
            D = scalar.ToArray()
        };

        byte[]? sec1Der = null;
        try
        {
            sec1Der = Asn1KeyCodec.EncodeEcdsaSec1PrivateKey(ecParams, curveBits);
            var ecdh = ECDiffieHellman.Create();
            try
            {
                ecdh.ImportECPrivateKey(sec1Der, out _);
                return ecdh;
            }
            catch
            {
                ecdh.Dispose();
                throw;
            }
        }
        finally
        {
            Asn1KeyCodec.ClearEcParameters(ref ecParams);
            if (sec1Der != null)
            {
                SecureMemoryOperations.SecureClear(sec1Der);
            }
        }
    }

    private static byte[] ExportUncompressedPublicKey(ECDiffieHellman ecdh, int coordLen)
    {
        var parameters = ecdh.ExportParameters(includePrivateParameters: false);
        var x = parameters.Q.X ?? throw new CryptographicException("Failed to export EC public key X coordinate.");
        var y = parameters.Q.Y ?? throw new CryptographicException("Failed to export EC public key Y coordinate.");

        var uncompressed = new byte[1 + (2 * coordLen)];
        uncompressed[0] = 0x04;
        CopyLeftPadded(x, uncompressed.AsSpan(1, coordLen));
        CopyLeftPadded(y, uncompressed.AsSpan(1 + coordLen, coordLen));
        return uncompressed;
    }

    private static void CopyLeftPadded(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        destination.Clear();
        source.CopyTo(destination.Slice(destination.Length - source.Length));
    }
#endif

    private static void DeriveEncryptionKey(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> sharedInfo,
        EciesCurve curve,
        SecurityPolicyOptions activePolicy,
        Span<byte> encryptionKey)
    {
        var label = GetDomainLabel(curve);
        var infoBuffer = new byte[label.Length + recipientPublicKey.Length + sharedInfo.Length];
        try
        {
            var offset = 0;
            label.CopyTo(infoBuffer.AsSpan(offset));
            offset += label.Length;
            recipientPublicKey.CopyTo(infoBuffer.AsSpan(offset));
            offset += recipientPublicKey.Length;
            sharedInfo.CopyTo(infoBuffer.AsSpan(offset));

            var hkdf = new HkdfCore(activePolicy);
            hkdf.DeriveKey(sharedSecret, ephemeralPublicKey, infoBuffer, encryptionKey, GetKdfHash(curve));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(infoBuffer);
        }
    }
}
