using System.Numerics;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ecdsa;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Rsa;

internal sealed class RsaCore
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a RsaCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; uses the current policy when omitted.</param>
    public RsaCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }
    /// <summary>
    /// Generates an RSA key pair with the specified key size.
    /// </summary>
    /// <param name="keySize">The size of the key in bits (typically 2048 or 4096).</param>
    /// <returns>An <see cref="RsaKeyPair"/> containing the generated public and private keys.</returns>
    public RsaKeyPair GenerateKeyPair(int keySize)
    {
        InputValidator.ValidateRsaKeySize(keySize, nameof(keySize));

#if NETSTANDARD2_0
        using var rsa = RSA.Create();
        rsa.KeySize = keySize;
#else
        using var rsa = RSA.Create(keySize);
#endif
        var parameters = rsa.ExportParameters(includePrivateParameters: true);
        try
        {
            ValidateGeneratedParameters(parameters);

            return new RsaKeyPair(
                new RsaPublicKey(
                    BytesToBigInteger(parameters.Modulus!),
                    BytesToBigInteger(parameters.Exponent!)
                ),
                new RsaPrivateKey(
                    BytesToBigInteger(parameters.Modulus!),
                    BytesToBigInteger(parameters.D!),
                    BytesToBigInteger(parameters.P!),
                    BytesToBigInteger(parameters.Q!),
                    BytesToBigInteger(parameters.Exponent!)
                )
            );
        }
        finally
        {
            Asn1KeyCodec.ClearRsaParameters(ref parameters);
        }
    }

    /// <summary>
    /// Generates an RSA key pair encoded as DER PKCS#8 private key and DER SPKI public key.
    /// </summary>
    /// <param name="keySizeBits">The RSA key size in bits (minimum 2048).</param>
    /// <returns>The DER-encoded PKCS#8 private key and SPKI public key.</returns>
    public static (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey) GenerateDerKeyPair(int keySizeBits = 2048)
    {
        InputValidator.ValidateRsaKeySize(keySizeBits, nameof(keySizeBits));

#if NETSTANDARD
        using var rsa = RSA.Create();
        rsa.KeySize = keySizeBits;
        var parameters = rsa.ExportParameters(includePrivateParameters: true);
        try
        {
            ValidateGeneratedParameters(parameters);
            var pkcs8 = Asn1KeyCodec.EncodeRsaPkcs8PrivateKey(parameters);
            var spki = Asn1KeyCodec.EncodeRsaSubjectPublicKeyInfo(parameters);
            return (pkcs8, spki);
        }
        finally
        {
            Asn1KeyCodec.ClearRsaParameters(ref parameters);
        }
#else
        using var rsa = RSA.Create(keySizeBits);
        return (rsa.ExportPkcs8PrivateKey(), rsa.ExportSubjectPublicKeyInfo());
#endif
    }

    /// <summary>
    /// Signs data using a DER-encoded PKCS#8 RSA private key.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="pkcs8PrivateKey">The RFC 5208 DER PKCS#8 private key.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The RSA signature padding (PKCS#1 v1.5 or PSS).</param>
    /// <returns>The RSA signature bytes.</returns>
    public static byte[] SignPkcs8(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> pkcs8PrivateKey,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ValidateSignVerifyParameters(hashAlgorithm, padding);

        var (rsa, keySizeBits) = ImportPrivateKeyInstance(pkcs8PrivateKey);
        using (rsa)
        {
            return SignValidatedInstance(rsa, (keySizeBits + 7) / 8, data, hashAlgorithm, padding);
        }
    }

    /// <summary>
    /// Signs data using a DER-encoded PKCS#8 RSA private key into a caller-provided buffer.
    /// </summary>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="pkcs8PrivateKey">The RFC 5208 DER PKCS#8 private key.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The RSA signature padding (PKCS#1 v1.5 or PSS).</param>
    /// <param name="destination">The destination buffer for the signature bytes.</param>
    /// <param name="bytesWritten">When this method returns, contains the number of signature bytes written.</param>
    /// <returns><see langword="true"/> if the signature was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    public static bool TrySignPkcs8(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> pkcs8PrivateKey,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding,
        Span<byte> destination,
        out int bytesWritten)
    {
        ValidateSignVerifyParameters(hashAlgorithm, padding);

        var (rsa, keySizeBits) = ImportPrivateKeyInstance(pkcs8PrivateKey);
        using (rsa)
        {
            return TrySignValidatedInstance(rsa, (keySizeBits + 7) / 8, data, hashAlgorithm, padding, destination, out bytesWritten);
        }
    }

    /// <summary>
    /// Verifies an RSA signature using a DER-encoded SubjectPublicKeyInfo public key.
    /// </summary>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The signature bytes to verify.</param>
    /// <param name="spkiPublicKey">The RFC 5280 DER SubjectPublicKeyInfo public key.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The RSA signature padding (PKCS#1 v1.5 or PSS).</param>
    /// <returns>True if the signature is valid; false if the signature does not match.</returns>
    public static bool VerifySpki(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> spkiPublicKey,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        ValidateSignVerifyParameters(hashAlgorithm, padding);

        var (rsa, keySizeBits) = ImportPublicKeyInstance(spkiPublicKey);
        using (rsa)
        {
            return VerifyValidatedInstance(rsa, (keySizeBits + 7) / 8, data, signature, hashAlgorithm, padding);
        }
    }

    /// <summary>
    /// Imports and strictly validates a DER-encoded PKCS#8 RSA private key into a reusable <see cref="RSA"/> instance.
    /// </summary>
    internal static (RSA Key, int KeySizeBits) ImportPrivateKeyInstance(ReadOnlySpan<byte> pkcs8PrivateKey)
    {
        if (pkcs8PrivateKey.IsEmpty)
        {
            throw new ArgumentException("RSA private key cannot be empty.", nameof(pkcs8PrivateKey));
        }

#if NETSTANDARD
        var parameters = Asn1KeyCodec.DecodeRsaPkcs8PrivateKey(pkcs8PrivateKey);
        RSA? rsa = null;
        try
        {
            rsa = RSA.Create();
            rsa.ImportParameters(parameters);
            var keySize = rsa.KeySize;
            ValidateMinimumKeySize(keySize);
            var result = rsa;
            rsa = null;
            return (result, keySize);
        }
        finally
        {
            rsa?.Dispose();
            Asn1KeyCodec.ClearRsaParameters(ref parameters);
        }
#else
        var keySizeBits = Asn1KeyCodec.ValidateRsaPkcs8PrivateKey(pkcs8PrivateKey);
        var rsa = RSA.Create();
        try
        {
            rsa.ImportPkcs8PrivateKey(pkcs8PrivateKey, out var bytesRead);
            if (bytesRead != pkcs8PrivateKey.Length)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSA PKCS#8 private key contains trailing bytes.");
            }

            return (rsa, keySizeBits);
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
#endif
    }

    /// <summary>
    /// Imports and strictly validates a DER-encoded SubjectPublicKeyInfo RSA public key into a reusable <see cref="RSA"/> instance.
    /// </summary>
    internal static (RSA Key, int KeySizeBits) ImportPublicKeyInstance(ReadOnlySpan<byte> spkiPublicKey)
    {
        if (spkiPublicKey.IsEmpty)
        {
            throw new ArgumentException("RSA public key cannot be empty.", nameof(spkiPublicKey));
        }

#if NETSTANDARD
        var parameters = Asn1KeyCodec.DecodeRsaSubjectPublicKeyInfo(spkiPublicKey);
        var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(parameters);
            var keySize = rsa.KeySize;
            ValidateMinimumKeySize(keySize);
            return (rsa, keySize);
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
#else
        var keySizeBits = Asn1KeyCodec.ValidateRsaSubjectPublicKeyInfo(spkiPublicKey);
        var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(spkiPublicKey, out var bytesRead);
            if (bytesRead != spkiPublicKey.Length)
            {
                throw new KeyFormatException(
                    KeyValidationFailureReason.TrailingBytes,
                    "RSA SubjectPublicKeyInfo public key contains trailing bytes.");
            }

            return (rsa, keySizeBits);
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
#endif
    }

    /// <summary>
    /// Validates a caller-provided <see cref="RSA"/> instance against the minimum 2048-bit key size requirement.
    /// </summary>
    internal static int ValidateInstanceKeySize(RSA key, string paramName)
    {
#if NETSTANDARD
        if (key is null)
        {
            throw new ArgumentNullException(paramName);
        }
#else
        ArgumentNullException.ThrowIfNull(key, paramName);
#endif
        var keySizeBits = key.KeySize;
        ValidateMinimumKeySize(keySizeBits);
        return (keySizeBits + 7) / 8;
    }

    /// <summary>
    /// Signs data using a pre-validated <see cref="RSA"/> instance and returns the signature bytes.
    /// </summary>
    internal static byte[] SignValidatedInstance(
        RSA rsa,
        int signatureSizeInBytes,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        var signature = new byte[signatureSizeInBytes];
        if (!TrySignValidatedInstance(rsa, signatureSizeInBytes, data, hashAlgorithm, padding, signature, out var bytesWritten) ||
            bytesWritten != signatureSizeInBytes)
        {
            throw new CryptographicException(
                $"Unexpected RSA signature length {bytesWritten}; expected {signatureSizeInBytes} bytes.");
        }

        return signature;
    }

    /// <summary>
    /// Attempts to sign data using a pre-validated <see cref="RSA"/> instance into <paramref name="destination"/>.
    /// Uses zero-allocation stack hashing + <c>TrySignHash</c> on .NET 8+.
    /// </summary>
    internal static bool TrySignValidatedInstance(
        RSA rsa,
        int signatureSizeInBytes,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding,
        Span<byte> destination,
        out int bytesWritten)
    {
        if (destination.Length < signatureSizeInBytes)
        {
            bytesWritten = 0;
            return false;
        }

#if NETSTANDARD2_0
        var signature = rsa.SignData(data.ToArray(), hashAlgorithm, padding);
        signature.CopyTo(destination);
        bytesWritten = signature.Length;
        return true;
#elif NETSTANDARD2_1
        return rsa.TrySignData(data, destination, hashAlgorithm, padding, out bytesWritten);
#else
        Span<byte> hash = stackalloc byte[64];
        var hashLen = EcdsaCore.ComputeSha2Hash(data, hashAlgorithm, hash);
        return rsa.TrySignHash(hash.Slice(0, hashLen), destination, hashAlgorithm, padding, out bytesWritten);
#endif
    }

    /// <summary>
    /// Verifies a signature using a pre-validated <see cref="RSA"/> instance.
    /// Uses zero-allocation stack hashing + <c>VerifyHash</c> on .NET 8+.
    /// </summary>
    internal static bool VerifyValidatedInstance(
        RSA rsa,
        int signatureSizeInBytes,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        if (signature.Length != signatureSizeInBytes)
        {
            return false;
        }

#if NETSTANDARD2_0
        return rsa.VerifyData(data.ToArray(), signature.ToArray(), hashAlgorithm, padding);
#elif NETSTANDARD2_1
        return rsa.VerifyData(data, signature, hashAlgorithm, padding);
#else
        Span<byte> hash = stackalloc byte[64];
        var hashLen = EcdsaCore.ComputeSha2Hash(data, hashAlgorithm, hash);
        return rsa.VerifyHash(hash.Slice(0, hashLen), signature, hashAlgorithm, padding);
#endif
    }

    /// <summary>
    /// Encrypts data using RSA public key encryption.
    /// </summary>
    /// <param name="data">The data to encrypt.</param>
    /// <param name="publicKey">The RSA public key.</param>
    /// <param name="padding">The padding mode to use (default: PKCS1).</param>
    /// <param name="hashAlgorithm">The hash algorithm for OAEP padding (default: SHA256).</param>
    /// <returns>The encrypted data.</returns>
    /// <remarks>
    /// <b>Security Note:</b> PKCS#1 v1.5 padding is vulnerable to Bleichenbacher's padding oracle attack.
    /// Use RSA-OAEP for new applications. PKCS#1 v1.5 is only supported for OpenPGP (RFC 4880) compatibility.
    /// </remarks>
    public byte[] Encrypt(
        byte[] data,
        RsaPublicKey publicKey,
        RsaPaddingMode padding = RsaPaddingMode.Pkcs1,
        HashAlgorithmName? hashAlgorithm = null)
    {
        WarnIfPkcs1(padding);
        var encryptionPadding = ResolveEncryptionPadding(padding, hashAlgorithm);

        using var rsa = RSA.Create();
        rsa.ImportParameters(ToRsaParameters(publicKey));
        return rsa.Encrypt(data, encryptionPadding);
    }

    /// <summary>
    /// Decrypts data using RSA private key decryption.
    /// </summary>
    /// <param name="encryptedData">The encrypted data to decrypt.</param>
    /// <param name="privateKey">The RSA private key.</param>
    /// <param name="padding">The padding mode to use (default: PKCS1).</param>
    /// <param name="hashAlgorithm">The hash algorithm for OAEP padding (default: SHA256).</param>
    /// <returns>The decrypted data.</returns>
    /// <remarks>
    /// <b>Security Note:</b> PKCS#1 v1.5 padding is vulnerable to Bleichenbacher's padding oracle attack.
    /// Use RSA-OAEP for new applications. PKCS#1 v1.5 is only supported for OpenPGP (RFC 4880) compatibility.
    /// </remarks>
    public byte[] Decrypt(
        byte[] encryptedData,
        RsaPrivateKey privateKey,
        RsaPaddingMode padding = RsaPaddingMode.Pkcs1,
        HashAlgorithmName? hashAlgorithm = null)
    {
        WarnIfPkcs1(padding);
        var encryptionPadding = ResolveEncryptionPadding(padding, hashAlgorithm);

        using var rsa = RSA.Create();
        rsa.ImportParameters(ToRsaParameters(privateKey));
        return rsa.Decrypt(encryptedData, encryptionPadding);
    }

    /// <summary>
    /// Creates a digital signature for the specified data using RSA-SHA256.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <param name="privateKey">The RSA private key.</param>
    /// <returns>The digital signature.</returns>
    public byte[] Sign(byte[] data, RsaPrivateKey privateKey)
    {
        var parameters = ToRsaParameters(privateKey);
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(parameters);
            ValidateMinimumKeySize(rsa.KeySize);
            return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        finally
        {
            Asn1KeyCodec.ClearRsaParameters(ref parameters);
        }
    }

    /// <summary>
    /// Verifies an RSA-SHA256 digital signature.
    /// </summary>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="publicKey">The RSA public key.</param>
    /// <returns>true if the signature is valid; otherwise, false.</returns>
    public bool Verify(byte[] data, byte[] signature, RsaPublicKey publicKey)
    {
        using var rsa = RSA.Create();
        rsa.ImportParameters(ToRsaParameters(publicKey));
        ValidateMinimumKeySize(rsa.KeySize);
        if (signature.Length != rsa.KeySize / 8)
        {
            return false;
        }

        return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    internal RSAParameters ToRsaParameters(RsaPublicKey publicKey)
    {
        return new RSAParameters
        {
            Modulus = BigIntegerToBytes(publicKey.Modulus),
            Exponent = BigIntegerToBytes(publicKey.Exponent)
        };
    }

    internal RSAParameters ToRsaParameters(RsaPrivateKey privateKey)
    {
        var modulusBytes = BigIntegerToBytes(privateKey.Modulus);
        var exponentBytes = BigIntegerToBytes(privateKey.E);
        var dBytes = PadLeft(BigIntegerToBytes(privateKey.D), modulusBytes.Length);

        // .NET RSA CRT requires P > Q. If P < Q, swap them.
        // This is necessary because OpenPGP doesn't enforce P > Q order.
        var p = privateKey.P;
        var q = privateKey.Q;
        if (p < q)
        {
            (p, q) = (q, p);
        }

        // .NET RSA expects P and Q to be exactly half the modulus length
        var halfModulusLen = (modulusBytes.Length + 1) / 2;

        var pBytes = PadLeft(BigIntegerToBytes(p), halfModulusLen);
        var qBytes = PadLeft(BigIntegerToBytes(q), halfModulusLen);

        var pMinusOne = p - BigInteger.One;
        var qMinusOne = q - BigInteger.One;

        var dpBytes = PadLeft(BigIntegerToBytes(PositiveModulo(privateKey.D, pMinusOne)), halfModulusLen);
        var dqBytes = PadLeft(BigIntegerToBytes(PositiveModulo(privateKey.D, qMinusOne)), halfModulusLen);

        // InverseQ = q^-1 mod p (using Fermat's little theorem: q^(p-2) mod p)
        var inverseQValue = BigInteger.ModPow(q, p - 2, p);
        var inverseQBytes = PadLeft(BigIntegerToBytes(inverseQValue), halfModulusLen);

        return new RSAParameters
        {
            Modulus = modulusBytes,
            Exponent = exponentBytes,
            D = dBytes,
            P = pBytes,
            Q = qBytes,
            DP = dpBytes,
            DQ = dqBytes,
            InverseQ = inverseQBytes
        };
    }

    /// <summary>
    /// Converts a big-endian byte array to BigInteger
    /// </summary>
    private static BigInteger BytesToBigInteger(byte[] bytes)
    {
        // BigInteger constructor expects little-endian with optional sign byte
        var leBytes = new byte[bytes.Length + 1];
        for (var i = 0; i < bytes.Length; i++)
        {
            leBytes[bytes.Length - 1 - i] = bytes[i];
        }
        leBytes[bytes.Length] = 0; // Ensure positive
        return new BigInteger(leBytes);
    }

    /// <summary>
    /// Converts a BigInteger to big-endian bytes (unsigned)
    /// </summary>
    private static byte[] BigIntegerToBytes(BigInteger value)
    {
        if (value.IsZero)
        {
            return [0];
        }

        var littleEndian = value.ToByteArray();
        var length = littleEndian.Length;

        // Skip sign byte if present
        while (length > 1 && littleEndian[length - 1] == 0)
        {
            length--;
        }

        var result = new byte[length];
        for (var i = 0; i < length; i++)
        {
            result[i] = littleEndian[length - 1 - i];
        }

        return result;
    }

    private static byte[] PadLeft(byte[] value, int length)
    {
        if (value.Length == length)
        {
            return value;
        }

        if (value.Length > length)
        {
            var result = new byte[length];
            Array.Copy(value, value.Length - length, result, 0, length);
            return result;
        }

        var padded = new byte[length];
        Array.Copy(value, 0, padded, length - value.Length, value.Length);
        return padded;
    }

    private static BigInteger PositiveModulo(BigInteger value, BigInteger modulus)
    {
        if (modulus.IsZero)
        {
            throw new DivideByZeroException();
        }

        var result = BigInteger.Remainder(value, modulus);
        return result.Sign < 0 ? result + modulus : result;
    }

    private static readonly DateTime Pkcs1DeprecationDate = new(2028, 1, 1);

    private static void WarnIfPkcs1(RsaPaddingMode padding)
    {
        if (padding == RsaPaddingMode.Pkcs1)
        {
            CryptoAudit.AlertWeakAlgorithm(
                "RSA-PKCS1v1.5",
                "PKCS#1 v1.5 padding is vulnerable to Bleichenbacher's padding oracle attack (CVE-1998-ROBOT).",
                "RSA-OAEP with SHA-256",
                WeakAlgorithmSeverity.Warning);
            CryptoAudit.WarnDeprecated("RSA-PKCS1v1.5", "RSA-OAEP", Pkcs1DeprecationDate);
        }
    }

    private RSAEncryptionPadding ResolveEncryptionPadding(RsaPaddingMode padding, HashAlgorithmName? hashAlgorithm)
    {
        if (padding == RsaPaddingMode.Oaep)
        {
            policy.ValidateHash((hashAlgorithm ?? HashAlgorithmName.SHA256).Name ?? "Unknown");
        }

        return padding switch
        {
            RsaPaddingMode.Pkcs1 => RSAEncryptionPadding.Pkcs1,
            RsaPaddingMode.Oaep => RSAEncryptionPadding.CreateOaep(hashAlgorithm ?? HashAlgorithmName.SHA256),
            _ => throw new ArgumentOutOfRangeException(nameof(padding), padding, "Unsupported RSA padding mode.")
        };
    }

    internal static void ValidateMinimumKeySize(int keySizeBits)
    {
        if (keySizeBits < InputValidator.MIN_SECURE_KEY_SIZE_BITS)
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.WeakKeySize,
                $"RSA key size {keySizeBits} bits is below the minimum required {InputValidator.MIN_SECURE_KEY_SIZE_BITS} bits.",
                actualKeySizeBits: keySizeBits,
                expectedKeySizeBits: InputValidator.MIN_SECURE_KEY_SIZE_BITS);
        }
    }

    internal static void ValidateSignVerifyParameters(HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
#if NETSTANDARD
        if (padding is null)
        {
            throw new ArgumentNullException(nameof(padding));
        }
#else
        ArgumentNullException.ThrowIfNull(padding);
#endif

        if (padding != RSASignaturePadding.Pkcs1 && padding != RSASignaturePadding.Pss)
        {
            throw new ArgumentException("Only PKCS#1 v1.5 and PSS RSA signature paddings are supported.", nameof(padding));
        }

        if (hashAlgorithm != HashAlgorithmName.SHA256 &&
            hashAlgorithm != HashAlgorithmName.SHA384 &&
            hashAlgorithm != HashAlgorithmName.SHA512)
        {
            throw new ArgumentException(
                $"Unsupported hash algorithm '{hashAlgorithm.Name}'. Supported algorithms are SHA256, SHA384, and SHA512.",
                nameof(hashAlgorithm));
        }
    }

    private static void ValidateGeneratedParameters(RSAParameters parameters)
    {
        if (parameters.Modulus is null ||
            parameters.Exponent is null ||
            parameters.D is null ||
            parameters.P is null ||
            parameters.Q is null)
        {
            throw new InvalidOperationException("RSA provider did not return the expected private key components.");
        }
    }
}

/// <summary>
/// Represents an RSA key pair containing both public and private keys.
/// </summary>
/// <param name="publicKey">The RSA public key.</param>
/// <param name="privateKey">The RSA private key.</param>
public sealed class RsaKeyPair(RsaPublicKey publicKey, RsaPrivateKey privateKey)
{
    /// <summary>
    /// Gets the RSA public key.
    /// </summary>
    public RsaPublicKey PublicKey { get; } = publicKey;

    /// <summary>
    /// Gets the RSA private key.
    /// </summary>
    public RsaPrivateKey PrivateKey { get; } = privateKey;
}

/// <summary>
/// Represents an RSA public key.
/// </summary>
/// <param name="modulus">The RSA modulus (n).</param>
/// <param name="exponent">The public exponent (e).</param>
public sealed class RsaPublicKey(BigInteger modulus, BigInteger exponent)
{
    /// <summary>
    /// Gets the RSA modulus (n).
    /// </summary>
    public BigInteger Modulus { get; } = modulus;

    /// <summary>
    /// Gets the public exponent (e).
    /// </summary>
    public BigInteger Exponent { get; } = exponent;
}

/// <summary>
/// Represents an RSA private key.
/// </summary>
/// <param name="modulus">The RSA modulus (n).</param>
/// <param name="d">The private exponent (d).</param>
/// <param name="p">The first prime factor of n.</param>
/// <param name="q">The second prime factor of n.</param>
/// <param name="e">The public exponent (e).</param>
public sealed class RsaPrivateKey(BigInteger modulus, BigInteger d, BigInteger p, BigInteger q, BigInteger e)
{
    /// <summary>
    /// Gets the RSA modulus (n).
    /// </summary>
    public BigInteger Modulus { get; } = modulus;

    /// <summary>
    /// Gets the private exponent (d).
    /// </summary>
    public BigInteger D { get; } = d;

    /// <summary>
    /// Gets the first prime factor of n.
    /// </summary>
    public BigInteger P { get; } = p;

    /// <summary>
    /// Gets the second prime factor of n.
    /// </summary>
    public BigInteger Q { get; } = q;

    /// <summary>
    /// Gets the public exponent (e).
    /// </summary>
    public BigInteger E { get; } = e;
}
