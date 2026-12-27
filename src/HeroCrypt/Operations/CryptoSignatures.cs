using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ecdsa;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Rsa;
#if NETSTANDARD
using HeroCrypt.Security;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// Stateless, lock-free, low-allocation digital signature and MAC operations using <see cref="ReadOnlySpan{T}"/>.
/// </summary>
/// <remarks>
/// <para>
/// Designed for high-throughput signing and verification hot paths (such as JWT/JOSE and SD-JWT),
/// avoiding builder allocations and synchronization locks.
/// </para>
/// <para>
/// <b>Strict Exception Semantics:</b> All verification methods throw <see cref="ArgumentException"/> or
/// <see cref="KeyFormatException"/> (a subclass of <see cref="CryptographicException"/>) when the key format
/// is invalid (malformed ASN.1 DER, trailing bytes, curve OID mismatch, RSA key size below 2048 bits,
/// non-canonical point encoding, or wrong key length). Verification returns <c>false</c>
/// only when the key is valid and the signature does not match (including wrong signature length or non-P1363 format).
/// </para>
/// </remarks>
public static class CryptoSignatures
{
#if !NETSTANDARD2_0
    private const int Sha256MacSize = 32;
    private const int Sha384MacSize = 48;
    private const int Sha512MacSize = 64;
#endif

    /// <summary>
    /// Computes an HMAC-SHA256 authentication tag (JOSE HS256).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <returns>The 32-byte HMAC-SHA256 tag.</returns>
    public static byte[] ComputeHmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        ValidateHmacKey(key);
#if NETSTANDARD
        var keyArray = key.ToArray();
        try
        {
            using var hmac = new HMACSHA256(keyArray);
            return hmac.ComputeHash(data.ToArray());
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
        }
#else
        return HMACSHA256.HashData(key, data);
#endif
    }

    /// <summary>
    /// Computes an HMAC-SHA384 authentication tag (JOSE HS384).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <returns>The 48-byte HMAC-SHA384 tag.</returns>
    public static byte[] ComputeHmacSha384(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        ValidateHmacKey(key);
#if NETSTANDARD
        var keyArray = key.ToArray();
        try
        {
            using var hmac = new HMACSHA384(keyArray);
            return hmac.ComputeHash(data.ToArray());
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
        }
#else
        return HMACSHA384.HashData(key, data);
#endif
    }

    /// <summary>
    /// Computes an HMAC-SHA512 authentication tag (JOSE HS512).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes to authenticate.</param>
    /// <returns>The 64-byte HMAC-SHA512 tag.</returns>
    public static byte[] ComputeHmacSha512(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        ValidateHmacKey(key);
#if NETSTANDARD
        var keyArray = key.ToArray();
        try
        {
            using var hmac = new HMACSHA512(keyArray);
            return hmac.ComputeHash(data.ToArray());
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
        }
#else
        return HMACSHA512.HashData(key, data);
#endif
    }

    /// <summary>
    /// Verifies an HMAC-SHA256 authentication tag in constant time (JOSE HS256).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes that were authenticated.</param>
    /// <param name="expectedMac">The expected MAC tag bytes.</param>
    /// <returns>True if the MAC is valid; otherwise, false.</returns>
    public static bool VerifyHmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
    {
        ValidateHmacKey(key);
#if NETSTANDARD2_0
        var keyArray = key.ToArray();
        byte[]? computed = null;
        try
        {
            using var hmac = new HMACSHA256(keyArray);
            computed = hmac.ComputeHash(data.ToArray());
            return SecureMemoryOperations.ConstantTimeEquals(computed, expectedMac);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            if (computed is not null)
            {
                SecureMemoryOperations.SecureClear(computed);
            }
        }
#elif NETSTANDARD2_1
        var keyArray = key.ToArray();
        Span<byte> computed = stackalloc byte[Sha256MacSize];
        try
        {
            using var hmac = new HMACSHA256(keyArray);
            hmac.TryComputeHash(data, computed, out _);
            return CryptographicOperations.FixedTimeEquals(computed, expectedMac);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            CryptographicOperations.ZeroMemory(computed);
        }
#else
        Span<byte> computed = stackalloc byte[Sha256MacSize];
        try
        {
            HMACSHA256.HashData(key, data, computed);
            return CryptographicOperations.FixedTimeEquals(computed, expectedMac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(computed);
        }
#endif
    }

    /// <summary>
    /// Verifies an HMAC-SHA384 authentication tag in constant time (JOSE HS384).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes that were authenticated.</param>
    /// <param name="expectedMac">The expected MAC tag bytes.</param>
    /// <returns>True if the MAC is valid; otherwise, false.</returns>
    public static bool VerifyHmacSha384(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
    {
        ValidateHmacKey(key);
#if NETSTANDARD2_0
        var keyArray = key.ToArray();
        byte[]? computed = null;
        try
        {
            using var hmac = new HMACSHA384(keyArray);
            computed = hmac.ComputeHash(data.ToArray());
            return SecureMemoryOperations.ConstantTimeEquals(computed, expectedMac);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            if (computed is not null)
            {
                SecureMemoryOperations.SecureClear(computed);
            }
        }
#elif NETSTANDARD2_1
        var keyArray = key.ToArray();
        Span<byte> computed = stackalloc byte[Sha384MacSize];
        try
        {
            using var hmac = new HMACSHA384(keyArray);
            hmac.TryComputeHash(data, computed, out _);
            return CryptographicOperations.FixedTimeEquals(computed, expectedMac);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            CryptographicOperations.ZeroMemory(computed);
        }
#else
        Span<byte> computed = stackalloc byte[Sha384MacSize];
        try
        {
            HMACSHA384.HashData(key, data, computed);
            return CryptographicOperations.FixedTimeEquals(computed, expectedMac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(computed);
        }
#endif
    }

    /// <summary>
    /// Verifies an HMAC-SHA512 authentication tag in constant time (JOSE HS512).
    /// </summary>
    /// <param name="key">The shared secret key (must be non-empty).</param>
    /// <param name="data">The message bytes that were authenticated.</param>
    /// <param name="expectedMac">The expected MAC tag bytes.</param>
    /// <returns>True if the MAC is valid; otherwise, false.</returns>
    public static bool VerifyHmacSha512(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedMac)
    {
        ValidateHmacKey(key);
#if NETSTANDARD2_0
        var keyArray = key.ToArray();
        byte[]? computed = null;
        try
        {
            using var hmac = new HMACSHA512(keyArray);
            computed = hmac.ComputeHash(data.ToArray());
            return SecureMemoryOperations.ConstantTimeEquals(computed, expectedMac);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            if (computed is not null)
            {
                SecureMemoryOperations.SecureClear(computed);
            }
        }
#elif NETSTANDARD2_1
        var keyArray = key.ToArray();
        Span<byte> computed = stackalloc byte[Sha512MacSize];
        try
        {
            using var hmac = new HMACSHA512(keyArray);
            hmac.TryComputeHash(data, computed, out _);
            return CryptographicOperations.FixedTimeEquals(computed, expectedMac);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            CryptographicOperations.ZeroMemory(computed);
        }
#else
        Span<byte> computed = stackalloc byte[Sha512MacSize];
        try
        {
            HMACSHA512.HashData(key, data, computed);
            return CryptographicOperations.FixedTimeEquals(computed, expectedMac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(computed);
        }
#endif
    }

    /// <summary>
    /// Signs data using an RSA PKCS#8 DER private key (JOSE RS256/384/512 and PS256/384/512).
    /// </summary>
    /// <param name="privateKeyPkcs8">The RFC 5208 DER-encoded PKCS#8 RSA private key (minimum 2048 bits).</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <returns>The RSA signature bytes.</returns>
    public static byte[] SignRsa(
        ReadOnlySpan<byte> privateKeyPkcs8,
        ReadOnlySpan<byte> data,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        return RsaCore.SignPkcs8(data, privateKeyPkcs8, hashAlgorithm, padding);
    }

    /// <summary>
    /// Verifies an RSA signature using an RSA SubjectPublicKeyInfo DER public key (JOSE RS256/384/512 and PS256/384/512).
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded SubjectPublicKeyInfo RSA public key (minimum 2048 bits).</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The RSA signature bytes to verify.</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <param name="padding">The signature padding (<see cref="RSASignaturePadding.Pkcs1"/> or <see cref="RSASignaturePadding.Pss"/>).</param>
    /// <returns>True if the signature is valid; false if the signature does not match.</returns>
    /// <exception cref="ArgumentException">Thrown when the public key is empty or arguments are invalid.</exception>
    /// <exception cref="CryptographicException">Thrown when the public key DER is malformed, has trailing bytes, or is below 2048 bits.</exception>
    public static bool VerifyRsa(
        ReadOnlySpan<byte> publicKeySpki,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding)
    {
        return RsaCore.VerifySpki(data, signature, publicKeySpki, hashAlgorithm, padding);
    }

    /// <summary>
    /// Signs data using an ECDSA PKCS#8 or SEC1 DER private key and produces an IEEE P1363 (r || s) signature
    /// using the canonical JOSE hash for the curve (ES256/ES384/ES512).
    /// </summary>
    /// <param name="privateKeyDer">The DER-encoded PKCS#8 or SEC1 ECDSA private key.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>The fixed-length IEEE P1363 signature (64, 96, or 132 bytes).</returns>
    public static byte[] SignEcdsa(ReadOnlySpan<byte> privateKeyDer, ReadOnlySpan<byte> data, int curveSizeBits)
    {
        var hashAlgorithm = Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(curveSizeBits);
        return EcdsaCore.SignDer(data, privateKeyDer, hashAlgorithm, curveSizeBits);
    }

    /// <summary>
    /// Signs data using an ECDSA PKCS#8 or SEC1 DER private key and produces an IEEE P1363 (r || s) signature.
    /// </summary>
    /// <param name="privateKeyDer">The DER-encoded PKCS#8 or SEC1 ECDSA private key.</param>
    /// <param name="data">The message bytes to sign.</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <returns>The fixed-length IEEE P1363 signature (64, 96, or 132 bytes).</returns>
    public static byte[] SignEcdsa(
        ReadOnlySpan<byte> privateKeyDer,
        ReadOnlySpan<byte> data,
        int curveSizeBits,
        HashAlgorithmName hashAlgorithm)
    {
        return EcdsaCore.SignDer(data, privateKeyDer, hashAlgorithm, curveSizeBits);
    }

    /// <summary>
    /// Verifies an IEEE P1363 ECDSA signature using an ECDSA SubjectPublicKeyInfo DER public key
    /// and the canonical JOSE hash for the curve (ES256/ES384/ES512).
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded SubjectPublicKeyInfo ECDSA public key.</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 (r || s) signature bytes (64, 96, or 132 bytes).</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>True if the signature is valid; false if the signature is invalid or does not match.</returns>
    /// <exception cref="ArgumentException">Thrown when the public key is empty or curve size is unsupported.</exception>
    /// <exception cref="CryptographicException">Thrown when the public key DER is malformed, has trailing bytes, or mismatches the expected curve OID.</exception>
    public static bool VerifyEcdsa(
        ReadOnlySpan<byte> publicKeySpki,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        int curveSizeBits)
    {
        var hashAlgorithm = Asn1KeyCodec.GetRecommendedEcdsaHashAlgorithm(curveSizeBits);
        return EcdsaCore.VerifySpki(data, signature, publicKeySpki, hashAlgorithm, curveSizeBits);
    }

    /// <summary>
    /// Verifies an IEEE P1363 ECDSA signature using an ECDSA SubjectPublicKeyInfo DER public key.
    /// </summary>
    /// <param name="publicKeySpki">The RFC 5280 DER-encoded SubjectPublicKeyInfo ECDSA public key.</param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The IEEE P1363 (r || s) signature bytes (64, 96, or 132 bytes).</param>
    /// <param name="curveSizeBits">The expected NIST curve size in bits (256, 384, or 521).</param>
    /// <param name="hashAlgorithm">The hash algorithm (SHA-256, SHA-384, or SHA-512).</param>
    /// <returns>True if the signature is valid; false if the signature is invalid or does not match.</returns>
    public static bool VerifyEcdsa(
        ReadOnlySpan<byte> publicKeySpki,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        int curveSizeBits,
        HashAlgorithmName hashAlgorithm)
    {
        return EcdsaCore.VerifySpki(data, signature, publicKeySpki, hashAlgorithm, curveSizeBits);
    }

    /// <summary>
    /// Signs data using an Ed25519 private key (JOSE EdDSA).
    /// </summary>
    /// <param name="privateKey">
    /// The Ed25519 private key: a 32-byte raw seed, a 64-byte expanded key (deriving the signing nonce
    /// solely from the first 32-byte seed), or a canonical RFC 8410 DER PKCS#8 <c>PrivateKeyInfo</c>.
    /// </param>
    /// <param name="data">The message bytes to sign.</param>
    /// <returns>The 64-byte Ed25519 signature.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="privateKey"/> has an unsupported length.</exception>
    /// <exception cref="KeyFormatException">Thrown when a DER PKCS#8 private key is malformed or contains trailing bytes.</exception>
    public static byte[] SignEd25519(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
    {
        return Ed25519Core.SignStateless(data, privateKey);
    }

    /// <summary>
    /// Verifies an Ed25519 signature (JOSE EdDSA).
    /// </summary>
    /// <param name="publicKey">
    /// The Ed25519 public key: a 32-byte raw public key or a canonical 44-byte RFC 8410 DER <c>SubjectPublicKeyInfo</c>.
    /// </param>
    /// <param name="data">The message bytes that were signed.</param>
    /// <param name="signature">The 64-byte Ed25519 signature.</param>
    /// <returns>True if the signature is valid; false if the signature is invalid or has an incorrect length.</returns>
    /// <exception cref="ArgumentException">Thrown when the public key length is unsupported.</exception>
    /// <exception cref="KeyFormatException">
    /// Thrown when a DER SPKI public key is malformed or contains trailing bytes, or when the public key is a non-canonical point encoding.
    /// </exception>
    public static bool VerifyEd25519(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != Ed25519Core.SIGNATURE_SIZE)
        {
            // Still validate public key format so invalid keys always throw even when signature length is wrong.
            Ed25519Core.ValidatePublicKeyStateless(publicKey);
            return false;
        }

        return Ed25519Core.VerifyStateless(data, signature, publicKey);
    }

    private static void ValidateHmacKey(ReadOnlySpan<byte> key)
    {
        if (key.IsEmpty)
        {
            throw new ArgumentException("HMAC key cannot be empty.", nameof(key));
        }
    }
}
