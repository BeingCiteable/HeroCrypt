using HeroCrypt.Primitives.Ecdsa;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Ed448;
using HeroCrypt.Primitives.Rsa;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Unified binary key and key-pair generator for symmetric MAC and asymmetric signature algorithms.
/// </summary>
public static class CryptoKeyGenerator
{
    private const int MinHmacKeySizeBits = 256;

    /// <summary>
    /// Generates a cryptographically random HMAC secret key.
    /// </summary>
    /// <param name="bits">The key length in bits (must be at least 256 and a multiple of 8).</param>
    /// <returns>A newly generated random key byte array.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="bits"/> is less than 256 or exceeds the maximum key size.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="bits"/> is not a multiple of 8.</exception>
    public static byte[] GenerateHmacKey(int bits = 256)
    {
        if (bits < MinHmacKeySizeBits || bits > InputValidator.MAX_KEY_SIZE_BITS)
        {
            throw new ArgumentOutOfRangeException(
                nameof(bits),
                bits,
                $"HMAC key size must be between {MinHmacKeySizeBits} and {InputValidator.MAX_KEY_SIZE_BITS} bits.");
        }

        if (bits % 8 != 0)
        {
            throw new ArgumentException($"HMAC key size {bits} must be a multiple of 8 bits.", nameof(bits));
        }

        var key = new byte[bits / 8];
        SecureRandomNumberGenerator.Fill(key);
        return key;
    }

    /// <summary>
    /// Generates an RSA key pair encoded as RFC 5208 DER PKCS#8 private key and RFC 5280 DER SPKI public key.
    /// </summary>
    /// <param name="keySizeBits">The RSA modulus size in bits (default: 2048; minimum: 2048).</param>
    /// <returns>A tuple containing the DER-encoded PKCS#8 private key and SPKI public key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="keySizeBits"/> is less than 2048 or not a valid RSA key size.</exception>
    public static (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey) GenerateRsaKeyPair(int keySizeBits = 2048)
    {
        return RsaCore.GenerateDerKeyPair(keySizeBits);
    }

    /// <summary>
    /// Generates a NIST ECDSA key pair encoded as RFC 5208 DER PKCS#8 private key and RFC 5280 DER SPKI public key.
    /// </summary>
    /// <param name="curveSizeBits">The NIST curve size in bits (256, 384, or 521).</param>
    /// <returns>A tuple containing the DER-encoded PKCS#8 private key and SPKI public key.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="curveSizeBits"/> is not 256, 384, or 521.</exception>
    public static (byte[] Pkcs8PrivateKey, byte[] SpkiPublicKey) GenerateEcdsaKeyPair(int curveSizeBits)
    {
        return EcdsaCore.GenerateDerKeyPair(curveSizeBits);
    }

    /// <summary>
    /// Generates an RFC 8032 Ed25519 key pair.
    /// </summary>
    /// <returns>A tuple containing the 32-byte private key seed and the 32-byte public key.</returns>
    public static (byte[] PrivateKeySeed, byte[] PublicKey) GenerateEd25519KeyPair()
    {
        var (privateKey, publicKey) = new Ed25519Core().GenerateKeyPair();
        return (privateKey, publicKey);
    }

    /// <summary>
    /// Generates an RFC 8032 Ed448 key pair.
    /// </summary>
    /// <returns>A tuple containing the 57-byte private key seed and the 57-byte public key.</returns>
    public static (byte[] PrivateKeySeed, byte[] PublicKey) GenerateEd448KeyPair()
    {
        var (privateKey, publicKey) = new Ed448Core().GenerateKeyPair();
        return (privateKey, publicKey);
    }
}
