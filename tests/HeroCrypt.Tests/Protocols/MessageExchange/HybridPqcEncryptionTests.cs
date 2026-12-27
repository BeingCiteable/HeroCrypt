using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Protocols.MessageExchange;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Protocols.MessageExchange;

/// <summary>
/// Comprehensive tests for Hybrid Classical + Post-Quantum Encryption
/// (X-Wing [X25519 + ML-KEM-768] + AES-256-GCM / ChaCha20-Poly1305 / XChaCha20-Poly1305).
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.FAST)]
public class HybridPqcEncryptionTests
{
    [Fact]
    public void EnvelopeDto_DefaultsAreAvailableAcrossAllTargetFrameworks()
    {
        var envelope = new HybridPqcEncryptionEnvelope();
        Assert.Equal(1, envelope.Version);
        Assert.Equal("X-Wing", envelope.Scheme);
        Assert.Equal(string.Empty, envelope.Algorithm);
        Assert.False(envelope.IsText);
    }

    [Theory]
    [InlineData(EncryptionAlgorithm.AesGcm, XWingCombinerMode.Auto)]
    [InlineData(EncryptionAlgorithm.ChaCha20Poly1305, XWingCombinerMode.Auto)]
    [InlineData(EncryptionAlgorithm.XChaCha20Poly1305, XWingCombinerMode.Auto)]
    [InlineData(EncryptionAlgorithm.AesGcm, XWingCombinerMode.HkdfSha256)]
    [InlineData(EncryptionAlgorithm.ChaCha20Poly1305, XWingCombinerMode.HkdfSha256)]
    public void EncryptDecrypt_StringAndBinary_AllAeadSuitesAndCombiners(
        EncryptionAlgorithm algorithm,
        XWingCombinerMode combiner)
    {
        Assert.SkipUnless(new XWingCore().IsSupported(), "Native ML-KEM is unavailable on this platform.");

        var builder = HeroCryptBuilder.HybridPqc()
            .WithEncryptionAlgorithm(algorithm)
            .WithCombinerMode(combiner);

        using var keyPair = builder.GenerateKeyPair();
        var publicKey = keyPair.ExportPublicKey();
        var aad = "hybrid-pqc-context-v1"u8.ToArray();

        // String roundtrip (Unicode)
        const string text = "Quantum-safe hybrid message! \u4e16\u754c \ud83d\udd10";
        var textEnvelope = builder.Encrypt(text, publicKey, aad);
        Assert.True(textEnvelope.IsText);
        Assert.Equal(1, textEnvelope.Version);
        Assert.Equal("X-Wing", textEnvelope.Scheme);
        Assert.Equal(algorithm.ToString(), textEnvelope.Algorithm);
        Assert.Equal(text, HybridPqcEncryptionBuilder.DecryptToString(textEnvelope, keyPair));

        // Decrypt via raw 32-byte seed and PEM
        var seed = keyPair.ExportSeed();
        try
        {
            Assert.Equal(text, HybridPqcEncryptionBuilder.DecryptToString(textEnvelope, seed));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }

        var privPem = keyPair.ExportPrivateKeyPem();
        Assert.Equal(text, HybridPqcEncryptionBuilder.DecryptToString(textEnvelope, privPem));

        // Binary roundtrip (including empty payload and large payload)
        byte[] emptyPayload = [];
        var emptyEnvelope = builder.Encrypt(emptyPayload, keyPair.ExportPublicKeyPem(), aad);
        Assert.False(emptyEnvelope.IsText);
        Assert.Empty(HybridPqcEncryptionBuilder.DecryptToBytes(emptyEnvelope, keyPair));

        var largeData = RandomNumberGenerator.GetBytes(64 * 1024);
#if NET10_0_OR_GREATER
        var largeBuilder = HybridEncryptionBuilder.CreatePostQuantum();
#else
        var largeBuilder = HeroCryptBuilder.HybridPqc();
#endif
        var largeEnvelope = largeBuilder
            .WithEncryptionAlgorithm(algorithm)
            .WithCombinerMode(combiner)
            .Encrypt(largeData, publicKey, aad);
        Assert.Equal(largeData, HybridPqcEncryptionBuilder.DecryptToBytes(largeEnvelope, keyPair));
    }

    [Fact]
    public void Decrypt_RejectsTamperingOfCiphertextNonceEncapsulatedKeyAadAndHeaders()
    {
        Assert.SkipUnless(new XWingCore().IsSupported(), "Native ML-KEM is unavailable on this platform.");

        var builder = HeroCryptBuilder.HybridPqc().WithEncryptionAlgorithm(EncryptionAlgorithm.AesGcm);
        using var keyPair = builder.GenerateKeyPair();
        using var otherKeyPair = builder.GenerateKeyPair();
        var aad = "expected-aad"u8.ToArray();

        var envelope = builder.Encrypt("top-secret", keyPair.ExportPublicKey(), aad);

        // Wrong recipient key
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(envelope, otherKeyPair));

        // Tampered ciphertext
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, ciphertext: FlipByte(envelope.Ciphertext, 0)), keyPair));

        // Tampered nonce
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, nonce: FlipByte(envelope.Nonce, 0)), keyPair));

        // Tampered ML-KEM-768 portion of encapsulated key (offset 0)
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, encapsulatedKey: FlipByte(envelope.EncapsulatedKey, 0)), keyPair));

        // Tampered X25519 portion of encapsulated key (offset 1088)
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, encapsulatedKey: FlipByte(envelope.EncapsulatedKey, XWingCore.MlKemCiphertextSize)), keyPair));

        // Tampered / removed AAD
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, aad: FlipByte(envelope.AssociatedData!, 0)), keyPair));
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, aad: null, overrideAad: true), keyPair));

        // Algorithm downgrade / substitution (domain-separated payload key must reject!)
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, algorithm: nameof(EncryptionAlgorithm.ChaCha20Poly1305)), keyPair));

        // Combiner downgrade / mismatch
        var otherCombiner = envelope.Combiner == "SHA3-256" ? "HKDF-SHA256" : "SHA3-256";
        Assert.ThrowsAny<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, combiner: otherCombiner), keyPair));

        // Invalid version / scheme / algorithm name
        Assert.Throws<CryptographicException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, version: 2), keyPair));
        Assert.Throws<ArgumentException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, scheme: "RSA-OAEP"), keyPair));
        Assert.Throws<ArgumentException>(() =>
            HybridPqcEncryptionBuilder.DecryptToString(Clone(envelope, algorithm: "AesCcm"), keyPair));
    }

    [Theory]
    [InlineData(EncryptionAlgorithm.AesCcm)]
    [InlineData(EncryptionAlgorithm.X25519AesGcm)]
    [InlineData((EncryptionAlgorithm)int.MaxValue)]
    public void Builder_RejectsUnsupportedAeadAlgorithms(EncryptionAlgorithm algorithm)
    {
        Assert.Throws<ArgumentException>(() =>
            HeroCryptBuilder.HybridPqc().WithEncryptionAlgorithm(algorithm));
    }

    [Fact]
    public void Builder_RespectsComplianceSecurityPolicy()
    {
        Assert.SkipUnless(new XWingCore().IsSupported(), "Native ML-KEM is unavailable on this platform.");

        // X-Wing includes X25519, which Compliance (FIPS-only) mode blocks
        using var scope = SecurityPolicy.ComplianceScope();
        Assert.Throws<SecurityPolicyException>(() => HeroCryptBuilder.HybridPqc().GenerateKeyPair());
    }

    private static string FlipByte(string base64, int offset)
    {
        var bytes = Convert.FromBase64String(base64);
        bytes[offset] ^= 0x01;
        return Convert.ToBase64String(bytes);
    }

    private static HybridPqcEncryptionEnvelope Clone(
        HybridPqcEncryptionEnvelope src,
        int? version = null,
        string? scheme = null,
        string? combiner = null,
        string? algorithm = null,
        string? encapsulatedKey = null,
        string? nonce = null,
        string? ciphertext = null,
        string? aad = null,
        bool overrideAad = false) => new()
        {
            Version = version ?? src.Version,
            Scheme = scheme ?? src.Scheme,
            Combiner = combiner ?? src.Combiner,
            Algorithm = algorithm ?? src.Algorithm,
            EncapsulatedKey = encapsulatedKey ?? src.EncapsulatedKey,
            Nonce = nonce ?? src.Nonce,
            Ciphertext = ciphertext ?? src.Ciphertext,
            AssociatedData = overrideAad ? aad : (aad ?? src.AssociatedData),
            IsText = src.IsText
        };
}
