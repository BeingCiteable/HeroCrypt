using System.Security.Cryptography;
using HeroCrypt.Primitives.AesEax;
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Primitives.S2K;
using HeroCrypt.Security;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.OpenPgp;

/// <summary>
/// Regression tests for RFC 9580 Argon2 S2K encoding, V6 AEAD secret key packets,
/// security policy enforcement in S2K key derivation, RSA signing subkey cross-certification,
/// signer key policy enforcement, and key-wrap/ECDH hardening.
/// </summary>
[Collection("Global security policy")]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.COMPLIANCE)]
public class PgpRfc9580HardeningTests
{
    private static readonly byte[] Argon2Salt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    private static readonly byte[] Sha1Salt = [10, 11, 12, 13, 14, 15, 16, 17];
    private static readonly S2KResourceLimits SmallArgon2Limits = new()
    {
        MaxArgon2MemoryKiB = 8,
        MaxArgon2WorkKiB = 16
    };

    [Fact]
    public void Argon2S2K_EncodedBytes_MatchRfc9580TwentyByteFormatAndS2KParameters()
    {
        var spec = PgpS2KSpecifier.CreateArgon2(hashAlgorithm: 8, Argon2Salt, passes: 2, parallelism: 1, memoryExponent: 3);

        var encoded = new byte[spec.GetEncodedLength()];
        int written = spec.Write(encoded);

        Assert.Equal(20, encoded.Length);
        Assert.Equal(20, written);
        Assert.Equal([4, .. Argon2Salt, 2, 1, 3], encoded);

        var parsedByS2K = S2KParameters.Parse(encoded, out int consumedByS2K);
        Assert.Equal(20, consumedByS2K);
        Assert.Equal(S2KType.Argon2, parsedByS2K.Type);
        Assert.Equal(Argon2Salt, parsedByS2K.Salt);
        Assert.Equal(2, parsedByS2K.Argon2TimePasses);
        Assert.Equal(1, parsedByS2K.Argon2Parallelism);
        Assert.Equal(3, parsedByS2K.Argon2MemoryExponent);

        Assert.True(PgpS2KSpecifier.TryRead(encoded, out var parsedByPgp, out int consumedByPgp, out var error), error);
        Assert.Equal(20, consumedByPgp);
        Assert.Equal(0, parsedByPgp.HashAlgorithm);
        Assert.Equal((2, 1, 3), parsedByPgp.Argon2Params!.Value);
    }

    [Theory]
    [InlineData(1, 16)] // EAX
    [InlineData(2, 15)] // OCB
    [InlineData(3, 12)] // GCM
    public void V6AeadSecretKey_RoundTrip_PreservesAeadAlgorithmAndRfc9580NonceSize(byte aeadAlg, int expectedNonceSize)
    {
        var publicKey = PgpPublicKeyPacket.CreateEd25519(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), TestHelpers.RandomBytes(32));
        var s2k = PgpS2KSpecifier.CreateArgon2(0, Argon2Salt, passes: 1, parallelism: 1, memoryExponent: 3);
        var nonce = TestHelpers.RandomBytes(expectedNonceSize);
        var ciphertext = TestHelpers.RandomBytes(48);

        var original = PgpSecretKeyPacket.CreateEncrypted(
            publicKey,
            PgpS2KUsage.Aead,
            cipherAlgorithm: 9, // AES-256
            s2k,
            nonce,
            ciphertext,
            aeadAlg);

        var wire = original.ToArray();
        Assert.Equal(original.GetEncodedLength(), wire.Length);

        Assert.True(PgpSecretKeyPacket.TryRead(wire, isSubkey: false, out var decoded, out var error), error);
        Assert.Equal(PgpS2KUsage.Aead, decoded.S2KUsage);
        Assert.Equal((byte)9, decoded.CipherAlgorithm);
        Assert.Equal(aeadAlg, decoded.AeadAlgorithm);
        Assert.Equal(expectedNonceSize, decoded.IV.Length);
        Assert.Equal(nonce, decoded.IV.ToArray());
        Assert.Equal(ciphertext, decoded.SecretKeyMaterial.ToArray());
    }

    [Fact]
    public void V6AeadSecretKey_TryRead_RejectsUnsupportedAeadAlgorithm()
    {
        var publicKey = PgpPublicKeyPacket.CreateEd25519(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), TestHelpers.RandomBytes(32));
        var s2k = PgpS2KSpecifier.CreateArgon2(0, Argon2Salt, passes: 1, parallelism: 1, memoryExponent: 3);
        var valid = PgpSecretKeyPacket.CreateEncrypted(
            publicKey, PgpS2KUsage.Aead, 9, s2k, TestHelpers.RandomBytes(12), TestHelpers.RandomBytes(48), aeadAlgorithm: 3);

        var wire = valid.ToArray();
        // V6 public key length is at offset 6..10; scalar octet count follows, then usage, cipher, aead
        int s2kStart = publicKey.GetEncodedLength() + 1;
        wire[s2kStart + 2] = 99; // invalid AEAD algorithm

        Assert.False(PgpSecretKeyPacket.TryRead(wire, isSubkey: false, out _, out var error));
        Assert.Contains("AEAD", error, StringComparison.OrdinalIgnoreCase);
    }

#if !NETSTANDARD
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void V6AeadSecretKey_Gcm_RoundTripsAndDecryptsWithPacketHeaderAad(bool isSubkey)
    {
        const string passphrase = "v6-aead-gcm-passphrase";
        var publicKey = PgpPublicKeyPacket.CreateEd25519(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), TestHelpers.RandomBytes(32), isSubkey);
        var secretMaterial = TestHelpers.RandomBytes(32);
        var nonce = TestHelpers.RandomBytes(12);
        var s2k = PgpS2KSpecifier.CreateArgon2(0, Argon2Salt, passes: 1, parallelism: 1, memoryExponent: 3);

        var derived = new S2KCore(SecurityPolicyOptions.Default with { S2KLimits = SmallArgon2Limits })
            .Argon2S2K(System.Text.Encoding.UTF8.GetBytes(passphrase), Argon2Salt, 1, 1, 3, 32);
        byte packetTag = isSubkey ? (byte)0xC7 : (byte)0xC5;
        byte[] info = [packetTag, 6, 9, 3];
        byte[] aad = [packetTag, .. publicKey.ToArray()];
        var aeadKey = new HkdfCore().DeriveKey(derived, [], info, 32, HashAlgorithmName.SHA256);

        var ciphertext = new byte[secretMaterial.Length + 16];
        using (var gcm = new System.Security.Cryptography.AesGcm(aeadKey, 16))
        {
            gcm.Encrypt(nonce, secretMaterial, ciphertext.AsSpan(0, secretMaterial.Length), ciphertext.AsSpan(secretMaterial.Length, 16), aad);
        }

        var packet = PgpSecretKeyPacket.CreateEncrypted(publicKey, PgpS2KUsage.Aead, 9, s2k, nonce, ciphertext, aeadAlgorithm: 3);
        var wire = packet.ToArray();
        var parsed = PgpSecretKeyPacket.Read(wire, isSubkey);

        var decrypted = parsed.Decrypt(passphrase, SmallArgon2Limits);
        Assert.False(decrypted.IsEncrypted);
        Assert.Equal(secretMaterial, decrypted.SecretKeyMaterial.ToArray());

        // Wrong passphrase must fail authentication
        Assert.ThrowsAny<CryptographicException>(() => parsed.Decrypt("wrong-passphrase", SmallArgon2Limits));

        // Tampered ciphertext must fail authentication
        var tampered = (byte[])ciphertext.Clone();
        tampered[0] ^= 0x01;
        var tamperedPacket = PgpSecretKeyPacket.CreateEncrypted(publicKey, PgpS2KUsage.Aead, 9, s2k, nonce, tampered, aeadAlgorithm: 3);
        Assert.ThrowsAny<CryptographicException>(() => tamperedPacket.Decrypt(passphrase, SmallArgon2Limits));

        // Mismatched subkey flag changes AAD packet tag (0xC5 vs 0xC7) and must fail authentication
        var wrongTagPublic = PgpPublicKeyPacket.CreateEd25519(publicKey.CreationTime, publicKey.ReadNativePublicKey(), !isSubkey);
        var wrongTagPacket = PgpSecretKeyPacket.CreateEncrypted(wrongTagPublic, PgpS2KUsage.Aead, 9, s2k, nonce, ciphertext, aeadAlgorithm: 3);
        Assert.ThrowsAny<CryptographicException>(() => wrongTagPacket.Decrypt(passphrase, SmallArgon2Limits));
    }
#endif

    [Fact]
    public void V6AeadSecretKey_Ocb_RoundTripsAndDecryptsWithPacketHeaderAad()
    {
        const string passphrase = "v6-aead-ocb-passphrase";
        var publicKey = PgpPublicKeyPacket.CreateEd25519(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), TestHelpers.RandomBytes(32));
        var secretMaterial = TestHelpers.RandomBytes(32);
        var nonce = TestHelpers.RandomBytes(15);
        var s2k = PgpS2KSpecifier.CreateArgon2(0, Argon2Salt, passes: 1, parallelism: 1, memoryExponent: 3);

        var policy = SecurityPolicyOptions.Default with { S2KLimits = SmallArgon2Limits };
        var derived = new S2KCore(policy)
            .Argon2S2K(System.Text.Encoding.UTF8.GetBytes(passphrase), Argon2Salt, 1, 1, 3, 32);
        byte[] info = [0xC5, 6, 9, 2];
        byte[] aad = [0xC5, .. publicKey.ToArray()];
        var aeadKey = new HkdfCore(policy).DeriveKey(derived, [], info, 32, HashAlgorithmName.SHA256);
        var encResult = new AesOcbCore(policy).Encrypt(secretMaterial, aeadKey, nonce, aad);

        var packet = PgpSecretKeyPacket.CreateEncrypted(publicKey, PgpS2KUsage.Aead, 9, s2k, nonce, encResult.Ciphertext, aeadAlgorithm: 2);
        var parsed = PgpSecretKeyPacket.Read(packet.ToArray(), isSubkey: false);

        var decrypted = parsed.Decrypt(passphrase, SmallArgon2Limits);
        Assert.False(decrypted.IsEncrypted);
        Assert.Equal(secretMaterial, decrypted.SecretKeyMaterial.ToArray());

        Assert.Throws<CryptographicException>(() => parsed.Decrypt("wrong-passphrase", SmallArgon2Limits));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void V6AeadSecretKey_Eax_RoundTripsAndDecryptsWithPacketHeaderAad(bool isSubkey)
    {
        const string passphrase = "v6-aead-eax-passphrase";
        var publicKey = PgpPublicKeyPacket.CreateEd25519(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), TestHelpers.RandomBytes(32), isSubkey);
        var secretMaterial = TestHelpers.RandomBytes(32);
        var nonce = TestHelpers.RandomBytes(16);
        var s2k = PgpS2KSpecifier.CreateArgon2(0, Argon2Salt, passes: 1, parallelism: 1, memoryExponent: 3);

        var policy = SecurityPolicyOptions.Default with { S2KLimits = SmallArgon2Limits };
        var derived = new S2KCore(policy)
            .Argon2S2K(System.Text.Encoding.UTF8.GetBytes(passphrase), Argon2Salt, 1, 1, 3, 32);
        byte packetTag = isSubkey ? (byte)0xC7 : (byte)0xC5;
        byte[] info = [packetTag, 6, 9, 1];
        byte[] aad = [packetTag, .. publicKey.ToArray()];
        var aeadKey = new HkdfCore(policy).DeriveKey(derived, [], info, 32, HashAlgorithmName.SHA256);
        var encResult = new AesEaxCore(policy).Encrypt(secretMaterial, aeadKey, nonce, aad);

        var packet = PgpSecretKeyPacket.CreateEncrypted(publicKey, PgpS2KUsage.Aead, 9, s2k, nonce, encResult.Ciphertext, aeadAlgorithm: 1);
        var parsed = PgpSecretKeyPacket.Read(packet.ToArray(), isSubkey);

        var decrypted = parsed.Decrypt(passphrase, SmallArgon2Limits);
        Assert.False(decrypted.IsEncrypted);
        Assert.Equal(secretMaterial, decrypted.SecretKeyMaterial.ToArray());

        Assert.Throws<CryptographicException>(() => parsed.Decrypt("wrong-passphrase", SmallArgon2Limits));

        var tampered = (byte[])encResult.Ciphertext.Clone();
        tampered[0] ^= 0x01;
        var tamperedPacket = PgpSecretKeyPacket.CreateEncrypted(publicKey, PgpS2KUsage.Aead, 9, s2k, nonce, tampered, aeadAlgorithm: 1);
        Assert.Throws<CryptographicException>(() => tamperedPacket.Decrypt(passphrase, SmallArgon2Limits));
    }

    [Fact]
    public void SecretKeyDecrypt_RespectsCurrentSecurityPolicy_ForSha1S2K()
    {
        const string passphrase = "legacy-sha1-passphrase";
        var publicKey = PgpPublicKeyPacket.CreateEd25519(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), TestHelpers.RandomBytes(32));
        var secretMaterial = TestHelpers.RandomBytes(32);
        var iv = TestHelpers.RandomBytes(16);
        var s2k = PgpS2KSpecifier.CreateIterated(hashAlgorithm: 2, Sha1Salt, encodedCount: 0); // SHA-1

        byte[] derived;
        using (SecurityPolicy.TestingScope())
        {
            derived = new S2KCore(SecurityPolicyOptions.Testing)
                .IteratedS2K(System.Text.Encoding.UTF8.GetBytes(passphrase), Sha1Salt, s2k.GetIterationCount(), 32, HashAlgorithmName.SHA1);
        }

#pragma warning disable CA5350 // S2K usage 254 requires SHA-1 integrity hash
        byte[] sha1 = SHA1.HashData(secretMaterial);
#pragma warning restore CA5350
        var plaintext = new byte[secretMaterial.Length + sha1.Length];
        secretMaterial.CopyTo(plaintext, 0);
        sha1.CopyTo(plaintext, secretMaterial.Length);
        var ciphertext = CfbEncrypt(plaintext, derived, iv);

        var encrypted = PgpSecretKeyPacket.CreateEncrypted(publicKey, PgpS2KUsage.Sha1Hash, 9, s2k, iv, ciphertext);

        // Under default (Standard) policy, SHA-1 S2K must be rejected instead of silently downgraded to Testing.
        var previous = SecurityPolicy.GlobalPolicy;
        try
        {
            SecurityPolicy.GlobalPolicy = SecurityPolicyOptions.Default;
            Assert.Throws<SecurityPolicyException>(() => encrypted.Decrypt(passphrase));

            // Explicit TestingScope opt-in allows legacy SHA-1 S2K decryption.
            using (SecurityPolicy.TestingScope())
            {
                var decrypted = encrypted.Decrypt(passphrase);
                Assert.Equal(secretMaterial, decrypted.SecretKeyMaterial.ToArray());
            }
        }
        finally
        {
            SecurityPolicy.GlobalPolicy = previous;
        }
    }

    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    public void KeyGenerator_RsaSigningSubkey_IncludesValidPrimaryKeyBindingCrossCertification(byte version)
    {
        var generated = PgpKeyGenerator.Create()
            .WithVersion(version)
            .WithKeySize(2048)
            .WithUserId($"rsa-sign-v{version}@example.invalid")
            .WithSigningSubkey()
            .GenerateRsa();

        Assert.Single(generated.PublicKeyRing.Subkeys);
        var subkey = generated.PublicKeyRing.Subkeys[0];
        var binding = generated.PublicKeyRing.GetSubkeyBindingSignatures(subkey.GetKeyId())
            .Single(s => s.SignatureType == PgpSignatureType.SubkeyBinding);

        var embedded = binding.HashedSubpackets
            .Where(s => s.Type == PgpSignatureSubpacketType.EmbeddedSignature)
            .ToArray();
        Assert.Single(embedded);
        Assert.True(PgpSignaturePacket.TryRead(embedded[0].Data.Span, out var backSig, out _));
        Assert.Equal(PgpSignatureType.PrimaryKeyBinding, backSig.SignatureType);

        using var validator = PgpKeyValidator.Create()
            .WithPublicKeyRing(generated.PublicKeyRing)
            .VerifySubkeyBindings();
        Assert.True(validator.Validate().IsValid);

        Assert.True(PgpSigningKeyPolicy.TryAuthorize(generated.PublicKeyRing, subkey, DateTimeOffset.UtcNow, out var error), error);

        // Signing through PgpSignatureSigner.WithSecretKeyRing should select the authorized signing subkey.
        using var signer = PgpSignatureSigner.Create().WithSecretKeyRing(generated.SecretKeyRing);
        var signed = signer.Sign("cross-certified payload"u8);

        using var verifier = PgpSignatureVerifier.Create().WithPublicKeyRing(generated.PublicKeyRing);
        Assert.True(verifier.Verify(signed).IsValid);
    }

    [Fact]
    public void SignatureSigner_WithSecretKeyRing_RejectsRevokedKey()
    {
        var generated = PgpKeyGenerator.Create()
            .WithVersion(6)
            .WithUserId("revoked@example.invalid")
            .GenerateEd25519();

        var revocation = PgpKeyRevoker.Create()
            .WithSecretKey(generated.MasterSecretKey)
            .WithReason(PgpRevocationReason.KeyCompromised, "test revocation")
            .RevokeKey();

        var revokedSecretRing = generated.SecretKeyRing.AddRevocationSignature(revocation);

        using var signer = PgpSignatureSigner.Create();
        Assert.Throws<InvalidOperationException>(() => signer.WithSecretKeyRing(revokedSecretRing));
    }

    [Fact]
    public void SignatureSigner_WithSecretKeyRing_RejectsExpiredKey()
    {
        var created = DateTimeOffset.UtcNow.AddDays(-10);
        var generated = PgpKeyGenerator.Create()
            .WithVersion(6)
            .WithCreationTime(created)
            .WithExpiration(TimeSpan.FromDays(1))
            .WithUserId("expired@example.invalid")
            .GenerateEd25519();

        using var signer = PgpSignatureSigner.Create();
        Assert.Throws<InvalidOperationException>(() => signer.WithSecretKeyRing(generated.SecretKeyRing));
    }

    [Fact]
    public void SignatureSigner_WithSecretKeyRing_RejectsKeyWithoutSignCapability()
    {
        var generated = PgpKeyGenerator.Create()
            .WithVersion(4)
            .WithKeySize(2048)
            .WithKeyFlags(PgpKeyCapabilities.Certify)
            .WithUserId("no-sign@example.invalid")
            .GenerateRsa();

        using var signer = PgpSignatureSigner.Create();
        Assert.Throws<InvalidOperationException>(() => signer.WithSecretKeyRing(generated.SecretKeyRing));
    }

    [Fact]
    public void AesKeyUnwrap_CorruptedWrappedKey_ThrowsCryptographicException()
    {
        var kek = TestHelpers.RandomBytes(16);
        var key = TestHelpers.RandomBytes(32);
        var wrapped = PgpKeyEncryption.AesKeyWrap(kek, key);
        wrapped[0] ^= 0xFF;

        Assert.Throws<CryptographicException>(() => PgpKeyEncryption.AesKeyUnwrap(kek, wrapped));
    }

    private static byte[] CfbEncrypt(byte[] plaintext, byte[] key, byte[] iv)
    {
        var padded = new byte[(plaintext.Length + 15) / 16 * 16];
        plaintext.CopyTo(padded, 0);
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptCfb(padded, iv, PaddingMode.None, 128)[..plaintext.Length];
    }
}
