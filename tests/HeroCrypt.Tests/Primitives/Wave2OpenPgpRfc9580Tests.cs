using System.Buffers.Binary;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesEax;
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.Curve448;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Primitives.S2K;
using HeroCrypt.Security;
using HeroCrypt.Tests.Infrastructure;
using BcX448 = Org.BouncyCastle.Math.EC.Rfc7748.X448;

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Comprehensive tests for Wave 2 OpenPGP RFC 9580 AEAD (EAX, OCB, GCM),
/// pure-managed RFC 7748 X448 (Curve448), and integrated OpenPGP Sign-and-Encrypt / Decrypt-and-Verify.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.COMPLIANCE)]
public class Wave2OpenPgpRfc9580Tests
{
    private static readonly Lazy<PgpKeyGeneratorResult> RsaV4Alice = new(() =>
        PgpKeyGenerator.Create()
            .WithVersion(4)
            .WithKeySize(2048)
            .WithUserId("alice-v4@example.invalid")
            .GenerateRsa());

    private static readonly Lazy<PgpKeyGeneratorResult> RsaV4Bob = new(() =>
        PgpKeyGenerator.Create()
            .WithVersion(4)
            .WithKeySize(2048)
            .WithUserId("bob-v4@example.invalid")
            .WithEncryptionSubkey()
            .GenerateRsa());

    private static readonly Lazy<PgpKeyGeneratorResult> RsaV6Alice = new(() =>
        PgpKeyGenerator.Create()
            .WithVersion(6)
            .WithKeySize(2048)
            .WithUserId("alice-v6@example.invalid")
            .GenerateRsa());

    private static readonly Lazy<PgpKeyGeneratorResult> RsaV6Bob = new(() =>
        PgpKeyGenerator.Create()
            .WithVersion(6)
            .WithKeySize(2048)
            .WithUserId("bob-v6@example.invalid")
            .WithEncryptionSubkey()
            .GenerateRsa());

    private static readonly Lazy<PgpKeyGeneratorResult> Ed25519V6Alice = new(() =>
        PgpKeyGenerator.Create()
            .WithVersion(6)
            .WithUserId("ed25519-alice-v6@example.invalid")
            .GenerateEd25519WithX25519Subkey());

    private static readonly Lazy<PgpKeyGeneratorResult> Ed25519V6Bob = new(() =>
        PgpKeyGenerator.Create()
            .WithVersion(6)
            .WithUserId("ed25519-bob-v6@example.invalid")
            .GenerateEd25519WithX25519Subkey());

    // =========================================================================
    // 1. PgpCurveOid Metadata Completeness
    // =========================================================================

    [Fact]
    public void PgpCurveOid_Ed448AndX448_HaveNoNotImplementedAttribute()
    {
        var ed448Field = typeof(PgpCurveOid).GetField(nameof(PgpCurveOid.Ed448))!;
        var x448Field = typeof(PgpCurveOid).GetField(nameof(PgpCurveOid.X448))!;

        Assert.Null(ed448Field.GetCustomAttribute<NotImplementedAttribute>());
        Assert.Null(x448Field.GetCustomAttribute<NotImplementedAttribute>());

        Assert.Equal(new byte[] { 0x2B, 0x65, 0x71 }, PgpCurveOid.Ed448.GetOidBytes());
        Assert.Equal(new byte[] { 0x2B, 0x65, 0x6F }, PgpCurveOid.X448.GetOidBytes());
        Assert.Equal(448, PgpCurveOid.Ed448.GetKeySizeBits());
        Assert.Equal(448, PgpCurveOid.X448.GetKeySizeBits());
        Assert.True(PgpCurveOid.Ed448.IsSignatureCurve());
        Assert.False(PgpCurveOid.Ed448.IsEcdhCurve());
        Assert.True(PgpCurveOid.X448.IsEcdhCurve());
        Assert.False(PgpCurveOid.X448.IsSignatureCurve());
    }

    // =========================================================================
    // 2. RFC 7748 X448 (Curve448) Official Test Vectors & Security
    // =========================================================================

    [Fact]
    public void X448_Rfc7748Section52_ScalarMultVector1_MatchesByteForByte()
    {
        var scalar = Convert.FromHexString(
            "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121" +
            "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3");
        var uCoord = Convert.FromHexString(
            "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9" +
            "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086");
        var expected = Convert.FromHexString(
            "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f" +
            "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f");

        var actual = new Curve448Core().ComputeSharedSecret(scalar, uCoord);
        Assert.Equal(expected, actual);

        var facadeActual = Crypto.ComputeX448SharedSecret(scalar, uCoord);
        Assert.Equal(expected, facadeActual);
    }

    [Fact]
    public void X448_Rfc7748Section52_ScalarMultVector2_MatchesByteForByte()
    {
        var scalar = Convert.FromHexString(
            "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c5" +
            "38345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f");
        var uCoord = Convert.FromHexString(
            "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b" +
            "165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db");
        var expected = Convert.FromHexString(
            "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7" +
            "ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d");

        var actual = new Curve448Core().ComputeSharedSecret(scalar, uCoord);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void X448_Rfc7748Section52_Iterated1And1000_MatchesByteForByte()
    {
        var k = new byte[56];
        var u = new byte[56];
        k[0] = 5;
        u[0] = 5;

        var expectedAfter1 = Convert.FromHexString(
            "3f482c8a9f19b01e6c46ee9711d9dc14fd4bf67af30765c2ae2b846a" +
            "4d23a8cd0db897086239492caf350b51f833868b9bc2b3bca9cf4113");
        var expectedAfter1000 = Convert.FromHexString(
            "aa3b4749d55b9daf1e5b00288826c467274ce3ebbdd5c17b975e09d4" +
            "af6c67cf10d087202db88286e2b79fceea3ec353ef54faa26e219f38");

        var next = new byte[56];
        for (int i = 1; i <= 1000; i++)
        {
            Curve448Core.ScalarMult(k, u, next);
            Buffer.BlockCopy(k, 0, u, 0, 56);
            Buffer.BlockCopy(next, 0, k, 0, 56);

            if (i == 1)
            {
                Assert.Equal(expectedAfter1, k);
            }
        }

        Assert.Equal(expectedAfter1000, k);
    }

    [Fact]
    public void X448_Rfc7748Section62_AliceBobDiffieHellmanVector_MatchesByteForByte()
    {
        var alicePrivate = Convert.FromHexString(
            "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d" +
            "d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b");
        var expectedAlicePublic = Convert.FromHexString(
            "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c" +
            "22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0");
        var bobPrivate = Convert.FromHexString(
            "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d" +
            "6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d");
        var expectedBobPublic = Convert.FromHexString(
            "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430" +
            "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609");
        var expectedShared = Convert.FromHexString(
            "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b" +
            "b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d");

        using var alice = HeroCryptBuilder.X448().WithPrivateKey(alicePrivate);
        using var bob = Crypto.X448().WithPrivateKey(bobPrivate);

        var alicePublic = alice.DerivePublicKey();
        var bobPublic = bob.DerivePublicKey();
        Assert.Equal(expectedAlicePublic, alicePublic);
        Assert.Equal(expectedBobPublic, bobPublic);

        var aliceShared = alice.WithRemotePublicKey(bobPublic).ComputeSharedSecret();
        var bobShared = bob.WithRemotePublicKey(alicePublic).ComputeSharedSecret();
        Assert.Equal(expectedShared, aliceShared);
        Assert.Equal(expectedShared, bobShared);
    }

    [Fact]
    public void X448_CrossCheckWithBouncyCastle_MatchesAcrossRandomKeyPairs()
    {
        Span<byte> derivedSpan = stackalloc byte[56];
        Span<byte> sharedSpan = stackalloc byte[56];

        for (int i = 0; i < 8; i++)
        {
            var (alicePriv, alicePub) = Crypto.GenerateX448KeyPair();
            var (bobPriv, bobPub) = Crypto.GenerateX448KeyPair();

            // Verify clamping invariants (RFC 7748 §5)
            Assert.Equal(0, alicePriv[0] & 3);
            Assert.Equal(128, alicePriv[55] & 128);

            var bcAlicePub = new byte[56];
            var bcBobPub = new byte[56];
            BcX448.GeneratePublicKey(alicePriv, 0, bcAlicePub, 0);
            BcX448.GeneratePublicKey(bobPriv, 0, bcBobPub, 0);

            Assert.Equal(bcAlicePub, alicePub);
            Assert.Equal(bcBobPub, bobPub);

            var heroSharedAlice = Crypto.ComputeX448SharedSecret(alicePriv, bobPub);
            var heroSharedBob = Crypto.ComputeX448SharedSecret(bobPriv, alicePub);

            var bcShared = new byte[56];
            Assert.True(BcX448.CalculateAgreement(alicePriv, 0, bobPub, 0, bcShared, 0));

            Assert.Equal(bcShared, heroSharedAlice);
            Assert.Equal(bcShared, heroSharedBob);

            // Also verify zero-allocation Try* methods
            Assert.True(Crypto.TryDeriveX448PublicKey(alicePriv, derivedSpan));
            Assert.Equal(alicePub, derivedSpan.ToArray());
            Assert.True(Crypto.TryComputeX448SharedSecret(alicePriv, bobPub, sharedSpan));
            Assert.Equal(bcShared, sharedSpan.ToArray());
        }
    }

    [Fact]
    public void X448_NonCanonicalUCoordinate_ReducesModuloPrime()
    {
        var (priv, pub) = Crypto.GenerateX448KeyPair();

        // Construct u = p + 5 (non-canonical; congruent to base point 5 mod p)
        // p = 2^448 - 2^224 - 1 = [FF..FF (28 bytes), FE, FF..FF (27 bytes)]
        // p + 5 = [04, 00..00 (27 bytes), FF, FF..FF (27 bytes)] -> Wait:
        // Let's compute p + 5 accurately in little-endian:
        // p bytes[0..27] = 0xFF, bytes[28] = 0xFE, bytes[29..55] = 0xFF.
        // Adding 5 to bytes[0] overflows through bytes[27] and carries 1 into bytes[28]:
        // bytes[0] = 4, bytes[1..27] = 0x00, bytes[28] = 0xFF, bytes[29..55] = 0xFF!
        var pPlus5 = new byte[56];
        pPlus5[0] = 4;
        for (int i = 28; i < 56; i++)
        {
            pPlus5[i] = 0xFF;
        }

        var shared = Crypto.ComputeX448SharedSecret(priv, pPlus5);
        Assert.Equal(pub, shared);
    }

    [Fact]
    public void X448_LowOrderAndZeroPoints_RejectAllZeroSharedSecret()
    {
        var (priv, _) = Crypto.GenerateX448KeyPair();

        // 1. All-zero point (u = 0)
        var zeroPoint = new byte[56];
        Assert.Throws<CryptographicException>(() => Crypto.ComputeX448SharedSecret(priv, zeroPoint));

        // 2. Non-canonical zero (u = p = 2^448 - 2^224 - 1)
        var primePoint = new byte[56];
        Array.Fill(primePoint, (byte)0xFF);
        primePoint[28] = 0xFE;
        Assert.Throws<CryptographicException>(() => Crypto.ComputeX448SharedSecret(priv, primePoint));

        // 3. Order-2 point (u = 1, since (1)^2 has low order 4 on Curve448)
        var onePoint = new byte[56];
        onePoint[0] = 1;
        Assert.Throws<CryptographicException>(() => Crypto.ComputeX448SharedSecret(priv, onePoint));

        // 4. u = p - 1 (also order 4)
        var pMinusOne = (byte[])primePoint.Clone();
        pMinusOne[0] = 0xFE;
        Assert.Throws<CryptographicException>(() => Crypto.ComputeX448SharedSecret(priv, pMinusOne));
    }

    [Fact]
    public void X448_SecurityPolicy_AllowsStandardAndStrict_BlocksCompliance()
    {
        using var standard = HeroCryptBuilder.X448(SecurityPolicyOptions.Default);
        var (priv, pub) = standard.GenerateKeyPair();
        Assert.Equal(56, priv.Length);
        Assert.Equal(56, pub.Length);

        using var strict = HeroCryptBuilder.X448(SecurityPolicyOptions.Strict);
        Assert.Equal(pub, strict.WithPrivateKey(priv).DerivePublicKey());

        using var compliance = HeroCryptBuilder.X448(SecurityPolicyOptions.Compliance);
        Assert.Throws<SecurityPolicyException>(() => compliance.GenerateKeyPair());
        Assert.Throws<SecurityPolicyException>(() => compliance.WithPrivateKey(priv).DerivePublicKey());
        Assert.Throws<SecurityPolicyException>(() => compliance.WithPrivateKey(priv).WithRemotePublicKey(pub).ComputeSharedSecret());
    }

    [Fact]
    public void X448_InputValidationAndDisposal_BehavesCleanly()
    {
        Assert.Throws<ArgumentException>(() => Crypto.DeriveX448PublicKey(new byte[32]));
        Assert.Throws<ArgumentException>(() => Crypto.ComputeX448SharedSecret(new byte[32], new byte[56]));
        Assert.Throws<ArgumentException>(() => Crypto.ComputeX448SharedSecret(new byte[56], new byte[32]));

        var (priv, pub) = Crypto.GenerateX448KeyPair();
        Assert.False(Crypto.TryDeriveX448PublicKey(priv, new byte[55]));
        Assert.False(Crypto.TryComputeX448SharedSecret(priv, pub, new byte[55]));

        var builder = HeroCryptBuilder.Curve448();
        builder.Dispose();
        Assert.Throws<ObjectDisposedException>(() => builder.GenerateKeyPair());
    }

    // =========================================================================
    // 3. OpenPGP RFC 9580 AEAD (EAX, OCB, GCM)
    // =========================================================================

    [Theory]
    [InlineData(SymmetricCipherAlgorithm.Aes128, AeadAlgorithm.Eax, 0)]
    [InlineData(SymmetricCipherAlgorithm.Aes192, AeadAlgorithm.Eax, 17)]
    [InlineData(SymmetricCipherAlgorithm.Aes256, AeadAlgorithm.Eax, 4096)]
    [InlineData(SymmetricCipherAlgorithm.Aes256, AeadAlgorithm.Eax, 10_000)]
    [InlineData(SymmetricCipherAlgorithm.Aes128, AeadAlgorithm.Ocb, 0)]
    [InlineData(SymmetricCipherAlgorithm.Aes192, AeadAlgorithm.Ocb, 17)]
    [InlineData(SymmetricCipherAlgorithm.Aes256, AeadAlgorithm.Ocb, 4096)]
    [InlineData(SymmetricCipherAlgorithm.Aes256, AeadAlgorithm.Ocb, 10_000)]
    [InlineData(SymmetricCipherAlgorithm.Aes128, AeadAlgorithm.Gcm, 0)]
    [InlineData(SymmetricCipherAlgorithm.Aes256, AeadAlgorithm.Gcm, 10_000)]
    public void SeipdV2_AllAeadModesAndAesSizes_RoundTripAndRejectTampering(
        SymmetricCipherAlgorithm cipher,
        AeadAlgorithm aead,
        int plaintextLength)
    {
        var plaintext = TestHelpers.RandomBytes(plaintextLength);
        var sessionKey = PgpKeyEncryption.GenerateSessionKey(cipher);
        var salt = TestHelpers.RandomBytes(32);
        const byte chunkSize = 6; // 4096 bytes

        var encryptedData = PgpSeipdAead.Encrypt(
            plaintext, sessionKey, cipher, aead, chunkSize, salt, SecurityPolicyOptions.Default);

        var packet = PgpSymEncryptedIntegrityProtectedDataPacket.CreateV2(
            cipher, aead, chunkSize, salt, encryptedData);
        var parsed = PgpSymEncryptedIntegrityProtectedDataPacket.Read(packet.ToArray());

        var decrypted = PgpSeipdAead.Decrypt(parsed, sessionKey, SecurityPolicyOptions.Default);
        Assert.Equal(plaintext, decrypted);

        // Tamper first byte -> must fail authentication
        var tamperedStart = (byte[])encryptedData.Clone();
        tamperedStart[0] ^= 0x01;
        var tamperedPacket1 = PgpSymEncryptedIntegrityProtectedDataPacket.CreateV2(
            cipher, aead, chunkSize, salt, tamperedStart);
        Assert.ThrowsAny<CryptographicException>(() =>
            PgpSeipdAead.Decrypt(tamperedPacket1, sessionKey, SecurityPolicyOptions.Default));

        // Tamper final authentication tag -> must fail authentication
        var tamperedEnd = (byte[])encryptedData.Clone();
        tamperedEnd[^1] ^= 0x80;
        var tamperedPacket2 = PgpSymEncryptedIntegrityProtectedDataPacket.CreateV2(
            cipher, aead, chunkSize, salt, tamperedEnd);
        Assert.ThrowsAny<CryptographicException>(() =>
            PgpSeipdAead.Decrypt(tamperedPacket2, sessionKey, SecurityPolicyOptions.Default));

        // Wrong session key -> must fail authentication
        var wrongKey = (byte[])sessionKey.Clone();
        wrongKey[0] ^= 0xFF;
        Assert.ThrowsAny<CryptographicException>(() =>
            PgpSeipdAead.Decrypt(parsed, wrongKey, SecurityPolicyOptions.Default));
    }

    [Theory]
    [InlineData(AeadAlgorithm.Eax, 16)]
    [InlineData(AeadAlgorithm.Ocb, 15)]
    public void SeipdV2_EaxAndOcb_MatchRfc9580Section5132WireFormatExactly(AeadAlgorithm aead, int expectedNonceLength)
    {
        var sessionKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var salt = Enumerable.Range(100, 32).Select(i => (byte)i).ToArray();
        const byte chunkSize = 0; // 2^(0+6) = 64 bytes per chunk
        var plaintext = Enumerable.Range(0, 100).Select(i => (byte)(i * 3 + 7)).ToArray(); // 2 chunks: 64 + 36 bytes

        var actual = PgpSeipdAead.Encrypt(
            plaintext, sessionKey, SymmetricCipherAlgorithm.Aes256, aead, chunkSize, salt, SecurityPolicyOptions.Default);

        // Manually construct RFC 9580 §5.13.2 wire output
        byte[] header = [0xD2, 2, (byte)SymmetricCipherAlgorithm.Aes256, (byte)aead, chunkSize];
        int prefixLen = expectedNonceLength - 8;
        var derived = new HkdfCore(SecurityPolicyOptions.Default)
            .DeriveKey(sessionKey, salt, header, 32 + prefixLen, HashAlgorithmName.SHA256);
        var key = derived.AsSpan(0, 32).ToArray();
        var prefix = derived.AsSpan(32, prefixLen).ToArray();

        byte[] BuildNonce(ulong index)
        {
            var n = new byte[expectedNonceLength];
            prefix.CopyTo(n, 0);
            BinaryPrimitives.WriteUInt64BigEndian(n.AsSpan(prefixLen), index);
            return n;
        }

        byte[] EncryptRaw(ReadOnlySpan<byte> pt, byte[] nonce, byte[] ad) => aead switch
        {
            AeadAlgorithm.Eax => new AesEaxCore(SecurityPolicyOptions.Default).Encrypt(pt, key, nonce, ad).Ciphertext,
            AeadAlgorithm.Ocb => new AesOcbCore(SecurityPolicyOptions.Default).Encrypt(pt, key, nonce, ad).Ciphertext,
            _ => throw new InvalidOperationException()
        };

        var chunk0 = EncryptRaw(plaintext.AsSpan(0, 64), BuildNonce(0), header);
        var chunk1 = EncryptRaw(plaintext.AsSpan(64, 36), BuildNonce(1), header);

        var finalAd = new byte[13];
        header.CopyTo(finalAd, 0);
        BinaryPrimitives.WriteUInt64BigEndian(finalAd.AsSpan(5), (ulong)plaintext.Length);
        var finalTag = EncryptRaw([], BuildNonce(2), finalAd);

        var expected = new byte[chunk0.Length + chunk1.Length + finalTag.Length];
        chunk0.CopyTo(expected, 0);
        chunk1.CopyTo(expected, chunk0.Length);
        finalTag.CopyTo(expected, chunk0.Length + chunk1.Length);

        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(AeadAlgorithm.Eax, PgpCompressionAlgorithm.Uncompressed)]
    [InlineData(AeadAlgorithm.Eax, PgpCompressionAlgorithm.Zip)]
    [InlineData(AeadAlgorithm.Ocb, PgpCompressionAlgorithm.Uncompressed)]
    [InlineData(AeadAlgorithm.Ocb, PgpCompressionAlgorithm.Zlib)]
    [InlineData(AeadAlgorithm.Gcm, PgpCompressionAlgorithm.Uncompressed)]
    public void MessageEncryptorDecryptor_PassphraseAndPublicKey_AllRfc9580AeadModes_RoundTrip(
        AeadAlgorithm aead,
        PgpCompressionAlgorithm compression)
    {
        var payload = TestHelpers.RandomBytes(9_000); // spans 3 chunks (4096 B each)
        const string passphrase = "rfc9580-aead-passphrase";

        // Passphrase (SKESK v6 + SEIPD v2)
        using (var encryptor = PgpMessageEncryptor.Create()
            .WithPassphrase(passphrase)
            .WithAes256()
            .WithAead(aead)
            .WithCompression(compression))
        {
            var encrypted = encryptor.Encrypt(payload);
            Assert.Equal(2, encrypted.SeipdVersion);
            Assert.Equal(aead, encrypted.AeadAlgorithm);

            using var decryptor = PgpMessageDecryptor.Create()
                .WithMessagePassphrase(passphrase);
            var decrypted = decryptor.Decrypt(encrypted);
            Assert.Equal(payload, decrypted.Data.ToArray());
            Assert.Equal(2, decrypted.SeipdVersion);
            Assert.Equal(compression != PgpCompressionAlgorithm.Uncompressed, decrypted.WasCompressed);
        }

        // Public key (PKESK v6 + SEIPD v2)
        using (var encryptor = PgpMessageEncryptor.Create()
            .AddRecipient(RsaV6Bob.Value.PublicKeyRing)
            .WithAes256()
            .WithAead(aead)
            .WithCompression(compression))
        {
            var encrypted = encryptor.Encrypt(payload);
            Assert.Equal(2, encrypted.SeipdVersion);
            Assert.Equal(aead, encrypted.AeadAlgorithm);

            using var decryptor = PgpMessageDecryptor.Create()
                .WithSecretKeyRing(RsaV6Bob.Value.SecretKeyRing);
            var decrypted = decryptor.Decrypt(encrypted);
            Assert.Equal(payload, decrypted.Data.ToArray());
        }
    }

    [Theory]
    [InlineData(AeadAlgorithm.Eax)]
    [InlineData(AeadAlgorithm.Ocb)]
    [InlineData(AeadAlgorithm.Gcm)]
    public void MessageEncryptor_Legacy64BitCipherWithAead_ThrowsNotSupported(AeadAlgorithm aead)
    {
#pragma warning disable CS0618 // Testing explicit rejection of legacy 64-bit cipher
        using var encryptor = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Testing)
            .WithPassphrase("legacy-cipher-test")
            .WithSymmetricAlgorithm(SymmetricCipherAlgorithm.TripleDes)
            .WithAead(aead);

        Assert.Throws<NotSupportedException>(() => encryptor.Encrypt("hello"u8));
#pragma warning restore CS0618
    }

    [Theory]
    [InlineData(AeadAlgorithm.Eax)]
    [InlineData(AeadAlgorithm.Ocb)]
    public void OpenPgpAead_SecurityPolicyCompliance_BlocksNonFipsEaxAndOcb_WhileStandardAllows(AeadAlgorithm aead)
    {
        // Standard policy allows EAX & OCB
        using (var stdEncryptor = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Default)
            .WithPassphrase("policy-passphrase")
            .WithAes256()
            .WithAead(aead))
        {
            var encrypted = stdEncryptor.Encrypt("standard-policy-ok"u8);
            using var stdDecryptor = PgpMessageDecryptor.Create()
                .WithSecurityPolicy(SecurityPolicyOptions.Default)
                .WithMessagePassphrase("policy-passphrase");
            Assert.Equal("standard-policy-ok"u8.ToArray(), stdDecryptor.Decrypt(encrypted).Data.ToArray());

            // Compliance (FIPS) policy must reject decrypting non-FIPS EAX/OCB too
            using var fipsDecryptor = PgpMessageDecryptor.Create()
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance)
                .WithMessagePassphrase("policy-passphrase");
            Assert.False(fipsDecryptor.TryDecrypt(encrypted.ToArray(), out _, out _));
        }

        // Compliance (FIPS) policy blocks EAX & OCB on encrypt
        using var fipsEncryptor = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Compliance)
            .WithPassphrase("policy-passphrase")
            .WithAes256()
            .WithAead(aead);
        Assert.Throws<SecurityPolicyException>(() => fipsEncryptor.Encrypt("fips-blocked"u8));

        // Compliance (FIPS) blocks SKESK v6 creation with EAX & OCB
        Assert.Throws<SecurityPolicyException>(() =>
            PgpSymmetricKeyEncryptedSessionKeyPacket.CreateV6(
                "pass"u8,
                TestHelpers.RandomBytes(32),
                SymmetricCipherAlgorithm.Aes256,
                aead,
                S2KType.IteratedAndSalted,
                HashingAlgorithm.Sha256,
                SecurityPolicyOptions.Compliance));

        // Compliance (FIPS) still permits AES-GCM
        using var fipsGcm = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Compliance)
            .WithPassphrase("policy-passphrase")
            .WithAes256()
            .WithAead(AeadAlgorithm.Gcm);
        var gcmMsg = fipsGcm.Encrypt("fips-gcm-ok"u8);
        using var fipsGcmDec = PgpMessageDecryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Compliance)
            .WithMessagePassphrase("policy-passphrase");
        Assert.Equal("fips-gcm-ok"u8.ToArray(), fipsGcmDec.Decrypt(gcmMsg).Data.ToArray());
    }

    // =========================================================================
    // 4. Integrated OpenPGP Sign-and-Encrypt / Decrypt-and-Verify
    // =========================================================================

    [Theory]
    [InlineData(AeadAlgorithm.None, PgpCompressionAlgorithm.Uncompressed)]
    [InlineData(AeadAlgorithm.None, PgpCompressionAlgorithm.Zip)]
    [InlineData(AeadAlgorithm.Eax, PgpCompressionAlgorithm.Uncompressed)]
    [InlineData(AeadAlgorithm.Ocb, PgpCompressionAlgorithm.Zlib)]
    [InlineData(AeadAlgorithm.Gcm, PgpCompressionAlgorithm.Zip)]
    public void SignAndEncrypt_RsaV4KeyRing_DecryptAndVerifySucceeds(
        AeadAlgorithm aead,
        PgpCompressionAlgorithm compression)
    {
        var plaintext = Encoding.UTF8.GetBytes("Confidential and signed RSA v4 payload!");

        using var encryptor = PgpMessageEncryptor.Create()
            .AddRecipient(RsaV4Bob.Value.PublicKeyRing)
            .WithSigningKeyRing(RsaV4Alice.Value.SecretKeyRing)
            .WithAead(aead)
            .WithCompression(compression)
            .WithFileName("report.txt");

        var encrypted = encryptor.Encrypt(plaintext);

        using var decryptor = PgpMessageDecryptor.Create()
            .WithSecretKeyRing(RsaV4Bob.Value.SecretKeyRing)
            .WithVerificationKeyRing(RsaV4Alice.Value.PublicKeyRing);

        var decrypted = decryptor.Decrypt(encrypted);

        Assert.Equal(plaintext, decrypted.Data.ToArray());
        Assert.Equal("report.txt", decrypted.FileName);
        Assert.True(decrypted.IsSigned);
        Assert.True(decrypted.IsSignatureVerified);
        Assert.Single(decrypted.Signatures);
        Assert.Single(decrypted.SignatureResults);
        Assert.NotNull(decrypted.VerifiedSignature);
        Assert.True(decrypted.VerifiedSignature.Value.IsValid);
        Assert.Equal((byte)4, decrypted.VerifiedSignature.Value.SignatureVersion);
        Assert.Equal(PgpPublicKeyAlgorithm.RsaEncryptOrSign, decrypted.VerifiedSignature.Value.PublicKeyAlgorithm);
        Assert.Equal(RsaV4Alice.Value.MasterPublicKey.ComputeFingerprint(), decrypted.VerifiedSignature.Value.SignerFingerprint);
    }

    [Theory]
    [InlineData(AeadAlgorithm.None)]
    [InlineData(AeadAlgorithm.Eax)]
    [InlineData(AeadAlgorithm.Ocb)]
    [InlineData(AeadAlgorithm.Gcm)]
    public void SignAndEncrypt_RsaV4V6AndEd25519V6_DecryptAndVerifySucceeds(AeadAlgorithm aead)
    {
        var cases = new[]
        {
            (Signer: RsaV4Alice.Value, Recipient: RsaV4Bob.Value, ExpectedVersion: (byte)4, ExpectedAlg: PgpPublicKeyAlgorithm.RsaEncryptOrSign),
            (Signer: RsaV6Alice.Value, Recipient: RsaV6Bob.Value, ExpectedVersion: (byte)6, ExpectedAlg: PgpPublicKeyAlgorithm.RsaEncryptOrSign),
            (Signer: Ed25519V6Alice.Value, Recipient: Ed25519V6Bob.Value, ExpectedVersion: (byte)6, ExpectedAlg: PgpPublicKeyAlgorithm.Ed25519)
        };

        var messageText = "Authenticated RFC 9580 sign-and-encrypt message";

        foreach (var testCase in cases)
        {
            using var encryptor = PgpMessageEncryptor.Create()
                .AddRecipient(testCase.Recipient.PublicKeyRing)
                .WithSigningKeyRing(testCase.Signer.SecretKeyRing)
                .WithAead(aead)
                .WithCompression(PgpCompressionAlgorithm.Zip);

            var encrypted = encryptor.EncryptText(messageText);

            using var decryptor = PgpMessageDecryptor.Create()
                .WithSecretKeyRing(testCase.Recipient.SecretKeyRing)
                .WithVerificationKeyRing(testCase.Signer.PublicKeyRing);

            var decrypted = decryptor.Decrypt(encrypted);
            Assert.Equal(messageText, decrypted.GetDataAsString());
            Assert.True(decrypted.IsSigned);
            Assert.True(decrypted.IsSignatureVerified);
            Assert.NotNull(decrypted.VerifiedSignature);
            Assert.Equal(testCase.ExpectedVersion, decrypted.VerifiedSignature.Value.SignatureVersion);
            Assert.Equal(testCase.ExpectedAlg, decrypted.VerifiedSignature.Value.PublicKeyAlgorithm);
            Assert.Equal(testCase.Signer.MasterPublicKey.ComputeFingerprint(), decrypted.VerifiedSignature.Value.SignerFingerprint);
        }
    }

    [Fact]
    public void SignAndEncrypt_EmitsStandardOpsLiteralSignaturePacketSequence()
    {
        var plaintext = "Check inner packet sequence"u8.ToArray();

        using var encryptor = PgpMessageEncryptor.Create()
            .WithPassphrase("inspect-passphrase")
            .WithSigningKey(Ed25519V6Alice.Value.MasterSecretKey)
            .WithAead(AeadAlgorithm.Ocb);

        var encrypted = encryptor.Encrypt(plaintext);

        // Extract SKESK v6 and SEIPD v2 packets and inspect raw decrypted inner packet tags
        using var outerMs = new MemoryStream(encrypted.ToArray());
        using var outerReader = new PgpPacketReader(outerMs);
        PgpSymmetricKeyEncryptedSessionKeyPacket? skesk = null;
        PgpSymEncryptedIntegrityProtectedDataPacket? seipd = null;
        while (outerReader.ReadNextPacket(out var tag, out var body))
        {
            if (tag == PgpPacketTag.SymmetricKeyEncryptedSessionKey)
                skesk = PgpSymmetricKeyEncryptedSessionKeyPacket.Read(body.Span);
            else if (tag == PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData)
                seipd = PgpSymEncryptedIntegrityProtectedDataPacket.Read(body.Span);
        }

        Assert.NotNull(skesk);
        Assert.NotNull(seipd);

        var recoveredKey = skesk.Value.DecryptSessionKey("inspect-passphrase"u8);
        var innerBytes = PgpSeipdAead.Decrypt(seipd.Value, recoveredKey, SecurityPolicyOptions.Default);

        var innerTags = new List<PgpPacketTag>();
        using var innerMs = new MemoryStream(innerBytes);
        using var innerReader = new PgpPacketReader(innerMs);
        while (innerReader.ReadNextPacket(out var innerTag, out _))
        {
            innerTags.Add(innerTag);
        }

        Assert.Equal([PgpPacketTag.OnePassSignature, PgpPacketTag.LiteralData, PgpPacketTag.Signature], innerTags);
    }

    [Fact]
    public void DecryptAndVerify_WrongKey_Unsigned_AndNoVerificationKey_ReportAccurateMetadata()
    {
        var plaintext = "Verification metadata test"u8.ToArray();

        // 1. Signed message decrypted with WRONG verification key
        using var signedEncryptor = PgpMessageEncryptor.Create()
            .AddRecipient(RsaV6Bob.Value.PublicKeyRing)
            .WithSigningKey(Ed25519V6Alice.Value.MasterSecretKey)
            .WithAead(AeadAlgorithm.Eax);
        var signedEncrypted = signedEncryptor.Encrypt(plaintext);

        using (var wrongKeyDecryptor = PgpMessageDecryptor.Create()
            .WithSecretKeyRing(RsaV6Bob.Value.SecretKeyRing)
            .WithVerificationPublicKey(RsaV6Bob.Value.MasterPublicKey))
        {
            var decrypted = wrongKeyDecryptor.Decrypt(signedEncrypted);
            Assert.Equal(plaintext, decrypted.Data.ToArray());
            Assert.True(decrypted.IsSigned);
            Assert.Single(decrypted.Signatures);
            Assert.False(decrypted.IsSignatureVerified);
            Assert.Null(decrypted.VerifiedSignature);
            Assert.Single(decrypted.SignatureResults);
            Assert.False(decrypted.SignatureResults[0].IsValid);
            Assert.False(string.IsNullOrEmpty(decrypted.SignatureResults[0].ErrorMessage));
        }

        // 2. Signed message decrypted WITHOUT verification key configured
        using (var noVerifyDecryptor = PgpMessageDecryptor.Create()
            .WithSecretKeyRing(RsaV6Bob.Value.SecretKeyRing))
        {
            var decrypted = noVerifyDecryptor.Decrypt(signedEncrypted);
            Assert.Equal(plaintext, decrypted.Data.ToArray());
            Assert.True(decrypted.IsSigned);
            Assert.Single(decrypted.Signatures);
            Assert.False(decrypted.IsSignatureVerified);
            Assert.Null(decrypted.VerifiedSignature);
            Assert.Empty(decrypted.SignatureResults);
        }

        // 3. Unsigned message decrypted WITH verification key configured
        using var unsignedEncryptor = PgpMessageEncryptor.Create()
            .AddRecipient(RsaV6Bob.Value.PublicKeyRing)
            .WithAead(AeadAlgorithm.Gcm);
        var unsignedEncrypted = unsignedEncryptor.Encrypt(plaintext);

        using (var verifyUnsignedDecryptor = PgpMessageDecryptor.Create()
            .WithSecretKeyRing(RsaV6Bob.Value.SecretKeyRing)
            .WithVerificationKeyRing(Ed25519V6Alice.Value.PublicKeyRing))
        {
            var decrypted = verifyUnsignedDecryptor.Decrypt(unsignedEncrypted);
            Assert.Equal(plaintext, decrypted.Data.ToArray());
            Assert.False(decrypted.IsSigned);
            Assert.Empty(decrypted.Signatures);
            Assert.False(decrypted.IsSignatureVerified);
            Assert.Null(decrypted.VerifiedSignature);
            Assert.Empty(decrypted.SignatureResults);
        }
    }

    [Fact]
    public void DecryptAndVerify_RevokedSigningKeyRing_RejectsSignature()
    {
        var signer = PgpKeyGenerator.Create()
            .WithVersion(4)
            .WithUserId("revoked-signer@example.invalid")
            .GenerateEd25519();

        using var encryptor = PgpMessageEncryptor.Create()
            .WithPassphrase("revoked-test-passphrase")
            .WithSigningKeyRing(signer.SecretKeyRing)
            .WithAead(AeadAlgorithm.Ocb);
        var encrypted = encryptor.Encrypt("Signed before revocation"u8);

        var revocation = PgpKeyRevoker.Create()
            .WithSecretKey(signer.MasterSecretKey)
            .WithReason(PgpRevocationReason.KeyCompromised, "Compromised in test")
            .RevokeKey();
        var revokedPublicRing = signer.PublicKeyRing.AddRevocationSignature(revocation);

        using var decryptor = PgpMessageDecryptor.Create()
            .WithMessagePassphrase("revoked-test-passphrase")
            .WithVerificationKeyRing(revokedPublicRing);
        var decrypted = decryptor.Decrypt(encrypted);

        Assert.True(decrypted.IsSigned);
        Assert.False(decrypted.IsSignatureVerified);
        Assert.Null(decrypted.VerifiedSignature);
        Assert.Single(decrypted.SignatureResults);
        Assert.False(decrypted.SignatureResults[0].IsValid);
    }

    [Fact]
    public void SignAndEncrypt_WithEncryptedSigningKey_UsesSigningPassphrase()
    {
        const string keyPassphrase = "signing-key-lock-passphrase";
        var publicKey = Ed25519V6Alice.Value.MasterPublicKey;
        var rawSecret = Ed25519V6Alice.Value.MasterSecretKey.SecretKeyMaterial.ToArray();
        var salt = TestHelpers.RandomBytes(16);
        var nonce = TestHelpers.RandomBytes(16);
        var s2k = PgpS2KSpecifier.CreateArgon2(0, salt, passes: 1, parallelism: 1, memoryExponent: 3);
        var limits = new S2KResourceLimits { MaxArgon2MemoryKiB = 8, MaxArgon2WorkKiB = 16 };
        var policy = SecurityPolicyOptions.Default with { S2KLimits = limits };

        var derived = new S2KCore(policy)
            .Argon2S2K(Encoding.UTF8.GetBytes(keyPassphrase), salt, 1, 1, 3, 32);
        byte[] info = [0xC5, 6, 9, 1]; // Tag 5, v6, AES-256, EAX
        byte[] aad = [0xC5, .. publicKey.ToArray()];
        var aeadKey = new HkdfCore(policy).DeriveKey(derived, [], info, 32, HashAlgorithmName.SHA256);
        var encryptedSecret = new AesEaxCore(policy).Encrypt(rawSecret, aeadKey, nonce, aad).Ciphertext;
        var lockedSigningKey = PgpSecretKeyPacket.CreateEncrypted(
            publicKey, PgpS2KUsage.Aead, 9, s2k, nonce, encryptedSecret, aeadAlgorithm: 1);

        // Without signing passphrase, must throw
        using (var missingPassEncryptor = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(policy)
            .WithPassphrase("msg-pass")
            .WithSigningKey(lockedSigningKey)
            .WithAead(AeadAlgorithm.Eax))
        {
            Assert.Throws<InvalidOperationException>(() => missingPassEncryptor.Encrypt("hello"u8));
        }

        // With signing passphrase, unlocks via AES-EAX, signs, encrypts, and verifies cleanly
        using var encryptor = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(policy)
            .WithPassphrase("msg-pass")
            .WithSigningKey(lockedSigningKey)
            .WithSigningPassphrase(keyPassphrase)
            .WithAead(AeadAlgorithm.Eax);
        var encrypted = encryptor.Encrypt("unlocked-and-signed"u8);

        using var decryptor = PgpMessageDecryptor.Create()
            .WithMessagePassphrase("msg-pass")
            .WithVerificationPublicKey(publicKey);
        var decrypted = decryptor.Decrypt(encrypted);

        Assert.Equal("unlocked-and-signed"u8.ToArray(), decrypted.Data.ToArray());
        Assert.True(decrypted.IsSignatureVerified);
        Assert.NotNull(decrypted.VerifiedSignature);
    }
}
