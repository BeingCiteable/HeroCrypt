using System.Reflection;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Camellia;
using HeroCrypt.Primitives.LegacyCiphers;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Primitives.S2K;
using HeroCrypt.Primitives.Twofish;
using HeroCrypt.Security;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace HeroCrypt.Tests.Primitives;

[Trait("Category", TestCategories.UNIT)]
public class WaveCOpenPgpCiphersTests
{
    private static readonly Lazy<PgpKeyGeneratorResult> RsaRecipient = new(() => PgpKeyGenerator.Create()
        .WithVersion(4)
        .WithKeySize(2048)
        .WithUserId("wave-c-ciphers@example.invalid")
        .GenerateRsa());

    private static byte[] FromHex(string hex) => Convert.FromHexString(hex.Replace(" ", string.Empty));

    private static byte[] BouncyCastleProcessBlock(IBlockCipher engine, byte[] key, byte[] input, bool encrypt)
    {
        engine.Init(encrypt, new KeyParameter(key));
        var output = new byte[engine.GetBlockSize()];
        engine.ProcessBlock(input, 0, output, 0);
        return output;
    }

    private static byte[] BouncyCastleCfb(IBlockCipher engine, byte[] key, byte[] input, bool encrypt)
    {
        int blockSize = engine.GetBlockSize();
        var cfb = new CfbBlockCipher(engine, blockSize * 8);
        cfb.Init(encrypt, new ParametersWithIV(new KeyParameter(key), new byte[blockSize]));

        // Pad to block boundary for full-block CFB comparison and slice back to original length
        int paddedLen = ((input.Length + blockSize - 1) / blockSize) * blockSize;
        var paddedIn = new byte[paddedLen];
        var paddedOut = new byte[paddedLen];
        input.CopyTo(paddedIn, 0);

        for (int offset = 0; offset < paddedLen; offset += blockSize)
        {
            cfb.ProcessBlock(paddedIn, offset, paddedOut, offset);
        }

        return paddedOut[..input.Length];
    }

    private static byte[] DeterministicBytes(int seed, int length)
    {
        var rng = new Random(seed);
        var buf = new byte[length];
        rng.NextBytes(buf);
        return buf;
    }

    [Fact]
    public void SymmetricCipherAlgorithm_HasZeroNotImplementedAndPreservesObsoleteOnLegacy64Bit()
    {
        var enumType = typeof(SymmetricCipherAlgorithm);
        foreach (var field in enumType.GetFields(BindingFlags.Public | BindingFlags.Static))
        {
            Assert.Null(field.GetCustomAttribute<NotImplementedAttribute>());
        }

#pragma warning disable CS0618
        foreach (var legacyName in new[]
        {
            nameof(SymmetricCipherAlgorithm.Idea),
            nameof(SymmetricCipherAlgorithm.TripleDes),
            nameof(SymmetricCipherAlgorithm.Cast5),
            nameof(SymmetricCipherAlgorithm.Blowfish)
        })
#pragma warning restore CS0618
        {
            var field = enumType.GetField(legacyName);
            Assert.NotNull(field);
            Assert.NotNull(field!.GetCustomAttribute<ObsoleteAttribute>());
        }
    }

    [Theory]
    [InlineData(
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "9F589F5CF6122C32B6BFEC2F2AE8C35A")]
    [InlineData(
        "000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "EFA71F788965BD4453F860178FC19101")]
    [InlineData(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "57FF739D4DC92C1BD7FC01700CC8216F")]
    public void Twofish_OfficialSchneierKats_MatchExpectedAndBouncyCastle(string keyHex, string ptHex, string expectedCtHex)
    {
        var key = FromHex(keyHex);
        var pt = FromHex(ptHex);
        var expectedCt = FromHex(expectedCtHex);

        var twofish = new TwofishCore(SecurityPolicyOptions.Default);
        var ct = new byte[TwofishCore.BlockSize];
        var recovered = new byte[TwofishCore.BlockSize];

        twofish.EncryptBlock(pt, ct, key);
        Assert.Equal(expectedCt, ct);
        Assert.Equal(BouncyCastleProcessBlock(new TwofishEngine(), key, pt, encrypt: true), ct);

        twofish.DecryptBlock(ct, recovered, key);
        Assert.Equal(pt, recovered);
        Assert.Equal(BouncyCastleProcessBlock(new TwofishEngine(), key, ct, encrypt: false), recovered);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void Twofish_RandomVectors_MatchBouncyCastle(int keySize)
    {
        var twofish = new TwofishCore(SecurityPolicyOptions.Default);
        for (int i = 0; i < 16; i++)
        {
            var key = DeterministicBytes(1000 + (keySize * 100) + i, keySize);
            var pt = DeterministicBytes(2000 + (keySize * 100) + i, TwofishCore.BlockSize);

            var ct = new byte[TwofishCore.BlockSize];
            var recovered = new byte[TwofishCore.BlockSize];
            twofish.EncryptBlock(pt, ct, key);
            twofish.DecryptBlock(ct, recovered, key);

            Assert.Equal(BouncyCastleProcessBlock(new TwofishEngine(), key, pt, encrypt: true), ct);
            Assert.Equal(pt, recovered);
        }
    }

    [Fact]
    public void Twofish_SecurityPolicy_EnforcedAcrossLevels()
    {
        var block = new byte[16];
        var output = new byte[16];

        // Compliance blocks all Twofish key sizes (non-FIPS)
        var compliance = new TwofishCore(SecurityPolicyOptions.Compliance);
        Assert.Throws<SecurityPolicyException>(() => compliance.EncryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => compliance.EncryptBlock(block, output, new byte[24]));
        Assert.Throws<SecurityPolicyException>(() => compliance.EncryptBlock(block, output, new byte[32]));

        // Strict blocks 128/192-bit keys and permits 256-bit keys
        var strict = new TwofishCore(SecurityPolicyOptions.Strict);
        Assert.Throws<SecurityPolicyException>(() => strict.EncryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => strict.EncryptBlock(block, output, new byte[24]));
        strict.EncryptBlock(block, output, new byte[32]);

        // Invalid key length
        Assert.Throws<ArgumentException>(() => new TwofishCore(SecurityPolicyOptions.Default).EncryptBlock(block, output, new byte[15]));
    }

    [Theory]
    [InlineData(
        "0123456789ABCDEFFEDCBA9876543210",
        "0123456789ABCDEFFEDCBA9876543210",
        "67673138549669730857065648EABE43")]
    [InlineData(
        "0123456789ABCDEFFEDCBA98765432100011223344556677",
        "0123456789ABCDEFFEDCBA9876543210",
        "B4993401B3E996F84EE5CEE7D79B09B9")]
    [InlineData(
        "0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF",
        "0123456789ABCDEFFEDCBA9876543210",
        "9ACC237DFF16D76C20EF7C919E3A7509")]
    public void Camellia_Rfc3713AppendixAKats_MatchExpectedAndBouncyCastle(string keyHex, string ptHex, string expectedCtHex)
    {
        var key = FromHex(keyHex);
        var pt = FromHex(ptHex);
        var expectedCt = FromHex(expectedCtHex);

        var camellia = new CamelliaCore(SecurityPolicyOptions.Default);
        var ct = new byte[CamelliaCore.BlockSize];
        var recovered = new byte[CamelliaCore.BlockSize];

        camellia.EncryptBlock(pt, ct, key);
        Assert.Equal(expectedCt, ct);
        Assert.Equal(BouncyCastleProcessBlock(new CamelliaEngine(), key, pt, encrypt: true), ct);

        camellia.DecryptBlock(ct, recovered, key);
        Assert.Equal(pt, recovered);
        Assert.Equal(BouncyCastleProcessBlock(new CamelliaEngine(), key, ct, encrypt: false), recovered);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void Camellia_RandomVectors_MatchBouncyCastle(int keySize)
    {
        var camellia = new CamelliaCore(SecurityPolicyOptions.Default);
        for (int i = 0; i < 16; i++)
        {
            var key = DeterministicBytes(3000 + (keySize * 100) + i, keySize);
            var pt = DeterministicBytes(4000 + (keySize * 100) + i, CamelliaCore.BlockSize);

            var ct = new byte[CamelliaCore.BlockSize];
            var recovered = new byte[CamelliaCore.BlockSize];
            camellia.EncryptBlock(pt, ct, key);
            camellia.DecryptBlock(ct, recovered, key);

            Assert.Equal(BouncyCastleProcessBlock(new CamelliaEngine(), key, pt, encrypt: true), ct);
            Assert.Equal(pt, recovered);
        }
    }

    [Fact]
    public void Camellia_SecurityPolicy_EnforcedAcrossLevels()
    {
        var block = new byte[16];
        var output = new byte[16];

        // Compliance blocks all Camellia sizes (non-FIPS)
        var compliance = new CamelliaCore(SecurityPolicyOptions.Compliance);
        Assert.Throws<SecurityPolicyException>(() => compliance.EncryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => compliance.EncryptBlock(block, output, new byte[24]));
        Assert.Throws<SecurityPolicyException>(() => compliance.EncryptBlock(block, output, new byte[32]));

        // Strict blocks 128/192-bit keys and permits 256-bit keys
        var strict = new CamelliaCore(SecurityPolicyOptions.Strict);
        Assert.Throws<SecurityPolicyException>(() => strict.EncryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => strict.EncryptBlock(block, output, new byte[24]));
        strict.EncryptBlock(block, output, new byte[32]);

        Assert.Throws<ArgumentException>(() => new CamelliaCore(SecurityPolicyOptions.Default).EncryptBlock(block, output, new byte[20]));
    }

    [Theory]
    [InlineData(
        "0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123",
        "5468652071756663",
        "A826FD8CE53B855F")]
    [InlineData(
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
        "0123456789ABCDEF",
        "56CC09E7CFDC4CEF")]
    public void TripleDes_KatsAndBouncyCastle_Match(string keyHex, string ptHex, string expectedCtHex)
    {
        var key = FromHex(keyHex);
        var pt = FromHex(ptHex);
        var expectedCt = FromHex(expectedCtHex);

        var tdes = new TripleDesCore(SecurityPolicyOptions.Testing);
        var ct = new byte[TripleDesCore.BlockSize];
        var recovered = new byte[TripleDesCore.BlockSize];

        tdes.EncryptBlock(pt, ct, key);
        Assert.Equal(expectedCt, ct);
        Assert.Equal(BouncyCastleProcessBlock(new DesEdeEngine(), key, pt, encrypt: true), ct);

        tdes.DecryptBlock(ct, recovered, key);
        Assert.Equal(pt, recovered);
        Assert.Equal(BouncyCastleProcessBlock(new DesEdeEngine(), key, ct, encrypt: false), recovered);
    }

    [Fact]
    public void TripleDes_RandomVectors_MatchBouncyCastle()
    {
        using var scope = SecurityPolicy.LegacyScope();
        var tdes = new TripleDesCore();
        for (int i = 0; i < 20; i++)
        {
            var key = DeterministicBytes(5000 + i, TripleDesCore.KeySize);
            var pt = DeterministicBytes(6000 + i, TripleDesCore.BlockSize);

            var ct = new byte[TripleDesCore.BlockSize];
            var recovered = new byte[TripleDesCore.BlockSize];
            tdes.EncryptBlock(pt, ct, key);
            tdes.DecryptBlock(ct, recovered, key);

            Assert.Equal(BouncyCastleProcessBlock(new DesEdeEngine(), key, pt, encrypt: true), ct);
            Assert.Equal(pt, recovered);
        }
    }

    [Theory]
    [InlineData("0123456712345678234567893456789A", "0123456789ABCDEF", "238B4FE5847E44B2")]
    [InlineData("01234567123456782345", "0123456789ABCDEF", "EB6A711A2C02271B")]
    [InlineData("0123456712", "0123456789ABCDEF", "7AC816D16E9B302E")]
    public void Cast5_Rfc2144AppendixBKats_MatchExpectedAndBouncyCastle(string keyHex, string ptHex, string expectedCtHex)
    {
        var key = FromHex(keyHex);
        var pt = FromHex(ptHex);
        var expectedCt = FromHex(expectedCtHex);

        var cast5 = new Cast5Core(SecurityPolicyOptions.Testing);
        var ct = new byte[Cast5Core.BlockSize];
        var recovered = new byte[Cast5Core.BlockSize];

        cast5.EncryptBlock(pt, ct, key);
        Assert.Equal(expectedCt, ct);
        Assert.Equal(BouncyCastleProcessBlock(new Cast5Engine(), key, pt, encrypt: true), ct);

        cast5.DecryptBlock(ct, recovered, key);
        Assert.Equal(pt, recovered);
        Assert.Equal(BouncyCastleProcessBlock(new Cast5Engine(), key, ct, encrypt: false), recovered);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(16)]
    public void Cast5_RandomVectors_MatchBouncyCastle(int keySize)
    {
        using var scope = SecurityPolicy.TestingScope();
        var cast5 = new Cast5Core();
        for (int i = 0; i < 16; i++)
        {
            var key = DeterministicBytes(7000 + (keySize * 100) + i, keySize);
            var pt = DeterministicBytes(8000 + (keySize * 100) + i, Cast5Core.BlockSize);

            var ct = new byte[Cast5Core.BlockSize];
            var recovered = new byte[Cast5Core.BlockSize];
            cast5.EncryptBlock(pt, ct, key);
            cast5.DecryptBlock(ct, recovered, key);

            Assert.Equal(BouncyCastleProcessBlock(new Cast5Engine(), key, pt, encrypt: true), ct);
            Assert.Equal(pt, recovered);
        }
    }

    [Theory]
    [InlineData("0000000000000000", "0000000000000000", "4EF997456198DD78")]
    [InlineData("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "51866FD5B85ECB8A")]
    [InlineData("3000000000000000", "1000000000000001", "7D856F9A613063F2")]
    [InlineData("FEDCBA9876543210", "0123456789ABCDEF", "0ACEAB0FC6A0A28D")]
    [InlineData("0123456789ABCDEF", "1111111111111111", "61F9C3802281B096")]
    public void Blowfish_OfficialSchneierKats_MatchExpectedAndBouncyCastle(string keyHex, string ptHex, string expectedCtHex)
    {
        var key = FromHex(keyHex);
        var pt = FromHex(ptHex);
        var expectedCt = FromHex(expectedCtHex);

        var blowfish = new BlowfishCore(SecurityPolicyOptions.Testing);
        var ct = new byte[BlowfishCore.BlockSize];
        var recovered = new byte[BlowfishCore.BlockSize];

        blowfish.EncryptBlock(pt, ct, key);
        Assert.Equal(expectedCt, ct);
        Assert.Equal(BouncyCastleProcessBlock(new BlowfishEngine(), key, pt, encrypt: true), ct);

        blowfish.DecryptBlock(ct, recovered, key);
        Assert.Equal(pt, recovered);
        Assert.Equal(BouncyCastleProcessBlock(new BlowfishEngine(), key, ct, encrypt: false), recovered);
    }

    [Theory]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(32)]
    public void Blowfish_RandomVectors_MatchBouncyCastle(int keySize)
    {
        using var scope = SecurityPolicy.LegacyScope();
        var blowfish = new BlowfishCore();
        for (int i = 0; i < 16; i++)
        {
            var key = DeterministicBytes(9000 + (keySize * 100) + i, keySize);
            var pt = DeterministicBytes(10000 + (keySize * 100) + i, BlowfishCore.BlockSize);

            var ct = new byte[BlowfishCore.BlockSize];
            var recovered = new byte[BlowfishCore.BlockSize];
            blowfish.EncryptBlock(pt, ct, key);
            blowfish.DecryptBlock(ct, recovered, key);

            Assert.Equal(BouncyCastleProcessBlock(new BlowfishEngine(), key, pt, encrypt: true), ct);
            Assert.Equal(pt, recovered);
        }
    }

    [Theory]
    [InlineData("00010002000300040005000600070008", "0000000100020003", "11FBED2B01986DE5")]
    [InlineData("00000000000000000000000000000000", "0000000000000000", "0001000100000000")]
    public void Idea_OfficialKats_MatchExpectedAndBouncyCastle(string keyHex, string ptHex, string expectedCtHex)
    {
        var key = FromHex(keyHex);
        var pt = FromHex(ptHex);
        var expectedCt = FromHex(expectedCtHex);

        var idea = new IdeaCore(SecurityPolicyOptions.Testing);
        var ct = new byte[IdeaCore.BlockSize];
        var recovered = new byte[IdeaCore.BlockSize];

        idea.EncryptBlock(pt, ct, key);
        Assert.Equal(expectedCt, ct);
        Assert.Equal(BouncyCastleProcessBlock(new IdeaEngine(), key, pt, encrypt: true), ct);

        idea.DecryptBlock(ct, recovered, key);
        Assert.Equal(pt, recovered);
        Assert.Equal(BouncyCastleProcessBlock(new IdeaEngine(), key, ct, encrypt: false), recovered);
    }

    [Fact]
    public void Idea_RandomVectors_MatchBouncyCastle()
    {
        using var scope = SecurityPolicy.LegacyScope();
        var idea = new IdeaCore();
        for (int i = 0; i < 20; i++)
        {
            var key = DeterministicBytes(11000 + i, IdeaCore.KeySize);
            var pt = DeterministicBytes(12000 + i, IdeaCore.BlockSize);

            var ct = new byte[IdeaCore.BlockSize];
            var recovered = new byte[IdeaCore.BlockSize];
            idea.EncryptBlock(pt, ct, key);
            idea.DecryptBlock(ct, recovered, key);

            Assert.Equal(BouncyCastleProcessBlock(new IdeaEngine(), key, pt, encrypt: true), ct);
            Assert.Equal(pt, recovered);
        }
    }

    [Theory]
    [InlineData(SecurityLevel.Standard)]
    [InlineData(SecurityLevel.Strict)]
    [InlineData(SecurityLevel.Compliance)]
    public void Legacy64BitCiphers_StrictlyBlockedUnderStandardStrictAndCompliance(SecurityLevel level)
    {
        var policy = new SecurityPolicyOptions(level);
        var block = new byte[8];
        var output = new byte[8];

        Assert.Throws<SecurityPolicyException>(() => new TripleDesCore(policy).EncryptBlock(block, output, new byte[24]));
        Assert.Throws<SecurityPolicyException>(() => new TripleDesCore(policy).DecryptBlock(block, output, new byte[24]));
        Assert.Throws<SecurityPolicyException>(() => new Cast5Core(policy).EncryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => new Cast5Core(policy).DecryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => new BlowfishCore(policy).EncryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => new BlowfishCore(policy).DecryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => new IdeaCore(policy).EncryptBlock(block, output, new byte[16]));
        Assert.Throws<SecurityPolicyException>(() => new IdeaCore(policy).DecryptBlock(block, output, new byte[16]));
    }

    [Theory]
    [InlineData(SymmetricCipherAlgorithm.Twofish)]
    [InlineData(SymmetricCipherAlgorithm.Camellia128)]
    [InlineData(SymmetricCipherAlgorithm.Camellia192)]
    [InlineData(SymmetricCipherAlgorithm.Camellia256)]
#pragma warning disable CS0618
    [InlineData(SymmetricCipherAlgorithm.TripleDes)]
    [InlineData(SymmetricCipherAlgorithm.Cast5)]
    [InlineData(SymmetricCipherAlgorithm.Blowfish)]
    [InlineData(SymmetricCipherAlgorithm.Idea)]
#pragma warning restore CS0618
    public void OpenPgpCfbHelper_MatchesBouncyCastleCfb(SymmetricCipherAlgorithm algorithm)
    {
        int keySize = PgpSymmetricCipherHelper.GetKeySize(algorithm);
        var key = DeterministicBytes(13000 + (int)algorithm, keySize);
        var plaintext = DeterministicBytes(14000 + (int)algorithm, 73); // non-block-aligned length

        var ct = PgpSymmetricCipherHelper.EncryptCfb(plaintext, key, [], algorithm, SecurityPolicyOptions.Testing);
        var recovered = PgpSymmetricCipherHelper.DecryptCfb(ct, key, [], algorithm, SecurityPolicyOptions.Testing);

        IBlockCipher bcEngine = CreateBouncyCastleEngine(algorithm);
        var bcCt = BouncyCastleCfb(bcEngine, key, plaintext, encrypt: true);

        Assert.Equal(bcCt, ct);
        Assert.Equal(plaintext, recovered);
    }

    [Theory]
    [InlineData(SymmetricCipherAlgorithm.Twofish)]
    [InlineData(SymmetricCipherAlgorithm.Camellia128)]
    [InlineData(SymmetricCipherAlgorithm.Camellia192)]
    [InlineData(SymmetricCipherAlgorithm.Camellia256)]
    public void OpenPgpMessage_Modern128BitCiphers_RoundTripRsaAndPassphraseAndDetectTampering(SymmetricCipherAlgorithm cipher)
    {
        var plaintext = "Wave C OpenPGP modern 128-bit cipher end-to-end payload!"u8.ToArray();

        // RSA PKESK + SEIPD v1
        using var rsaEncryptor = PgpMessageEncryptor.Create()
            .AddRecipient(RsaRecipient.Value.MasterPublicKey)
            .WithSymmetricAlgorithm(cipher);
        var rsaEncrypted = rsaEncryptor.Encrypt(plaintext);
        Assert.Equal(cipher, rsaEncrypted.SymmetricAlgorithm);

        using var rsaDecryptor = PgpMessageDecryptor.Create()
            .WithSecretKey(RsaRecipient.Value.MasterSecretKey);
        Assert.Equal(plaintext, rsaDecryptor.Decrypt(rsaEncrypted).Data.ToArray());

        // Tamper detection
        var tampered = rsaEncrypted.ToArray();
        tampered[^1] ^= 0x01;
        Assert.False(rsaDecryptor.TryDecrypt(tampered, out _, out _));

        // Passphrase SKESK v4 + SEIPD v1
        using var pwEncryptor = PgpMessageEncryptor.Create()
            .WithPassphrase("wave-c-modern-passphrase")
            .WithS2KType(S2KType.Salted)
            .WithSymmetricAlgorithm(cipher);
        var pwEncrypted = pwEncryptor.Encrypt(plaintext);

        using var pwDecryptor = PgpMessageDecryptor.Create()
            .WithMessagePassphrase("wave-c-modern-passphrase");
        Assert.Equal(plaintext, pwDecryptor.Decrypt(pwEncrypted).Data.ToArray());
    }

    [Theory]
#pragma warning disable CS0618
    [InlineData(SymmetricCipherAlgorithm.TripleDes)]
    [InlineData(SymmetricCipherAlgorithm.Cast5)]
    [InlineData(SymmetricCipherAlgorithm.Blowfish)]
    [InlineData(SymmetricCipherAlgorithm.Idea)]
#pragma warning restore CS0618
    public void OpenPgpMessage_Legacy64BitCiphers_GatedByPolicyAndRoundTripUnderLegacyScope(SymmetricCipherAlgorithm cipher)
    {
        var plaintext = "Wave C legacy 64-bit OpenPGP RFC 4880 payload!"u8.ToArray();

        // Standard, Strict, and Compliance must reject encryption
        foreach (var level in new[] { SecurityLevel.Standard, SecurityLevel.Strict, SecurityLevel.Compliance })
        {
            Assert.Throws<SecurityPolicyException>(() =>
            {
                using var blocked = PgpMessageEncryptor.Create()
                    .WithSecurityPolicy(new SecurityPolicyOptions(level))
                    .AddRecipient(RsaRecipient.Value.MasterPublicKey)
                    .WithSymmetricAlgorithm(cipher);
                blocked.Encrypt(plaintext);
            });
        }

        // Allowed under LegacyScope (RSA + SEIPD v1)
        PgpEncryptedMessage rsaEncrypted;
        using (SecurityPolicy.LegacyScope())
        {
            using var enc = PgpMessageEncryptor.Create()
                .AddRecipient(RsaRecipient.Value.MasterPublicKey)
                .WithSymmetricAlgorithm(cipher);
            rsaEncrypted = enc.Encrypt(plaintext);
        }

        // Decryption rejected under Standard, Strict, Compliance
        foreach (var level in new[] { SecurityLevel.Standard, SecurityLevel.Strict, SecurityLevel.Compliance })
        {
            using var blockedDec = PgpMessageDecryptor.Create()
                .WithSecurityPolicy(new SecurityPolicyOptions(level))
                .WithSecretKey(RsaRecipient.Value.MasterSecretKey);
            Assert.False(blockedDec.TryDecrypt(rsaEncrypted.ToArray(), out _, out _));
        }

        // Decryption succeeds under Testing/Legacy policy
        using var legacyDec = PgpMessageDecryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Testing)
            .WithSecretKey(RsaRecipient.Value.MasterSecretKey);
        Assert.Equal(plaintext, legacyDec.Decrypt(rsaEncrypted).Data.ToArray());

        // Passphrase SKESK v4 + SEIPD v1 round-trip under Legacy policy
        using var pwEnc = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Testing)
            .WithPassphrase("wave-c-legacy-passphrase")
            .WithS2KType(S2KType.Salted)
            .WithSymmetricAlgorithm(cipher);
        var pwEncrypted = pwEnc.Encrypt(plaintext);

        using var pwDec = PgpMessageDecryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Testing)
            .WithMessagePassphrase("wave-c-legacy-passphrase");
        Assert.Equal(plaintext, pwDec.Decrypt(pwEncrypted).Data.ToArray());
    }

    [Theory]
#pragma warning disable CS0618
    [InlineData(SymmetricCipherAlgorithm.TripleDes)]
    [InlineData(SymmetricCipherAlgorithm.Cast5)]
    [InlineData(SymmetricCipherAlgorithm.Blowfish)]
    [InlineData(SymmetricCipherAlgorithm.Idea)]
#pragma warning restore CS0618
    public void Legacy64BitCiphers_RejectedInRfc9580AeadModes(SymmetricCipherAlgorithm cipher)
    {
        var salt = new byte[PgpSymEncryptedIntegrityProtectedDataPacket.SaltLength];
        var dummyData = new byte[64];

        // SEIPD v2 constructor rejects 64-bit ciphers
        Assert.Throws<ArgumentException>(() =>
            PgpSymEncryptedIntegrityProtectedDataPacket.CreateV2(cipher, AeadAlgorithm.Gcm, 6, salt, dummyData));

        // SEIPD v2 TryRead rejects 64-bit ciphers
        byte[] v2Wire = [2, (byte)cipher, (byte)AeadAlgorithm.Gcm, 6, .. salt, .. dummyData];
        Assert.False(PgpSymEncryptedIntegrityProtectedDataPacket.TryRead(v2Wire, out _, out _));

        // AEAD packet (Tag 20) constructor and TryRead reject 64-bit ciphers
        Assert.Throws<ArgumentException>(() =>
            new PgpAeadEncryptedDataPacket(cipher, AeadAlgorithm.Gcm, 6, dummyData));
        byte[] aeadWire = [1, (byte)cipher, (byte)AeadAlgorithm.Gcm, 6, .. dummyData];
        Assert.False(PgpAeadEncryptedDataPacket.TryRead(aeadWire, out _, out _));

        // PgpMessageEncryptor with AEAD rejects 64-bit ciphers even under Testing policy
        using var enc = PgpMessageEncryptor.Create()
            .WithSecurityPolicy(SecurityPolicyOptions.Testing)
            .AddRecipient(RsaRecipient.Value.MasterPublicKey)
            .WithSymmetricAlgorithm(cipher)
            .WithAead(AeadAlgorithm.Gcm);
        Assert.Throws<NotSupportedException>(() => enc.Encrypt("aead-legacy-reject"u8));

        // SKESK v6 rejects 64-bit ciphers
        Assert.Throws<NotSupportedException>(() =>
            PgpSymmetricKeyEncryptedSessionKeyPacket.CreateV6(
                "passphrase"u8,
                new byte[32],
                cipher,
                AeadAlgorithm.Gcm,
                S2KType.Salted,
                HashingAlgorithm.Sha256,
                SecurityPolicyOptions.Testing));
    }

    private static IBlockCipher CreateBouncyCastleEngine(SymmetricCipherAlgorithm algorithm)
    {
#pragma warning disable CS0618
        return algorithm switch
        {
            SymmetricCipherAlgorithm.Twofish => new TwofishEngine(),
            SymmetricCipherAlgorithm.Camellia128 or
            SymmetricCipherAlgorithm.Camellia192 or
            SymmetricCipherAlgorithm.Camellia256 => new CamelliaEngine(),
            SymmetricCipherAlgorithm.TripleDes => new DesEdeEngine(),
            SymmetricCipherAlgorithm.Cast5 => new Cast5Engine(),
            SymmetricCipherAlgorithm.Blowfish => new BlowfishEngine(),
            SymmetricCipherAlgorithm.Idea => new IdeaEngine(),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };
#pragma warning restore CS0618
    }
}
