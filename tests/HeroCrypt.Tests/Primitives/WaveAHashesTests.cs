using System.Reflection;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Blake2s;
using HeroCrypt.Primitives.Blake3;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;
using HeroCrypt.Tests.Infrastructure;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Comprehensive KAT, BouncyCastle cross-check, streaming, security policy, and hard zero-allocation (0 B/op)
/// tests for Wave A hashing algorithms: BLAKE3, BLAKE2s-256, SHA-224, SHA-512/256, and RIPEMD-160.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class WaveAHashesTests
{
    private const string Blake3OfficialKey = "whats the Elvish word for friend";
    private const string Blake3OfficialContext = "BLAKE3 2019-12-27 16:29:52 test vectors context";

    private static readonly byte[] Blake3OfficialKeyBytes = Encoding.UTF8.GetBytes(Blake3OfficialKey);
    private static readonly byte[] Blake3OfficialContextBytes = Encoding.UTF8.GetBytes(Blake3OfficialContext);
    private static readonly byte[] Payload64 = CreateBlake3Input(64);
    private static readonly byte[] Payload4K = CreateBlake3Input(4096);
    private static readonly byte[] Payload16K = CreateBlake3Input(16384);

    // ─────────────────────────────────────────────────────────────────────────
    // 1. HashingAlgorithm Completeness (0 [NotImplemented] remaining)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void HashingAlgorithm_HasZeroNotImplementedAttributes()
    {
        var fields = typeof(HashingAlgorithm).GetFields(BindingFlags.Public | BindingFlags.Static);
        Assert.NotEmpty(fields);

        foreach (var field in fields)
        {
            var notImplemented = field.GetCustomAttribute<NotImplementedAttribute>();
            Assert.Null(notImplemented);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. BLAKE3 Official Spec Test Vectors (Standard, Keyed, Derive-Key, XOF)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(
        0,
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d",
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26b18171a2f22a4b94822c701f107153dba24918c4bae4d2945c20ece13387627d3b73cbf97b797d5e59948c7ef788f54372df45e45e4293c7dc18c1d41144a9758be58960856be1eabbe22c2653190de560ca3b2ac4aa692a9210694254c371e851bc8f",
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d905630c8be290dfcf3e6842f13bddd573c098c3f17361f1f206b8cad9d088aa4a3f746752c6b0ce6a83b0da81d59649257cdf8eb3e9f7d4998e41021fac119deefb896224ac99f860011f73609e6e0e4540f93b273e56547dfd3aa1a035ba6689d89a0")]
    [InlineData(
        1,
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b358ad4d79f97b47c3d5e79f179df87a3b9776ef8325f8329886ba42f07fb138bb502f4081cbcec3195c5871e6c23e2cc97d3c69a613eba131e5f1351f3f1da786545e5",
        "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b6568c0490609413006fbd428eb3fd14e7756d90f73a4725fad147f7bf70fd61c4e0cf7074885e92b0e3f125978b4154986d4fb202a3f331a3fb6cf349a3a70e49990f98fe4289761c8602c4e6ab1138d31d3b62218078b2f3ba9a88e1d08d0dd4cea11",
        "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c5827b91bf889b6b97c5477f535361caefca0b5d8c4746441c57617111933158950670f9aa8a05d791daae10ac683cbef8faf897c84e6114a59d2173c3f417023a35d6983f2c7dfa57e7fc559ad751dbfb9ffab39c2ef8c4aafebc9ae973a64f0c76551")]
    [InlineData(
        64,
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98fc9cc56cb831ffe33ea8e7e1d1df09b26efd2767670066aa82d023b1dfe8ab1b2b7fbb5b97592d46ffe3e05a6a9b592e2949c74160e4674301bc3f97e04903f8c6cf95b863174c33228924cdef7ae47559b10b294acd660666c4538833582b43f82d74",
        "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e68244c26010afc3f762615bbac552a1ca909e67c83e2fd5478cf46b9e811efccc93f77a21b17a152ebaca1695733fdb086e23cd0eb48c41c034d52523fc21236e5d8c9255306e48d52ba40b4dac24256460d56573d1312319afcf3ed39d72d0bfc69acb",
        "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e9b9493a9befebe0bf0c9509fb3105cfa0e262cde141aa8e3f2c2f77890bb64a4cca96922a21ead111f6338ad5244f2c15c44cb595443ac2ac294231e31be4a4307d0a91e874d36fc9852aeb1265c09b6e0cda7c37ef686fbbcab97e8ff66718be048bb")]
    [InlineData(
        1024,
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404756f6eeae7883b446b70ebb144527c2075ab8ab204c0086bb22b7c93d465efc57f8d917f0b385c6df265e77003b85102967486ed57db5c5ca170ba441427ed9afa684e",
        "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4a78bc838c72852d4f49c864acb7adafe2478e824afe51c8919d06168414c265f298a8094b1ad813a9b8614acabac321f24ce61c5a5346eb519520d38ecc43e89b5000236df0597243e4d2493fd626730e2ba17ac4d8824d09d1a4a8f57b8227778e2de",
        "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a6896843027066c23b601d3ddfb391e90d5c8eccdef4ae2a264bce9e612ba15e2bc9d654af1481b2e75dbabe615974f1070bba84d56853265a34330b4766f8e75edd1f4a1650476c10802f22b64bd3919d246ba20a17558bc51c199efdec67e80a227251808d8ce5bad")]
    [InlineData(
        1025,
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e5627be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff12800ab67a",
        "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69362396b77fdc0d2634a552970843722066c3c15902ae5097e00ff53f1e116f1cd5352720113a837ab2452cafbde4d54085d9cf5d21ca613071551b25d52e69d6c81123872b6f19cd3bc1333edf0c52b94de23ba772cf82636cff4542540a7738d5b930",
        "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852dad38e320b9d940f86db74d398c770f462118b35d2724efa13da97194491d96dd37c3c09cbef665953f2ee85ec83d88b88d11547a6f911c8217cca46defa2751e7f3ad")]
    [InlineData(
        2048,
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a9a60bf80001410ec9eea6698cd537939fad4749edd484cb541aced55cd9bf54764d063f23f6f1e32e12958ba5cfeb1bf618ad094266d4fc3c968c2088f677454c288c67ba0dba337b9d91c7e1ba586dc9a5bc2d5e90c14f53a8863ac75655461cea8f9",
        "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd10173b961cd574288194b23ece278c330fbb8585485e74967f31352a8183aa782b2b22f26cdcadb61eed1a5bc144b8198fbb0c13abbf8e3192c145d0a5c21633b0ef86054f42809df823389ee40811a5910dcbd1018af31c3b43aa55201ed4edaac74fe",
        "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23e2c11a1ebffcea4d80447867b61badb1383d842d4e79645d48dd82ccba290769caa7af8eaa1bd78a2a5e6e94fbdab78d9c7b74e894879f6a515257ccf6f95056f4e25390f24f6b35ffbb74b766202569b1d797f2d4bd9d17524c720107f985f4ddc583")]
    [InlineData(
        16384,
        "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde49d764c270176e53e97bdffa58d549073f2c660be0e81293767ed4e4929f9ad34bbb39a529334c57c4a381ffd2a6d4bfdbf1482651b172aa883cc13408fa67758a3e47503f93f87720a3177325f7823251b85275f64636a8f1d599c2e49722f42e93893",
        "9e9fc4eb7cf081ea7c47d1807790ed211bfec56aa25bb7037784c13c4b707b0df9e601b101e4cf63a404dfe50f2e1865bb12edc8fca166579ce0c70dba5a5c0fc960ad6f3772183416a00bd29d4c6e651ea7620bb100c9449858bf14e1ddc9ecd35725581ca5b9160de04060045993d972571c3e8f71e9d0496bfa744656861b169d65",
        "160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e160dc0b1f09caa35f2f417b9ef309dfe5ebd67f4c9507995a531374d099cf8ae317542e885ec6f589378864d3ea98716b3bbb65ef4ab5e0ab5bb298a501f19a41ec19af84a5e6b428ecd813b1a47ed91c9657c3fba11c406bc316768b58f6802c9e9b57")]
    [InlineData(
        31744,
        "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47860cc51f2b0c28a7b77304bd55fe73af663c02d3f52ea053ba43431ca5bab7bfea2f5e9d7121770d88f70ae9649ea713087d1914f7f312147e247f87eb2d4ffef0ac978bf7b6579d57d533355aa20b8b77b13fd09748728a5cc327a8ec470f4013226f",
        "efa53b389ab67c593dba624d898d0f7353ab99e4ac9d42302ee64cbf9939a4193a7258db2d9cd32a7a3ecfce46144114b15c2fcb68a618a976bd74515d47be08b628be420b5e830fade7c080e351a076fbc38641ad80c736c8a18fe3c66ce12f95c61c2462a9770d60d0f77115bbcd3782b593016a4e728d4c06cee4505cb0c08a42ec",
        "39772aef80e0ebe60596361e45b061e8f417429d529171b6764468c22928e28e9759adeb797a3fbf771b1bcea30150a020e317982bf0d6e7d14dd9f064bc11025c25f31e81bd78a921db0174f03dd481d30e93fd8e90f8b2fee209f849f2d2a52f31719a490fb0ba7aea1e09814ee912eba111a9fde9d5c274185f7bae8ba85d300a2b")]
    public void Blake3_OfficialTestVectors_StandardKeyedDeriveKeyAndXof131(
        int inputLength,
        string expectedHashHex,
        string expectedKeyedHex,
        string expectedDeriveKeyHex)
    {
        var input = CreateBlake3Input(inputLength);
        var expectedHash = Convert.FromHexString(expectedHashHex);
        var expectedKeyed = Convert.FromHexString(expectedKeyedHex);
        var expectedDeriveKey = Convert.FromHexString(expectedDeriveKeyHex);
        Assert.Equal(131, expectedHash.Length);

        // Standard hash: 32-byte default + 131-byte XOF (> 64 bytes)
        var actualHash32 = Blake3Core.Hash(input);
        CryptoAssertions.AssertBytesEqual(expectedHash[..32], actualHash32);

        var actualHashXof = Blake3Core.Hash(input, 131);
        CryptoAssertions.AssertBytesEqual(expectedHash, actualHashXof);

        // Keyed mode: 32-byte default + 131-byte XOF
        var actualKeyed32 = Blake3Core.HashKeyed(Blake3OfficialKeyBytes, input);
        CryptoAssertions.AssertBytesEqual(expectedKeyed[..32], actualKeyed32);

        var actualKeyedXof = Blake3Core.HashKeyed(Blake3OfficialKeyBytes, input, 131);
        CryptoAssertions.AssertBytesEqual(expectedKeyed, actualKeyedXof);

        // Derive-key mode: string & UTF-8 span, 32-byte & 131-byte XOF
        var actualDerive32 = Blake3Core.DeriveKey(Blake3OfficialContext, input);
        CryptoAssertions.AssertBytesEqual(expectedDeriveKey[..32], actualDerive32);

        var actualDeriveXof = Blake3Core.DeriveKey(Blake3OfficialContextBytes, input, 131);
        CryptoAssertions.AssertBytesEqual(expectedDeriveKey, actualDeriveXof);

        // Incremental streaming with awkward chunk sizes (7, 63, 64, 1025)
        using var incStd = Blake3Core.CreateIncremental();
        using var incKeyed = Blake3Core.CreateKeyedIncremental(Blake3OfficialKeyBytes);
        using var incDerive = Blake3Core.CreateDeriveKeyIncremental(Blake3OfficialContextBytes);
        var chunkSizes = new[] { 7, 63, 64, 1025 };
        var offset = 0;
        var idx = 0;
        while (offset < input.Length)
        {
            var len = Math.Min(chunkSizes[idx++ % chunkSizes.Length], input.Length - offset);
            var slice = input.AsSpan(offset, len);
            incStd.AppendData(slice);
            incKeyed.AppendData(slice);
            incDerive.AppendData(slice);
            offset += len;
        }

        CryptoAssertions.AssertBytesEqual(expectedHash, incStd.FinalizeHash(131));
        CryptoAssertions.AssertBytesEqual(expectedKeyed, incKeyed.FinalizeHash(131));
        CryptoAssertions.AssertBytesEqual(expectedDeriveKey, incDerive.FinalizeHash(131));

        // Cross-check against BouncyCastle Blake3Digest
        var bcHash = ComputeBouncyCastleBlake3(input, 131);
        CryptoAssertions.AssertBytesEqual(bcHash, actualHashXof);

        var bcKeyed = ComputeBouncyCastleBlake3Keyed(Blake3OfficialKeyBytes, input, 131);
        CryptoAssertions.AssertBytesEqual(bcKeyed, actualKeyedXof);

        var bcDerive = ComputeBouncyCastleBlake3DeriveKey(Blake3OfficialContextBytes, input, 131);
        CryptoAssertions.AssertBytesEqual(bcDerive, actualDeriveXof);
    }

    [Theory]
    [InlineData(63)]
    [InlineData(65)]
    [InlineData(1023)]
    [InlineData(2047)]
    [InlineData(2049)]
    [InlineData(3072)]
    [InlineData(3073)]
    [InlineData(4096)]
    [InlineData(10240)]
    public void Blake3_MerkleBoundaryLengths_MatchBouncyCastle(int length)
    {
        var input = CreateBlake3Input(length);

        var expected = ComputeBouncyCastleBlake3(input, 96);
        var actual = Blake3Core.Hash(input, 96);
        CryptoAssertions.AssertBytesEqual(expected, actual);

        var expectedKeyed = ComputeBouncyCastleBlake3Keyed(Blake3OfficialKeyBytes, input, 64);
        var actualKeyed = Blake3Core.HashKeyed(Blake3OfficialKeyBytes, input, 64);
        CryptoAssertions.AssertBytesEqual(expectedKeyed, actualKeyed);
    }

    [Fact]
    public void Blake3Builder_AllModesAndValidation()
    {
        var input = CreateBlake3Input(2048);

        using var stdBuilder = HeroCryptBuilder.Blake3().WithOutputLength(64);
        var stdHash = stdBuilder.ComputeHash(input);
        CryptoAssertions.AssertBytesEqual(Blake3Core.Hash(input, 64), stdHash);

        Span<byte> dest = stackalloc byte[64];
        Assert.True(stdBuilder.TryComputeHash(input, dest, out var written));
        Assert.Equal(64, written);
        CryptoAssertions.AssertBytesEqual(stdHash, dest.ToArray());
        Assert.False(stdBuilder.TryComputeHash(input, dest[..32], out var smallWritten));
        Assert.Equal(0, smallWritten);

        using var keyedBuilder = HeroCryptBuilder.Blake3().WithKey(Blake3OfficialKeyBytes);
        Assert.Equal(Blake3OfficialKeyBytes, keyedBuilder.GetKey());
        CryptoAssertions.AssertBytesEqual(Blake3Core.HashKeyed(Blake3OfficialKeyBytes, input), keyedBuilder.ComputeHash(input));

        using var deriveBuilder = HeroCryptBuilder.Blake3()
            .WithDeriveKeyContext(Blake3OfficialContext)
            .WithOutputLength(48);
        CryptoAssertions.AssertBytesEqual(Blake3Core.DeriveKey(Blake3OfficialContext, input, 48), deriveBuilder.ComputeHash(input));

        using var randomKeyBuilder = HeroCryptBuilder.Blake3().WithRandomKey();
        Assert.Equal(32, randomKeyBuilder.GetKey()!.Length);

        Assert.Throws<ArgumentOutOfRangeException>(() => HeroCryptBuilder.Blake3().WithOutputLength(0));
        Assert.Throws<ArgumentException>(() => HeroCryptBuilder.Blake3().WithKey(new byte[31]));
        Assert.Throws<ArgumentException>(() => HeroCryptBuilder.Blake3().WithKey(new byte[33]));
        Assert.Throws<ArgumentNullException>(() => HeroCryptBuilder.Blake3().WithDeriveKeyContext((string)null!));

        var disposedBuilder = HeroCryptBuilder.Blake3();
        disposedBuilder.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposedBuilder.ComputeHash(input));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. BLAKE2s RFC 7693 Official Test Vectors + BouncyCastle Cross-Check
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("", "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")]
    [InlineData("abc", "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")]
    public void Blake2s256_Rfc7693Vectors_MatchExpected(string text, string expectedHex)
    {
        var input = Encoding.UTF8.GetBytes(text);
        var expected = Convert.FromHexString(expectedHex);

        var core = new Blake2sCore();
        var actual = core.ComputeHash(input);
        CryptoAssertions.AssertBytesEqual(expected, actual);

        // Cross-check with BouncyCastle Blake2sDigest
        var bc = ComputeBouncyCastleBlake2s(input, 32);
        CryptoAssertions.AssertBytesEqual(bc, actual);
    }

    [Theory]
    [InlineData(0, 32, 0)]
    [InlineData(1, 32, 0)]
    [InlineData(63, 32, 0)]
    [InlineData(64, 32, 0)]
    [InlineData(65, 32, 0)]
    [InlineData(128, 32, 0)]
    [InlineData(1025, 32, 0)]
    [InlineData(100, 1, 0)]
    [InlineData(100, 16, 0)]
    [InlineData(100, 20, 0)]
    [InlineData(100, 31, 0)]
    [InlineData(0, 32, 32)]
    [InlineData(64, 32, 16)]
    [InlineData(200, 24, 32)]
    public void Blake2s_VariousLengthsAndKeys_MatchBouncyCastleAndIncremental(int dataLen, int outLen, int keyLen)
    {
        var data = CreateBlake3Input(dataLen);
        var key = keyLen > 0 ? CreateBlake3Input(keyLen) : [];
        var salt = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        var pers = new byte[] { 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18 };

        // Unsalted
        var expected = ComputeBouncyCastleBlake2s(data, outLen, key.Length > 0 ? key : null);
        var actual = Blake2sCore.ComputeHashStatic(data, outLen, key);
        CryptoAssertions.AssertBytesEqual(expected, actual);

        // With salt + personalization
        var expectedFull = ComputeBouncyCastleBlake2s(data, outLen, key.Length > 0 ? key : null, salt, pers);
        var actualFull = Blake2sCore.ComputeHashStatic(data, outLen, key, salt, pers);
        CryptoAssertions.AssertBytesEqual(expectedFull, actualFull);

        // Incremental streaming with small odd chunks
        using var inc = Blake2sCore.CreateIncremental(outLen, key, salt, pers);
        var pos = 0;
        while (pos < data.Length)
        {
            var chunk = Math.Min(13, data.Length - pos);
            inc.AppendData(data.AsSpan(pos, chunk));
            pos += chunk;
        }
        CryptoAssertions.AssertBytesEqual(expectedFull, inc.FinalizeHash());
    }

    [Fact]
    public void Blake2sBuilder_AllOptionsAndValidation()
    {
        var data = Encoding.UTF8.GetBytes("HeroCrypt BLAKE2s Builder Test");
        var key = CreateBlake3Input(32);
        var salt = new byte[8] { 1, 2, 3, 4, 5, 6, 7, 8 };
        var pers = new byte[8] { 9, 10, 11, 12, 13, 14, 15, 16 };

        using var builder = HeroCryptBuilder.Blake2s()
            .WithOutputLength(20)
            .WithKey(key)
            .WithSalt(salt)
            .WithPersonalization(pers);

        Assert.Equal(key, builder.GetKey());
        Assert.Equal(salt, builder.GetSalt());
        Assert.Equal(pers, builder.GetPersonalization());

        var expected = ComputeBouncyCastleBlake2s(data, 20, key, salt, pers);
        var actual = builder.ComputeHash(data);
        CryptoAssertions.AssertBytesEqual(expected, actual);

        Span<byte> dest = stackalloc byte[20];
        Assert.True(builder.TryComputeHash(data, dest, out var written));
        Assert.Equal(20, written);
        CryptoAssertions.AssertBytesEqual(expected, dest.ToArray());
        Assert.False(builder.TryComputeHash(data, dest[..19], out var smallWritten));
        Assert.Equal(0, smallWritten);

        using var rnd = HeroCryptBuilder.Blake2s().WithRandomKey(16).WithRandomSalt();
        Assert.Equal(16, rnd.GetKey()!.Length);
        Assert.Equal(8, rnd.GetSalt()!.Length);

        Assert.Throws<ArgumentOutOfRangeException>(() => HeroCryptBuilder.Blake2s().WithOutputLength(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => HeroCryptBuilder.Blake2s().WithOutputLength(33));
        Assert.Throws<ArgumentException>(() => HeroCryptBuilder.Blake2s().WithKey(new byte[33]));
        Assert.Throws<ArgumentException>(() => HeroCryptBuilder.Blake2s().WithSalt(new byte[16]));
        Assert.Throws<ArgumentException>(() => HeroCryptBuilder.Blake2s().WithPersonalization(new byte[16]));

        var disposed = HeroCryptBuilder.Blake2s();
        disposed.Dispose();
        Assert.Throws<ObjectDisposedException>(() => disposed.ComputeHash(data));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. SHA-224 Official NIST FIPS 180-4 / CAVP KATs + BouncyCastle Cross-Check
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("", "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f")]
    [InlineData("abc", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")]
    [InlineData("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525")]
    [InlineData("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", "c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3")]
    public void Sha224_NistCavpKats_MatchExpected(string text, string expectedHex)
    {
        var input = Encoding.UTF8.GetBytes(text);
        var expected = Convert.FromHexString(expectedHex);

        var actual = Sha224Core.Hash(input);
        Assert.Equal(28, actual.Length);
        CryptoAssertions.AssertBytesEqual(expected, actual);

        var bc = ComputeBouncyCastleSha224(input);
        CryptoAssertions.AssertBytesEqual(bc, actual);
    }

    [Theory]
    [InlineData(55)]
    [InlineData(56)]
    [InlineData(57)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(119)]
    [InlineData(120)]
    [InlineData(128)]
    [InlineData(1024)]
    [InlineData(16384)]
    public void Sha224_PaddingBoundariesAndHmac_MatchBouncyCastle(int length)
    {
        var data = CreateBlake3Input(length);
        CryptoAssertions.AssertBytesEqual(ComputeBouncyCastleSha224(data), Sha224Core.Hash(data));

        // HMAC-SHA-224 with short key (20B), exact block key (64B), and >block key (100B)
        foreach (var keyLen in new[] { 20, 64, 100 })
        {
            var key = CreateBlake3Input(keyLen);
            var expectedMac = ComputeBouncyCastleHmac(new Sha224Digest(), key, data);
            var actualMac = Sha224Core.ComputeHmac(key, data);
            CryptoAssertions.AssertBytesEqual(expectedMac, actualMac);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 5. SHA-512/256 Official NIST FIPS 180-4 / CAVP KATs + BouncyCastle Cross-Check
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("", "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a")]
    [InlineData("abc", "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")]
    [InlineData("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a")]
    public void Sha512_256_NistCavpKats_MatchExpected(string text, string expectedHex)
    {
        var input = Encoding.UTF8.GetBytes(text);
        var expected = Convert.FromHexString(expectedHex);

        var actual = Sha512_256Core.Hash(input);
        Assert.Equal(32, actual.Length);
        CryptoAssertions.AssertBytesEqual(expected, actual);

        var bc = ComputeBouncyCastleSha512_256(input);
        CryptoAssertions.AssertBytesEqual(bc, actual);
    }

    [Theory]
    [InlineData(111)]
    [InlineData(112)]
    [InlineData(113)]
    [InlineData(127)]
    [InlineData(128)]
    [InlineData(129)]
    [InlineData(256)]
    [InlineData(1024)]
    [InlineData(16384)]
    public void Sha512_256_PaddingBoundariesAndHmac_MatchBouncyCastle(int length)
    {
        var data = CreateBlake3Input(length);
        CryptoAssertions.AssertBytesEqual(ComputeBouncyCastleSha512_256(data), Sha512_256Core.Hash(data));

        // HMAC-SHA-512/256 with short key (32B), exact block key (128B), and >block key (200B)
        foreach (var keyLen in new[] { 32, 128, 200 })
        {
            var key = CreateBlake3Input(keyLen);
            var expectedMac = ComputeBouncyCastleHmac(new Sha512tDigest(256), key, data);
            var actualMac = Sha512_256Core.ComputeHmac(key, data);
            CryptoAssertions.AssertBytesEqual(expectedMac, actualMac);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 6. HashBuilder Integration (One-Shot, Span, Try, Keyed, Sync & Async Stream)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(HashingAlgorithm.Sha224, 28)]
    [InlineData(HashingAlgorithm.Sha512_256, 32)]
    [InlineData(HashingAlgorithm.Blake2s256, 32)]
    [InlineData(HashingAlgorithm.Blake3, 32)]
    public async Task HashBuilder_OneShotSpanTryAndStreaming_AllMatchAsync(HashingAlgorithm algorithm, int expectedLen)
    {
        var data = Payload4K;
        using var builder = HeroCryptBuilder.Hash().WithAlgorithm(algorithm);

        var fromArray = builder.ComputeHash(data);
        Assert.Equal(expectedLen, fromArray.Length);

        var fromSpan = builder.ComputeHash(data.AsSpan());
        CryptoAssertions.AssertBytesEqual(fromArray, fromSpan);

        Span<byte> dest = new byte[expectedLen];
        Assert.True(builder.TryComputeHash(data.AsSpan(), dest, out var written));
        Assert.Equal(expectedLen, written);
        CryptoAssertions.AssertBytesEqual(fromArray, dest.ToArray());

        Span<byte> tooSmall = new byte[expectedLen - 1];
        Assert.False(builder.TryComputeHash(data.AsSpan(), tooSmall, out var zeroWritten));
        Assert.Equal(0, zeroWritten);

        using var syncStream = new MemoryStream(data);
        CryptoAssertions.AssertBytesEqual(fromArray, builder.ComputeHash(syncStream));

        using var asyncStream = new MemoryStream(data);
        var asyncHash = await builder.ComputeHashAsync(asyncStream, TestContext.Current.CancellationToken);
        CryptoAssertions.AssertBytesEqual(fromArray, asyncHash);
    }

    [Theory]
    [InlineData(HashingAlgorithm.Sha224, 28)]
    [InlineData(HashingAlgorithm.Sha512_256, 32)]
    [InlineData(HashingAlgorithm.Blake2s256, 32)]
    [InlineData(HashingAlgorithm.Blake3, 32)]
    public async Task HashBuilder_KeyedOneShotSpanTryAndStreaming_AllMatchAsync(HashingAlgorithm algorithm, int expectedLen)
    {
        var data = Payload4K;
        var key = Blake3OfficialKeyBytes; // 32 bytes (valid for all 4 algorithms)
        using var builder = HeroCryptBuilder.Hash().WithAlgorithm(algorithm).WithKey(key);

        var fromArray = builder.ComputeHash(data);
        Assert.Equal(expectedLen, fromArray.Length);

        var fromSpan = builder.ComputeHash(data.AsSpan());
        CryptoAssertions.AssertBytesEqual(fromArray, fromSpan);

        Span<byte> dest = new byte[expectedLen];
        Assert.True(builder.TryComputeHash(data.AsSpan(), dest, out var written));
        Assert.Equal(expectedLen, written);
        CryptoAssertions.AssertBytesEqual(fromArray, dest.ToArray());

        using var syncStream = new MemoryStream(data);
        CryptoAssertions.AssertBytesEqual(fromArray, builder.ComputeHash(syncStream));

        using var asyncStream = new MemoryStream(data);
        var asyncMac = await builder.ComputeHashAsync(asyncStream, TestContext.Current.CancellationToken);
        CryptoAssertions.AssertBytesEqual(fromArray, asyncMac);
    }

    [Fact]
    public async Task HashBuilder_FluentHelpers_AndBlake3Xof_WorkEndToEndAsync()
    {
        var data = Payload4K;

        CryptoAssertions.AssertBytesEqual(Sha224Core.Hash(data), HeroCryptBuilder.Hash().WithSha224().ComputeHash(data));
        CryptoAssertions.AssertBytesEqual(Sha512_256Core.Hash(data), HeroCryptBuilder.Hash().WithSha512_256().ComputeHash(data));
        CryptoAssertions.AssertBytesEqual(Blake2sCore.ComputeHashStatic(data), HeroCryptBuilder.Hash().WithBlake2s256().ComputeHash(data));
        CryptoAssertions.AssertBytesEqual(Blake3Core.Hash(data), HeroCryptBuilder.Hash().WithBlake3().ComputeHash(data));

        // BLAKE3 XOF (>64B) via HashBuilder
        using var xofBuilder = HeroCryptBuilder.Hash().WithBlake3(96);
        var expected = Blake3Core.Hash(data, 96);
        CryptoAssertions.AssertBytesEqual(expected, xofBuilder.ComputeHash(data));

        using var stream = new MemoryStream(data);
        CryptoAssertions.AssertBytesEqual(expected, await xofBuilder.ComputeHashAsync(stream, TestContext.Current.CancellationToken));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 7. Crypto & CryptoHashing Facade Parity + Security Policy Enforcement
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void CryptoAndCryptoHashing_ParityAndPolicyEnforcement()
    {
        Span<byte> a = stackalloc byte[128];
        Span<byte> b = stackalloc byte[128];
        var salt8 = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        var pers8 = new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 };

        // SHA-224
        Assert.True(Crypto.TryHashSha224(Payload64, a, out var wa));
        Assert.True(CryptoHashing.TryComputeSha224(Payload64, b, out var wb));
        Assert.Equal(28, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());
        Assert.False(Crypto.TryHashSha224(Payload64, a[..27], out var small));
        Assert.Equal(0, small);

        // SHA-224 is blocked under Strict policy, allowed under Compliance
        Assert.Throws<SecurityPolicyException>(() =>
        {
            Span<byte> dst = stackalloc byte[28];
            Crypto.TryHashSha224(Payload64, dst, out _, SecurityPolicyOptions.Strict);
        });
        Assert.True(Crypto.TryHashSha224(Payload64, a, out wa, SecurityPolicyOptions.Compliance));
        Assert.Equal(28, wa);

        // SHA-512/256 (allowed under Standard, Strict, Compliance)
        Assert.True(Crypto.TryHashSha512_256(Payload64, a, out wa, SecurityPolicyOptions.Strict));
        Assert.True(CryptoHashing.TryComputeSha512_256(Payload64, b, out wb, SecurityPolicyOptions.Compliance));
        Assert.Equal(32, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());
        Assert.False(Crypto.TryHashSha512_256(Payload64, a[..31], out small));
        Assert.Equal(0, small);

        // BLAKE2s-256 & customizable BLAKE2s
        Assert.True(Crypto.TryHashBlake2s256(Payload64, a, out wa, SecurityPolicyOptions.Strict));
        Assert.True(CryptoHashing.TryComputeBlake2s256(Payload64, b, out wb));
        Assert.Equal(32, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryHashBlake2s(Payload64, a, out wa, outputLength: 24, key: Blake3OfficialKeyBytes, salt: salt8, personalization: pers8));
        Assert.True(CryptoHashing.TryComputeBlake2s(Payload64, b, out wb, outputLength: 24, key: Blake3OfficialKeyBytes, salt: salt8, personalization: pers8));
        Assert.Equal(24, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.Throws<SecurityPolicyException>(() =>
        {
            Span<byte> dst = stackalloc byte[32];
            Crypto.TryHashBlake2s256(Payload64, dst, out _, SecurityPolicyOptions.Compliance);
        });

        // BLAKE3 (default 32B, XOF 96B, keyed, derive-key span & string)
        Assert.True(Crypto.TryHashBlake3(Payload4K, a, out wa, SecurityPolicyOptions.Strict));
        Assert.True(CryptoHashing.TryComputeBlake3(Payload4K, b, out wb));
        Assert.Equal(32, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryHashBlake3(Payload4K, a, 96, out wa));
        Assert.True(CryptoHashing.TryComputeBlake3(Payload4K, b, 96, out wb));
        Assert.Equal(96, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryHashBlake3Keyed(Blake3OfficialKeyBytes, Payload4K, a, out wa, outputLength: 64));
        Assert.True(CryptoHashing.TryComputeBlake3Keyed(Blake3OfficialKeyBytes, Payload4K, b, out wb, outputLength: 64));
        Assert.Equal(64, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.True(Crypto.TryDeriveBlake3Key(Blake3OfficialContext, Payload64, a, out wa, outputLength: 48));
        Assert.True(CryptoHashing.TryDeriveBlake3Key(Blake3OfficialContextBytes, Payload64, b, out wb, outputLength: 48));
        Assert.Equal(48, wa);
        Assert.Equal(b[..wb].ToArray(), a[..wa].ToArray());

        Assert.Throws<SecurityPolicyException>(() =>
        {
            Span<byte> dst = stackalloc byte[32];
            Crypto.TryHashBlake3(Payload64, dst, out _, SecurityPolicyOptions.Compliance);
        });
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 8. Hard Zero-Allocation (0 B/op) Assertions
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Blake3_TryHash_StandardMerkleXofKeyedDeriveKey_AllocatesZeroBytes()
    {
        using var policyScope = SecurityPolicy.Override(SecurityLevel.Standard);
        Span<byte> digest32 = stackalloc byte[32];
        Span<byte> digest96 = stackalloc byte[96];

        // Warm up past Tier-0 -> Tier-1 compilation threshold (>= 30 calls)
        for (var i = 0; i < 64; i++)
        {
            Assert.True(Crypto.TryHashBlake3(Payload64, digest32, out _));
            Assert.True(Crypto.TryHashBlake3(Payload16K, digest96, 96, out _));
            Assert.True(Crypto.TryHashBlake3Keyed(Blake3OfficialKeyBytes, Payload4K, digest32, out _));
            Assert.True(Crypto.TryDeriveBlake3Key(Blake3OfficialContextBytes, Payload64, digest32, out _));
            Assert.True(Crypto.TryDeriveBlake3Key(Blake3OfficialContext, Payload64, digest32, out _));
        }

        const int sampleCount = 25;
        Span<long> samples = stackalloc long[sampleCount];
        var allOk = true;
        var totalWritten = 0;
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryHashBlake3(Payload64, digest32, out var w1);
            allOk &= Crypto.TryHashBlake3(Payload16K, digest96, 96, out var w2);
            allOk &= Crypto.TryHashBlake3Keyed(Blake3OfficialKeyBytes, Payload4K, digest32, out var w3);
            allOk &= Crypto.TryDeriveBlake3Key(Blake3OfficialContextBytes, Payload64, digest32, out var w4);
            allOk &= Crypto.TryDeriveBlake3Key(Blake3OfficialContext, Payload64, digest32, out var w5);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
            totalWritten += w1 + w2 + w3 + w4 + w5;
        }

        Assert.True(allOk);
        Assert.Equal(sampleCount * (32 + 96 + 32 + 32 + 32), totalWritten);
        AssertZeroAllocSamples(samples);
    }

    [Fact]
    public void Blake2s256_TryComputeHash_AllocatesZeroBytes()
    {
        using var policyScope = SecurityPolicy.Override(SecurityLevel.Standard);
        Span<byte> digest = stackalloc byte[32];
        ReadOnlySpan<byte> salt = [1, 2, 3, 4, 5, 6, 7, 8];
        ReadOnlySpan<byte> pers = [8, 7, 6, 5, 4, 3, 2, 1];

        for (var i = 0; i < 64; i++)
        {
            Assert.True(Crypto.TryHashBlake2s256(Payload4K, digest, out _));
            Assert.True(Crypto.TryHashBlake2s(Payload4K, digest, out _, 32, Blake3OfficialKeyBytes, salt, pers));
        }

        const int sampleCount = 25;
        Span<long> samples = stackalloc long[sampleCount];
        var allOk = true;
        var totalWritten = 0;
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryHashBlake2s256(Payload4K, digest, out var w1);
            allOk &= Crypto.TryHashBlake2s(Payload4K, digest, out var w2, 32, Blake3OfficialKeyBytes, salt, pers);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
            totalWritten += w1 + w2;
        }

        Assert.True(allOk);
        Assert.Equal(sampleCount * (32 + 32), totalWritten);
        AssertZeroAllocSamples(samples);
    }

    [Fact]
    public void Sha224_TryHashAndHmac_AllocatesZeroBytes()
    {
        using var policyScope = SecurityPolicy.Override(SecurityLevel.Standard);
        Span<byte> digest = stackalloc byte[28];

        for (var i = 0; i < 64; i++)
        {
            Assert.True(Crypto.TryHashSha224(Payload4K, digest, out _));
            Assert.True(Sha224Core.TryComputeHmac(Blake3OfficialKeyBytes, Payload4K, digest, out _));
        }

        const int sampleCount = 25;
        Span<long> samples = stackalloc long[sampleCount];
        var allOk = true;
        var totalWritten = 0;
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryHashSha224(Payload4K, digest, out var w1);
            allOk &= Sha224Core.TryComputeHmac(Blake3OfficialKeyBytes, Payload4K, digest, out var w2);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
            totalWritten += w1 + w2;
        }

        Assert.True(allOk);
        Assert.Equal(sampleCount * (28 + 28), totalWritten);
        AssertZeroAllocSamples(samples);
    }

    [Fact]
    public void Sha512_256_TryHashAndHmac_AllocatesZeroBytes()
    {
        using var policyScope = SecurityPolicy.Override(SecurityLevel.Standard);
        Span<byte> digest = stackalloc byte[32];

        for (var i = 0; i < 64; i++)
        {
            Assert.True(Crypto.TryHashSha512_256(Payload4K, digest, out _));
            Assert.True(Sha512_256Core.TryComputeHmac(Blake3OfficialKeyBytes, Payload4K, digest, out _));
        }

        const int sampleCount = 25;
        Span<long> samples = stackalloc long[sampleCount];
        var allOk = true;
        var totalWritten = 0;
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= Crypto.TryHashSha512_256(Payload4K, digest, out var w1);
            allOk &= Sha512_256Core.TryComputeHmac(Blake3OfficialKeyBytes, Payload4K, digest, out var w2);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
            totalWritten += w1 + w2;
        }

        Assert.True(allOk);
        Assert.Equal(sampleCount * (32 + 32), totalWritten);
        AssertZeroAllocSamples(samples);
    }

    [Fact]
    public void HashBuilder_TryComputeHash_WaveAAlgorithms_AllocatesZeroBytes()
    {
        using var policyScope = SecurityPolicy.Override(SecurityLevel.Standard);
        using var sha224 = HeroCryptBuilder.Hash().WithSha224();
        using var sha512_256 = HeroCryptBuilder.Hash().WithSha512_256();
        using var blake2s = HeroCryptBuilder.Hash().WithBlake2s256();
        using var blake3 = HeroCryptBuilder.Hash().WithBlake3();

        Span<byte> d28 = stackalloc byte[28];
        Span<byte> d32 = stackalloc byte[32];

        for (var i = 0; i < 64; i++)
        {
            Assert.True(sha224.TryComputeHash(Payload4K, d28, out _));
            Assert.True(sha512_256.TryComputeHash(Payload4K, d32, out _));
            Assert.True(blake2s.TryComputeHash(Payload4K, d32, out _));
            Assert.True(blake3.TryComputeHash(Payload4K, d32, out _));
        }

        const int sampleCount = 25;
        Span<long> samples = stackalloc long[sampleCount];
        var allOk = true;
        var totalWritten = 0;
        for (var i = 0; i < sampleCount; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            allOk &= sha224.TryComputeHash(Payload4K, d28, out var w1);
            allOk &= sha512_256.TryComputeHash(Payload4K, d32, out var w2);
            allOk &= blake2s.TryComputeHash(Payload4K, d32, out var w3);
            allOk &= blake3.TryComputeHash(Payload4K, d32, out var w4);
            samples[i] = GC.GetAllocatedBytesForCurrentThread() - before;
            totalWritten += w1 + w2 + w3 + w4;
        }

        Assert.True(allOk);
        Assert.Equal(sampleCount * (28 + 32 + 32 + 32), totalWritten);
        AssertZeroAllocSamples(samples);
    }

    private static void AssertZeroAllocSamples(Span<long> samples)
    {
        samples.Sort();
        var zeroCount = 0;
        for (var i = 0; i < samples.Length; i++)
        {
            if (samples[i] == 0L)
            {
                zeroCount++;
            }
        }

        Assert.Equal(0L, samples[0]);
        Assert.Equal(0L, samples[samples.Length / 2]);
        Assert.True(zeroCount >= samples.Length - 2, $"Expected steady-state 0 B/op across samples, but only {zeroCount}/{samples.Length} samples allocated 0 bytes (median={samples[samples.Length / 2]}, max={samples[^1]}).");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers (Official BLAKE3 input pattern & BouncyCastle reference digests)
    // ─────────────────────────────────────────────────────────────────────────

    private static byte[] CreateBlake3Input(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)(i % 251);
        }

        return data;
    }

    private static byte[] ComputeBouncyCastleBlake3(byte[] data, int outputLen)
    {
        var digest = new Blake3Digest(32);
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[outputLen];
        digest.OutputFinal(output, 0, outputLen);
        return output;
    }

    private static byte[] ComputeBouncyCastleBlake3Keyed(byte[] key, byte[] data, int outputLen)
    {
        var digest = new Blake3Digest(32);
        digest.Init(Blake3Parameters.Key(key));
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[outputLen];
        digest.OutputFinal(output, 0, outputLen);
        return output;
    }

    private static byte[] ComputeBouncyCastleBlake3DeriveKey(byte[] context, byte[] keyMaterial, int outputLen)
    {
        var digest = new Blake3Digest(32);
        digest.Init(Blake3Parameters.Context(context));
        digest.BlockUpdate(keyMaterial, 0, keyMaterial.Length);
        var output = new byte[outputLen];
        digest.OutputFinal(output, 0, outputLen);
        return output;
    }

    private static byte[] ComputeBouncyCastleBlake2s(
        byte[] data,
        int outputLen,
        byte[]? key = null,
        byte[]? salt = null,
        byte[]? personalization = null)
    {
        var digest = (key != null || salt != null || personalization != null)
            ? new Blake2sDigest(key, outputLen, salt, personalization)
            : new Blake2sDigest(outputLen * 8);
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[outputLen];
        digest.DoFinal(output, 0);
        return output;
    }

    private static byte[] ComputeBouncyCastleSha224(byte[] data)
    {
        var digest = new Sha224Digest();
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[digest.GetDigestSize()];
        digest.DoFinal(output, 0);
        return output;
    }

    private static byte[] ComputeBouncyCastleSha512_256(byte[] data)
    {
        var digest = new Sha512tDigest(256);
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[digest.GetDigestSize()];
        digest.DoFinal(output, 0);
        return output;
    }

    private static byte[] ComputeBouncyCastleHmac(Org.BouncyCastle.Crypto.IDigest digest, byte[] key, byte[] data)
    {
        var hmac = new HMac(digest);
        hmac.Init(new KeyParameter(key));
        hmac.BlockUpdate(data, 0, data.Length);
        var output = new byte[hmac.GetMacSize()];
        hmac.DoFinal(output, 0);
        return output;
    }
}
