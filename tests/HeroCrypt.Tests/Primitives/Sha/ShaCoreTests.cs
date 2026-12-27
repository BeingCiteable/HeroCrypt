using System.Text;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.Sha;

/// <summary>
/// Comprehensive tests for <see cref="ShaCore"/>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class ShaCoreTests
{
    private static readonly byte[] Abc = Encoding.ASCII.GetBytes("abc");

    [Fact]
    public void Sha2_MatchesNistFips1804Vectors()
    {
        var core = new ShaCore(SecurityPolicyOptions.Default);

        // FIPS 180-4 "abc" vectors
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            core.ComputeHashSha256(Abc));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
            core.ComputeHashSha384(Abc));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
            core.ComputeHashSha512(Abc));
    }

    [Fact]
    public void LegacyHashes_MatchVectorsUnderTestingPolicyAndFailUnderDefault()
    {
        var defaultCore = new ShaCore(SecurityPolicyOptions.Default);
        Assert.Throws<SecurityPolicyException>(() => defaultCore.ComputeHashMd5(Abc));
        Assert.Throws<SecurityPolicyException>(() => defaultCore.ComputeHashSha1(Abc));

        var legacyCore = new ShaCore(SecurityPolicyOptions.Testing);
        // RFC 1321 "abc"
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("900150983cd24fb0d6963f7d28e17f72"),
            legacyCore.ComputeHashMd5(Abc));
        // FIPS 180-4 SHA-1 "abc"
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("a9993e364706816aba3e25717850c26c9cd0d89d"),
            legacyCore.ComputeHashSha1(Abc));
    }

    [Fact]
    public void Hmac_MatchesRfc4231TestCase1()
    {
        // RFC 4231 Test Case 1
        var key = Enumerable.Repeat((byte)0x0b, 20).ToArray();
        var data = Encoding.ASCII.GetBytes("Hi There");
        var core = new ShaCore(SecurityPolicyOptions.Default);

        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            core.ComputeHashHmacSha256(data, key));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"),
            core.ComputeHashHmacSha384(data, key));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"),
            core.ComputeHashHmacSha512(data, key));

        Assert.Throws<SecurityPolicyException>(() => core.ComputeHashHmacMd5(data, key));
        Assert.Throws<SecurityPolicyException>(() => core.ComputeHashHmacSha1(data, key));

        var legacyCore = new ShaCore(SecurityPolicyOptions.Testing);
        Assert.Equal(ShaCore.Md5HashSize, legacyCore.ComputeHashHmacMd5(data, key).Length);
        Assert.Equal(ShaCore.Sha1HashSize, legacyCore.ComputeHashHmacSha1(data, key).Length);
    }

    [Fact]
    public void Sha3_MatchesNistFips202Vectors()
    {
        var core = new ShaCore(SecurityPolicyOptions.Default);

        // FIPS 202 "abc" vectors
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
            core.ComputeHashSha3_256(Abc));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"),
            core.ComputeHashSha3_384(Abc));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
            core.ComputeHashSha3_512(Abc));
    }

    [Fact]
    public void Shake_MatchesFips202AndRejectsNonPositiveLength()
    {
        var core = new ShaCore(SecurityPolicyOptions.Default);

        // FIPS 202 SHAKE128("abc", 32) and SHAKE256("abc", 64)
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"),
            core.ComputeHashShake128(Abc, 32));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"),
            core.ComputeHashShake256(Abc, 64));

        Assert.Throws<ArgumentException>(() => core.ComputeHashShake128(Abc, 0));
        Assert.Throws<ArgumentException>(() => core.ComputeHashShake256(Abc, -1));
    }
}
