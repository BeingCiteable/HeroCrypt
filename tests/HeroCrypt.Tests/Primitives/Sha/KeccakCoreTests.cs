using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Tests.Infrastructure;
using Org.BouncyCastle.Crypto.Digests;

namespace HeroCrypt.Tests.Primitives.Sha;

/// <summary>
/// Comprehensive cross-verification tests for pure-managed <see cref="KeccakCore"/>
/// against NIST FIPS 202 vectors, BouncyCastle, and native .NET SHA-3/SHAKE implementations.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class KeccakCoreTests
{
    private static readonly int[] TestInputLengths = [0, 1, 2, 3, 31, 32, 71, 72, 73, 103, 104, 105, 135, 136, 137, 167, 168, 169, 255, 512, 1024, 4097];

    [Fact]
    public void Sha3_EmptyAndAbc_MatchNistFips202Vectors()
    {
        var empty = Array.Empty<byte>();
        var abc = Encoding.ASCII.GetBytes("abc");

        // NIST FIPS 202 empty string vectors
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
            KeccakCore.Sha3_256(empty));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"),
            KeccakCore.Sha3_384(empty));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
            KeccakCore.Sha3_512(empty));

        // NIST FIPS 202 "abc" vectors
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
            KeccakCore.Sha3_256(abc));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"),
            KeccakCore.Sha3_384(abc));
        CryptoAssertions.AssertBytesEqual(
            Convert.FromHexString("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
            KeccakCore.Sha3_512(abc));
    }

    [Fact]
    public void Sha3_AllBoundaryLengths_MatchBouncyCastleAndNative()
    {
        foreach (var len in TestInputLengths)
        {
            var data = DeterministicBytes(len, 0x33);

            var actual256 = KeccakCore.Sha3_256(data);
            var actual384 = KeccakCore.Sha3_384(data);
            var actual512 = KeccakCore.Sha3_512(data);

            Assert.Equal(BcSha3(256, data), actual256);
            Assert.Equal(BcSha3(384, data), actual384);
            Assert.Equal(BcSha3(512, data), actual512);

#if NET8_0_OR_GREATER
            if (SHA3_256.IsSupported)
            {
                Assert.Equal(SHA3_256.HashData(data), actual256);
            }

            if (SHA3_384.IsSupported)
            {
                Assert.Equal(SHA3_384.HashData(data), actual384);
            }

            if (SHA3_512.IsSupported)
            {
                Assert.Equal(SHA3_512.HashData(data), actual512);
            }
#endif
        }
    }

    [Fact]
    public void Shake128And256_AllBoundaryLengthsAndOutputSizes_MatchBouncyCastleAndNative()
    {
        int[] outputSizes = [1, 16, 32, 64, 135, 136, 137, 167, 168, 169, 513];

        foreach (var inLen in TestInputLengths)
        {
            var data = DeterministicBytes(inLen, 0x5A);
            foreach (var outLen in outputSizes)
            {
                var actual128 = KeccakCore.Shake128(data, outLen);
                var actual256 = KeccakCore.Shake256(data, outLen);

                Assert.Equal(BcShake(128, data, outLen), actual128);
                Assert.Equal(BcShake(256, data, outLen), actual256);

#if NET9_0_OR_GREATER
                if (Shake128.IsSupported)
                {
                    var native128 = new byte[outLen];
                    Shake128.HashData(data, native128);
                    Assert.Equal(native128, actual128);
                }

                if (Shake256.IsSupported)
                {
                    var native256 = new byte[outLen];
                    Shake256.HashData(data, native256);
                    Assert.Equal(native256, actual256);
                }
#endif
            }
        }
    }

    [Fact]
    public void IncrementalSponge_ChunkedAbsorbAndChunkedSqueeze_MatchesOneShotAndBouncyCastle()
    {
        var data = DeterministicBytes(1000, 0xA5);
        int[] absorbChunks = [0, 1, 7, 13, 64, 135, 136, 137, 200, 307];
        int[] squeezeChunks = [1, 2, 3, 5, 17, 64, 135, 136, 168, 250];
        var totalSqueeze = squeezeChunks.Sum();

        // SHAKE128 incremental
        var out128 = new byte[totalSqueeze];
        using (var sponge128 = KeccakCore.CreateShake128())
        {
            var inPos = 0;
            foreach (var chunk in absorbChunks)
            {
                if (chunk == 1)
                {
                    sponge128.AbsorbByte(data[inPos++]);
                }
                else
                {
                    sponge128.Absorb(data.AsSpan(inPos, chunk));
                    inPos += chunk;
                }
            }

            Assert.Equal(data.Length, inPos);

            var outPos = 0;
            foreach (var chunk in squeezeChunks)
            {
                sponge128.Squeeze(out128.AsSpan(outPos, chunk));
                outPos += chunk;
            }
        }

        Assert.Equal(BcShake(128, data, totalSqueeze), out128);
        Assert.Equal(KeccakCore.Shake128(data, totalSqueeze), out128);

        // SHAKE256 incremental + Reset reuse
        var out256 = new byte[totalSqueeze];
        using (var sponge256 = KeccakCore.CreateShake256())
        {
            var inPos = 0;
            foreach (var chunk in absorbChunks)
            {
                sponge256.Absorb(data.AsSpan(inPos, chunk));
                inPos += chunk;
            }

            var outPos = 0;
            foreach (var chunk in squeezeChunks)
            {
                sponge256.Squeeze(out256.AsSpan(outPos, chunk));
                outPos += chunk;
            }

            // Absorbing after squeezing must throw
            Assert.Throws<InvalidOperationException>(() => sponge256.Absorb([0x01]));
            Assert.Throws<InvalidOperationException>(() => sponge256.AbsorbByte(0x01));

            // Reset allows clean reuse
            sponge256.Reset();
            sponge256.Absorb(Encoding.ASCII.GetBytes("abc"));
            var reused = new byte[64];
            sponge256.Squeeze(reused);
            Assert.Equal(BcShake(256, Encoding.ASCII.GetBytes("abc"), 64), reused);
        }

        Assert.Equal(BcShake(256, data, totalSqueeze), out256);
    }

    private static byte[] DeterministicBytes(int length, byte seed)
    {
        var result = new byte[length];
        for (var i = 0; i < length; i++)
        {
            result[i] = (byte)((i * 31 + seed) & 0xFF);
        }

        return result;
    }

    private static byte[] BcSha3(int bitLength, byte[] data)
    {
        var digest = new Sha3Digest(bitLength);
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[digest.GetDigestSize()];
        digest.DoFinal(output, 0);
        return output;
    }

    private static byte[] BcShake(int bitLength, byte[] data, int outputLength)
    {
        var digest = new ShakeDigest(bitLength);
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[outputLength];
        digest.OutputFinal(output, 0, outputLength);
        return output;
    }
}
