using System.Diagnostics;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.S2K;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Primitives.S2K;

/// <summary>
/// Hardening and byte-for-byte parity tests for tiled OpenPGP Iterated+Salted S2K derivation.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class S2KIteratedHardeningTests(ITestOutputHelper output)
{
    private static readonly S2KCore Core = new();
    private static readonly S2KCore CoreTesting = new(SecurityPolicyOptions.Testing);
    private static readonly byte[] TestSalt = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];

    [Theory]
    [InlineData(9, 1, 32)]
    [InlineData(9, 5, 32)]
    [InlineData(9, 9, 32)]
    [InlineData(9, 10, 32)]
    [InlineData(9, 25, 32)]
    [InlineData(9, 16380, 32)]
    [InlineData(9, 16381, 32)]
    [InlineData(9, 16384, 32)]
    [InlineData(9, 65536, 32)]
    [InlineData(16, 8, 32)]
    [InlineData(16, 16, 32)]
    [InlineData(16, 32775, 32)]
    [InlineData(17, 50000, 32)]
    [InlineData(16383, 40000, 32)]
    [InlineData(16384, 16384, 32)]
    [InlineData(16384, 40000, 32)]
    [InlineData(16385, 16385, 32)]
    [InlineData(16385, 40000, 32)]
    [InlineData(20000, 50000, 32)]
    public void DeriveIteratedKey_MatchesReferenceLoop_AcrossTilingBoundaries(int combinedLength, long count, int keySize)
    {
        var combined = CreatePattern(combinedLength);

        var actual = Core.DeriveIteratedKey(combined, count, keySize, HashAlgorithmName.SHA256);
        var expected = ReferenceDeriveIteratedKey(combined, count, keySize, HashAlgorithmName.SHA256);

        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("SHA256", 9, 40000, 33)]
    [InlineData("SHA256", 9, 40000, 64)]
    [InlineData("SHA256", 9, 40000, 100)]
    [InlineData("SHA256", 13, 25000, 128)]
    [InlineData("SHA256", 13, 25000, 1024)]
    [InlineData("SHA384", 11, 35000, 96)]
    [InlineData("SHA512", 11, 35000, 128)]
    [InlineData("SHA1", 9, 35000, 64)]
    public void DeriveIteratedKey_MatchesReferenceLoop_WhenKeySizeExceedsHashSize(
        string hashName,
        int combinedLength,
        long count,
        int keySize)
    {
        var hashAlgorithm = new HashAlgorithmName(hashName);
        var combined = CreatePattern(combinedLength);
        var core = hashName == "SHA1" ? CoreTesting : Core;

        var actual = core.DeriveIteratedKey(combined, count, keySize, hashAlgorithm);
        var expected = ReferenceDeriveIteratedKey(combined, count, keySize, hashAlgorithm);

        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(0, 8)]
    [InlineData(0, 1024)]
    [InlineData(1, 5)]
    [InlineData(1, 9)]
    [InlineData(1, 65536)]
    [InlineData(16, 10)]
    [InlineData(16, 24)]
    [InlineData(16, 65536)]
    [InlineData(16376, 40000)]
    [InlineData(16377, 40000)]
    [InlineData(20000, 50000)]
    public void IteratedS2K_MatchesReferenceLoop_AcrossPasswordLengthsAndCounts(int passwordLength, long count)
    {
        var password = CreatePattern(passwordLength);
        var combined = new byte[TestSalt.Length + password.Length];
        TestSalt.CopyTo(combined, 0);
        password.CopyTo(combined, TestSalt.Length);
        var effectiveCount = Math.Max(count, combined.Length);

        var actual = Core.IteratedS2K(password, TestSalt, count, 64, HashAlgorithmName.SHA256);
        var expected = ReferenceDeriveIteratedKey(combined, effectiveCount, 64, HashAlgorithmName.SHA256);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void IteratedS2K_MaxOpenPgpCount0xFF_MatchesReferenceAndAvoidsAmplification()
    {
        byte[] password = [0x61]; // 1-byte password -> 9-byte combined (worst-case amplification)
        var maxCount = Core.DecodeIterationCount(0xFF);
        Assert.Equal(65_011_712L, maxCount);

        var combined = new byte[TestSalt.Length + password.Length];
        TestSalt.CopyTo(combined, 0);
        password.CopyTo(combined, TestSalt.Length);

        var s2k = new S2KParameters
        {
            Type = S2KType.IteratedAndSalted,
            HashAlgorithm = HashingAlgorithm.Sha256,
            Salt = TestSalt,
            EncodedCount = 0xFF
        };

        // Warm up JIT
        _ = Core.IteratedS2K(password, TestSalt, 65536, 32, HashAlgorithmName.SHA256);

        var sw = Stopwatch.StartNew();
        var actual = s2k.DeriveKey(password, 32);
        sw.Stop();

        var expected = ReferenceHashIndependentChunking(combined, maxCount, 32, HashAlgorithmName.SHA256);
        Assert.Equal(expected, actual);

        output.WriteLine($"Max OpenPGP S2K (0xFF = {maxCount:N0} bytes, 9-byte combined): {sw.Elapsed.TotalMilliseconds:F2} ms");
    }

    private static byte[] CreatePattern(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)((i * 31 + 17) & 0xFF);
        }

        return data;
    }

    private static byte[] ReferenceDeriveIteratedKey(byte[] combined, long count, int keySize, HashAlgorithmName hashAlgorithm)
    {
        var result = new byte[keySize];
        var offset = 0;
        var prefixCount = 0;

        while (offset < keySize)
        {
            using var incrementalHash = IncrementalHash.CreateHash(hashAlgorithm);
            if (prefixCount > 0)
            {
                incrementalHash.AppendData(new byte[prefixCount]);
            }

            var remaining = count;
            while (remaining > 0)
            {
                var chunk = (int)Math.Min(remaining, combined.Length);
                incrementalHash.AppendData(combined, 0, chunk);
                remaining -= chunk;
            }

            var hash = incrementalHash.GetHashAndReset();
            var copyLen = Math.Min(hash.Length, keySize - offset);
            hash.AsSpan(0, copyLen).CopyTo(result.AsSpan(offset));
            offset += hash.Length;
            prefixCount++;
        }

        return result;
    }

    private static byte[] ReferenceHashIndependentChunking(byte[] combined, long count, int keySize, HashAlgorithmName hashAlgorithm)
    {
        // Build an independent chunk of 1000 copies of combined (different tile size than S2KCore)
        const int repeats = 1000;
        var chunk = new byte[combined.Length * repeats];
        for (var i = 0; i < repeats; i++)
        {
            Buffer.BlockCopy(combined, 0, chunk, i * combined.Length, combined.Length);
        }

        var result = new byte[keySize];
        var offset = 0;
        var prefixCount = 0;

        while (offset < keySize)
        {
            using var incrementalHash = IncrementalHash.CreateHash(hashAlgorithm);
            if (prefixCount > 0)
            {
                incrementalHash.AppendData(new byte[prefixCount]);
            }

            var remaining = count;
            while (remaining > 0)
            {
                var toHash = (int)Math.Min(remaining, chunk.Length);
                incrementalHash.AppendData(chunk, 0, toHash);
                remaining -= toHash;
            }

            var hash = incrementalHash.GetHashAndReset();
            var copyLen = Math.Min(hash.Length, keySize - offset);
            hash.AsSpan(0, copyLen).CopyTo(result.AsSpan(offset));
            offset += hash.Length;
            prefixCount++;
        }

        return result;
    }
}
