using System.IO.Compression;
using System.Reflection;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Compression;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Tests.Infrastructure;
using Org.BouncyCastle.Utilities.Bzip2;

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Comprehensive tests for Wave C compression algorithms (ZIP / RFC 1951, ZLIB / RFC 1950,
/// pure-managed BZip2), BouncyCastle bidirectional interop, OpenPGP packet integration,
/// corruption detection, and decompression-bomb protection.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class WaveCCompressionTests
{
    // ─────────────────────────────────────────────────────────────────────────
    // 1. CompressionAlgorithm Completeness (0 [NotImplemented] remaining)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void CompressionAlgorithm_HasZeroNotImplementedAttributes()
    {
        var fields = typeof(CompressionAlgorithm).GetFields(BindingFlags.Public | BindingFlags.Static);
        Assert.NotEmpty(fields);

        foreach (var field in fields)
        {
            var notImplemented = field.GetCustomAttribute<NotImplementedAttribute>();
            Assert.Null(notImplemented);
        }
    }

    [Theory]
    [InlineData(CompressionAlgorithm.Uncompressed)]
    [InlineData(CompressionAlgorithm.Zip)]
    [InlineData(CompressionAlgorithm.Zlib)]
    [InlineData(CompressionAlgorithm.Bzip2)]
    public void CompressionCore_AllAlgorithms_RoundTripAndRespectMaxSize(CompressionAlgorithm algorithm)
    {
        var payload = CreateTextPayload(8192);

        var compressed = CompressionCore.Compress(payload, algorithm);
        var decompressed = CompressionCore.Decompress(compressed, algorithm, payload.Length);
        CryptoAssertions.AssertBytesEqual(payload, decompressed);

        Assert.Throws<InvalidDataException>(() =>
            CompressionCore.Decompress(compressed, algorithm, payload.Length - 1));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            CompressionCore.Decompress(compressed, algorithm, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            CompressionCore.Decompress(compressed, algorithm, -1));
    }

    [Fact]
    public void CompressionCore_UnknownAlgorithm_ThrowsArgumentOutOfRangeException()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            CompressionCore.Compress([1, 2, 3], (CompressionAlgorithm)99));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            CompressionCore.Decompress([1, 2, 3], (CompressionAlgorithm)99));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 2. ZIP (RFC 1951 Raw DEFLATE)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(17)]
    [InlineData(4096)]
    [InlineData(120_000)]
    public void Deflate_RoundTripAndBclInterop_AllSizesAndLevels(int length)
    {
        var payload = CreateMixedPayload(length, seed: 101 + length);

        foreach (var level in new[] { CompressionLevel.Fastest, CompressionLevel.Optimal, CompressionLevel.SmallestSize, CompressionLevel.NoCompression })
        {
            var compressed = DeflateCompression.Compress(payload, level);
            Assert.NotEmpty(compressed);
            var decompressed = DeflateCompression.Decompress(compressed, Math.Max(1, payload.Length));
            CryptoAssertions.AssertBytesEqual(payload, decompressed);

            // Cross-verify against System.IO.Compression.DeflateStream directly
            using var ms = new MemoryStream(compressed);
            using var ds = new DeflateStream(ms, CompressionMode.Decompress);
            using var outMs = new MemoryStream();
            ds.CopyTo(outMs);
            CryptoAssertions.AssertBytesEqual(payload, outMs.ToArray());
        }
    }

    [Fact]
    public void Deflate_BombProtection_ThrowsWhenExceedingLimit()
    {
        var zeros = new byte[256 * 1024];
        var compressed = DeflateCompression.Compress(zeros);
        Assert.True(compressed.Length < 2048);

        Assert.Throws<InvalidDataException>(() => DeflateCompression.Decompress(compressed, 4096));
        CryptoAssertions.AssertBytesEqual(zeros, DeflateCompression.Decompress(compressed, zeros.Length));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 3. ZLIB (RFC 1950 — Native ZLibStream + Pure-Managed NetStandard Path)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Zlib_Adler32_MatchesOfficialRfc1950Vectors()
    {
        Assert.Equal(0x00000001u, ZlibCompression.ComputeAdler32([]));
        Assert.Equal(0x024D0127u, ZlibCompression.ComputeAdler32("abc"u8));
        Assert.Equal(0x11E60398u, ZlibCompression.ComputeAdler32("Wikipedia"u8));

        // Verify deferred-modulo chunking (> 5552 bytes) matches reference per-byte Adler-32
        var large = CreateRandomPayload(20_000, seed: 777);
        uint expected = ComputeReferenceAdler32(large);
        Assert.Equal(expected, ZlibCompression.ComputeAdler32(large));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(32)]
    [InlineData(4096)]
    [InlineData(120_000)]
    public void Zlib_NativeAndManagedPaths_CrossVerifyAcrossAllLevels(int length)
    {
        var payload = CreateMixedPayload(length, seed: 202 + length);

        foreach (var level in new[] { CompressionLevel.Fastest, CompressionLevel.Optimal, CompressionLevel.SmallestSize, CompressionLevel.NoCompression })
        {
            // Native ZLibStream compress -> Managed decompress & Native decompress
            var nativeCompressed = ZlibCompression.Compress(payload, level);
            Assert.True(nativeCompressed.Length >= 6);
            Assert.Equal(0, (nativeCompressed[0] * 256 + nativeCompressed[1]) % 31);

            CryptoAssertions.AssertBytesEqual(payload, ZlibCompression.Decompress(nativeCompressed, Math.Max(1, payload.Length)));
            CryptoAssertions.AssertBytesEqual(payload, ZlibCompression.DecompressManaged(nativeCompressed, Math.Max(1, payload.Length)));

            // Managed RFC 1950 compress (netstandard2.0/2.1 code path) -> Native ZLibStream decompress & Managed decompress
            var managedCompressed = ZlibCompression.CompressManaged(payload, level);
            Assert.True(managedCompressed.Length >= 6);
            Assert.Equal(0x78, managedCompressed[0]);
            Assert.Equal(0, (managedCompressed[0] * 256 + managedCompressed[1]) % 31);

            CryptoAssertions.AssertBytesEqual(payload, ZlibCompression.Decompress(managedCompressed, Math.Max(1, payload.Length)));
            CryptoAssertions.AssertBytesEqual(payload, ZlibCompression.DecompressManaged(managedCompressed, Math.Max(1, payload.Length)));
        }
    }

    [Fact]
    public void Zlib_InvalidHeaderOrCorruptedAdler32_ThrowsInvalidDataException()
    {
        var payload = CreateTextPayload(1024);
        var validNative = ZlibCompression.Compress(payload);
        var validManaged = ZlibCompression.CompressManaged(payload, CompressionLevel.Optimal);

        // Corrupt Adler-32 trailer byte
        var badAdlerNative = (byte[])validNative.Clone();
        badAdlerNative[^1] ^= 0x01;
        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress(badAdlerNative));
        Assert.Throws<InvalidDataException>(() => ZlibCompression.DecompressManaged(badAdlerNative, CompressionCore.DefaultMaxDecompressedSize));

        var badAdlerManaged = (byte[])validManaged.Clone();
        badAdlerManaged[^2] ^= 0x80;
        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress(badAdlerManaged));
        Assert.Throws<InvalidDataException>(() => ZlibCompression.DecompressManaged(badAdlerManaged, CompressionCore.DefaultMaxDecompressedSize));

        // Too short
        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress([0x78, 0x9C, 0x00]));
        // Bad compression method
        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress([0x77, 0x95, 0x00, 0x00, 0x00, 0x01]));
        // Bad CINFO (> 7)
        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress([0x88, 0x1F, 0x00, 0x00, 0x00, 0x01]));
        // Bad FCHECK
        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress([0x78, 0x9D, 0x00, 0x00, 0x00, 0x01]));
        // Preset dictionary (FDICT = 1) with valid FCHECK (0x78 * 256 + 0xBB = 30907, 30907 % 31 == 0)
        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress([0x78, 0xBB, 0x00, 0x00, 0x00, 0x01]));
    }

    [Fact]
    public void Zlib_BombProtection_BothNativeAndManagedPaths()
    {
        var zeros = new byte[256 * 1024];
        var nativeCompressed = ZlibCompression.Compress(zeros);
        var managedCompressed = ZlibCompression.CompressManaged(zeros, CompressionLevel.Optimal);

        Assert.Throws<InvalidDataException>(() => ZlibCompression.Decompress(nativeCompressed, 4096));
        Assert.Throws<InvalidDataException>(() => ZlibCompression.DecompressManaged(managedCompressed, 4096));
        CryptoAssertions.AssertBytesEqual(zeros, ZlibCompression.DecompressManaged(managedCompressed, zeros.Length));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 4. BZIP2 — Known Vectors & Bidirectional BouncyCastle Interop
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public void Bzip2_EmptyStream_MatchesCanonicalKnownAnswerVector()
    {
        var expectedLevel9 = Convert.FromHexString("425a683917724538509000000000");

        var actual = Bzip2Compression.Compress([], blockSize100k: 9);
        CryptoAssertions.AssertBytesEqual(expectedLevel9, actual);
        Assert.Empty(Bzip2Compression.Decompress(actual));

        // Cross-check against BouncyCastle CBZip2OutputStream / CBZip2InputStream
        var bcEmpty = CompressWithBouncyCastle([], blockSize100k: 9);
        CryptoAssertions.AssertBytesEqual(expectedLevel9, bcEmpty);
        Assert.Empty(DecompressWithBouncyCastle(actual));
        Assert.Empty(Bzip2Compression.Decompress(bcEmpty));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(7)]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(254)]
    [InlineData(255)]
    [InlineData(256)]
    [InlineData(257)]
    [InlineData(512)]
    [InlineData(4096)]
    public void Bzip2_TinyAndRunBoundaryInputs_BidirectionalBouncyCastleInterop(int length)
    {
        // All-identical byte runs test RLE1 boundaries (1, 2, 3, 4, 255, 256, 257, 512)
        var allSame = new byte[length];
        Array.Fill(allSame, (byte)'A');
        VerifyBzip2BouncyCastleInterop(allSame, blockSize100k: 1);

        // Alternating periodic pattern tests BWT periodic rotations
        var periodic = new byte[length];
        for (int i = 0; i < length; i++)
        {
            periodic[i] = (i & 1) == 0 ? (byte)'A' : (byte)'B';
        }

        VerifyBzip2BouncyCastleInterop(periodic, blockSize100k: 1);

        // Random incompressible bytes
        var random = CreateRandomPayload(length, seed: 3000 + length);
        VerifyBzip2BouncyCastleInterop(random, blockSize100k: 1);
    }

    [Fact]
    public void Bzip2_AllByteValuesAndRepetitiveText_BidirectionalBouncyCastleInterop()
    {
        // All 256 byte values (exercises full symbol map and 258-symbol Huffman alphabet)
        var allBytes = new byte[256 * 16];
        for (int i = 0; i < allBytes.Length; i++)
        {
            allBytes[i] = (byte)(i & 0xFF);
        }

        VerifyBzip2BouncyCastleInterop(allBytes, blockSize100k: 1);

        // Repetitive English text (exercises MTF + zero-run RLE2 + multi-table Huffman)
        var text = CreateTextPayload(40_000);
        VerifyBzip2BouncyCastleInterop(text, blockSize100k: 9);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    public void Bzip2_AllBlockSizeLevels1Through9_BidirectionalBouncyCastleInterop(int level)
    {
        var payload = CreateMixedPayload(8192, seed: 500 + level);
        var compressed = Bzip2Compression.Compress(payload, level);

        Assert.Equal((byte)'B', compressed[0]);
        Assert.Equal((byte)'Z', compressed[1]);
        Assert.Equal((byte)'h', compressed[2]);
        Assert.Equal((byte)('0' + level), compressed[3]);

        VerifyBzip2BouncyCastleInterop(payload, level);
    }

    [Fact]
    public void Bzip2_MultiBlockOver100KiB_RandomRepetitiveAndMixed_BidirectionalBouncyCastleInterop()
    {
        // 1. >100 KiB incompressible random data at level 1 (100 KiB block => 3 blocks, exercises combined CRC rotation)
        var randomMultiBlock = CreateRandomPayload(220_000, seed: 9001);
        VerifyBzip2BouncyCastleInterop(randomMultiBlock, blockSize100k: 1);

        // 2. >100 KiB structured text at level 1 (multi-block)
        var textMultiBlock = CreateTextPayload(230_000);
        VerifyBzip2BouncyCastleInterop(textMultiBlock, blockSize100k: 1);

        // 3. >100 KiB mixed repetitive + random runs at level 1 and level 9
        var mixedMultiBlock = CreateMixedPayload(150_000, seed: 9002);
        VerifyBzip2BouncyCastleInterop(mixedMultiBlock, blockSize100k: 1);
        VerifyBzip2BouncyCastleInterop(mixedMultiBlock, blockSize100k: 9);
    }

    [Fact]
    public void Bzip2_DecompressionBombProtection_RejectsExpansionOverLimit()
    {
        // 1 MiB of zeros compresses to under 100 bytes in BZip2
        var bombPlaintext = new byte[1024 * 1024];
        var bombStream = Bzip2Compression.Compress(bombPlaintext, blockSize100k: 9);
        Assert.True(bombStream.Length < 256, $"Expected high compression ratio, got {bombStream.Length} bytes.");

        // Must reject immediately without expanding to 1 MiB
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(bombStream, maxDecompressedSize: 4096));
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(bombStream, maxDecompressedSize: bombPlaintext.Length - 1));

        // Exact limit succeeds
        var decompressed = Bzip2Compression.Decompress(bombStream, maxDecompressedSize: bombPlaintext.Length);
        Assert.Equal(bombPlaintext.Length, decompressed.Length);
        Assert.All(decompressed, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Bzip2_MalformedAndCorruptedStreams_ThrowInvalidDataException()
    {
        var payload = CreateTextPayload(4096);
        var valid = Bzip2Compression.Compress(payload, blockSize100k: 1);

        // Invalid block size parameter
        Assert.Throws<ArgumentOutOfRangeException>(() => Bzip2Compression.Compress(payload, blockSize100k: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Bzip2Compression.Compress(payload, blockSize100k: 10));

        // Invalid maxDecompressedSize
        Assert.Throws<ArgumentOutOfRangeException>(() => Bzip2Compression.Decompress(valid, maxDecompressedSize: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Bzip2Compression.Decompress(valid, maxDecompressedSize: -5));

        // Too short
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress([]));
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress("BZh9"u8));

        // Invalid header magic / block level
        var badMagic = (byte[])valid.Clone();
        badMagic[0] = (byte)'X';
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(badMagic));

        var badLevel0 = (byte[])valid.Clone();
        badLevel0[3] = (byte)'0';
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(badLevel0));

        var badLevelA = (byte[])valid.Clone();
        badLevelA[3] = (byte)'A';
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(badLevelA));

        // Invalid block magic
        var badBlockMagic = (byte[])valid.Clone();
        badBlockMagic[4] ^= 0xFF;
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(badBlockMagic));

        // Corrupted block CRC (bytes 10..13)
        var badBlockCrc = (byte[])valid.Clone();
        badBlockCrc[10] ^= 0x01;
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(badBlockCrc));

        // Corrupted combined CRC (last 4 bytes of empty stream)
        var badCombinedCrc = Bzip2Compression.Compress([], blockSize100k: 9);
        badCombinedCrc[^1] ^= 0x01;
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(badCombinedCrc));

        // Truncated stream
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(valid.AsSpan(0, valid.Length / 2)));

        // Flipping the randomized flag on a non-randomized block corrupts output and fails block CRC
        var randomizedFlag = (byte[])valid.Clone();
        randomizedFlag[14] |= 0x80;
        Assert.Throws<InvalidDataException>(() => Bzip2Compression.Decompress(randomizedFlag));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // 5. OpenPGP PgpCompressedDataPacket Integration (All 4 Algorithms + BC Interop)
    // ─────────────────────────────────────────────────────────────────────────

    [Theory]
    [InlineData(PgpCompressionAlgorithm.Uncompressed)]
    [InlineData(PgpCompressionAlgorithm.Zip)]
    [InlineData(PgpCompressionAlgorithm.Zlib)]
    [InlineData(PgpCompressionAlgorithm.BZip2)]
    public void PgpCompressedDataPacket_AllAlgorithms_RoundTripAndBombProtect(PgpCompressionAlgorithm algorithm)
    {
        var payload = CreateMixedPayload(16_384, seed: 4242);
        var packet = PgpCompressedDataPacket.Create(payload, algorithm);

        var encoded = packet.ToArray();
        var parsed = PgpCompressedDataPacket.Read(encoded);
        Assert.Equal(algorithm, parsed.Algorithm);

        var decompressed = parsed.Decompress(payload.Length);
        CryptoAssertions.AssertBytesEqual(payload, decompressed);

        Assert.Throws<InvalidDataException>(() => parsed.Decompress(payload.Length - 1));
    }

    [Fact]
    public void PgpCompressedDataPacket_BZip2_InteropsWithBouncyCastle()
    {
        var payload = CreateMixedPayload(130_000, seed: 8080);

        // HeroCrypt PGP packet -> BouncyCastle CBZip2InputStream
        var packet = PgpCompressedDataPacket.Create(payload, PgpCompressionAlgorithm.BZip2, CompressionLevel.Fastest);
        var bcDecompressed = DecompressWithBouncyCastle(packet.CompressedData.ToArray());
        CryptoAssertions.AssertBytesEqual(payload, bcDecompressed);

        // BouncyCastle CBZip2OutputStream -> HeroCrypt PGP packet
        var bcCompressed = CompressWithBouncyCastle(payload, blockSize100k: 1);
        var fromBcPacket = new PgpCompressedDataPacket(PgpCompressionAlgorithm.BZip2, bcCompressed);
        var hcDecompressed = fromBcPacket.Decompress(payload.Length);
        CryptoAssertions.AssertBytesEqual(payload, hcDecompressed);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private static void VerifyBzip2BouncyCastleInterop(byte[] plaintext, int blockSize100k)
    {
        // Direction 1: HeroCrypt compress -> HeroCrypt decompress AND BouncyCastle decompress
        var hcCompressed = Bzip2Compression.Compress(plaintext, blockSize100k);
        var hcRoundTrip = Bzip2Compression.Decompress(hcCompressed, Math.Max(1, plaintext.Length));
        CryptoAssertions.AssertBytesEqual(plaintext, hcRoundTrip);

        var bcDecoded = DecompressWithBouncyCastle(hcCompressed);
        CryptoAssertions.AssertBytesEqual(plaintext, bcDecoded);

        // Direction 2: BouncyCastle compress -> HeroCrypt decompress
        var bcCompressed = CompressWithBouncyCastle(plaintext, blockSize100k);
        var hcDecoded = Bzip2Compression.Decompress(bcCompressed, Math.Max(1, plaintext.Length));
        CryptoAssertions.AssertBytesEqual(plaintext, hcDecoded);
    }

    private static byte[] CompressWithBouncyCastle(byte[] data, int blockSize100k)
    {
        using var output = new MemoryStream();
        using (var bz2 = new CBZip2OutputStream(output, blockSize100k))
        {
            bz2.Write(data, 0, data.Length);
        }

        return output.ToArray();
    }

    private static byte[] DecompressWithBouncyCastle(byte[] compressed)
    {
        using var input = new MemoryStream(compressed, writable: false);
        using var bz2 = new CBZip2InputStream(input);
        using var output = new MemoryStream();
        bz2.CopyTo(output);
        return output.ToArray();
    }

    private static byte[] CreateRandomPayload(int length, int seed)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    private static byte[] CreateTextPayload(int length)
    {
        const string sample = "HeroCrypt OpenPGP RFC 4880/9580 pure-managed BZip2, ZLIB, and ZIP compression test data! ";
        var sampleBytes = Encoding.UTF8.GetBytes(sample);
        var data = new byte[length];
        for (int i = 0; i < length; i++)
        {
            data[i] = sampleBytes[i % sampleBytes.Length];
        }

        return data;
    }

    private static byte[] CreateMixedPayload(int length, int seed)
    {
        var data = new byte[length];
        var rng = new Random(seed);
        int pos = 0;
        int segment = 0;
        while (pos < length)
        {
            int take = Math.Min(length - pos, 300);
            if ((segment & 1) == 0)
            {
                // Repetitive run + structured bytes
                byte fill = (byte)('a' + (segment % 26));
                for (int i = 0; i < take; i++)
                {
                    data[pos + i] = (i % 13 == 0) ? (byte)(i & 0xFF) : fill;
                }
            }
            else
            {
                // High-entropy random segment
                rng.NextBytes(data.AsSpan(pos, take));
            }

            pos += take;
            segment++;
        }

        return data;
    }

    private static uint ComputeReferenceAdler32(ReadOnlySpan<byte> data)
    {
        const uint modAdler = 65521;
        uint a = 1;
        uint b = 0;
        for (int i = 0; i < data.Length; i++)
        {
            a = (a + data[i]) % modAdler;
            b = (b + a) % modAdler;
        }

        return (b << 16) | a;
    }
}
