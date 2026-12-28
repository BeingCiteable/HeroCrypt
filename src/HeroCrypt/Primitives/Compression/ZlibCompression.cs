using System.IO.Compression;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// RFC 1950 ZLIB compression and decompression (OpenPGP ZLIB, algorithm ID 2).
/// </summary>
/// <remarks>
/// Uses <see cref="ZLibStream"/> on .NET 8+ and a pure-managed RFC 1950 header,
/// <see cref="DeflateStream"/>, and big-endian Adler-32 trailer on .NET Standard 2.0/2.1.
/// </remarks>
public static class ZlibCompression
{
    private const byte DeflateCompressionMethod = 8;
    private const byte DefaultCmf = 0x78; // CM=8 (DEFLATE), CINFO=7 (32 KiB window)
    private const byte DictFlagMask = 0x20;
    private const int MinimumZlibLength = 6; // 2-byte header + 4-byte Adler-32 trailer

    /// <summary>
    /// Compresses the input bytes using ZLIB (RFC 1950).
    /// </summary>
    /// <param name="data">The uncompressed input data.</param>
    /// <param name="compressionLevel">The desired compression level (default: <see cref="CompressionLevel.Optimal"/>).</param>
    /// <returns>The ZLIB-formatted compressed bytes.</returns>
    public static byte[] Compress(
        ReadOnlySpan<byte> data,
        CompressionLevel compressionLevel = CompressionLevel.Optimal)
    {
        if (data.IsEmpty)
        {
            return CreateEmptyZlibStream(compressionLevel);
        }

#if NET8_0_OR_GREATER
        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, compressionLevel, leaveOpen: true))
        {
            zlib.Write(data);
        }

        return output.ToArray();
#else
        return CompressManaged(data, compressionLevel);
#endif
    }

    /// <summary>
    /// Decompresses ZLIB (RFC 1950) data with header validation, Adler-32 verification, and a strict output size limit.
    /// </summary>
    /// <param name="compressedData">The ZLIB-formatted compressed bytes.</param>
    /// <param name="maxDecompressedSize">Maximum allowed decompressed output size in bytes.</param>
    /// <returns>The decompressed bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="maxDecompressedSize"/> is not positive.</exception>
    /// <exception cref="InvalidDataException">If the ZLIB header, DEFLATE stream, or Adler-32 checksum is invalid, or if output exceeds <paramref name="maxDecompressedSize"/>.</exception>
    public static byte[] Decompress(
        ReadOnlySpan<byte> compressedData,
        int maxDecompressedSize = CompressionCore.DefaultMaxDecompressedSize)
    {
        CompressionCore.ValidateMaxDecompressedSize(maxDecompressedSize);
        ValidateHeader(compressedData);

#if NET8_0_OR_GREATER
        using var input = new MemoryStream(compressedData.ToArray(), writable: false);
        using var zlib = new ZLibStream(input, CompressionMode.Decompress);
        return CompressionCore.ReadBounded(zlib, maxDecompressedSize);
#else
        return DecompressManaged(compressedData, maxDecompressedSize);
#endif
    }

    /// <summary>
    /// Computes the RFC 1950 Adler-32 checksum of the given data.
    /// </summary>
    /// <param name="data">The input bytes.</param>
    /// <returns>The 32-bit Adler-32 checksum.</returns>
    public static uint ComputeAdler32(ReadOnlySpan<byte> data)
    {
        const uint modAdler = 65521;
        const int nmax = 5552; // Largest n such that 255*n*(n+1)/2 + (n+1)*(modAdler-1) <= 2^32 - 1

        uint a = 1;
        uint b = 0;
        int offset = 0;
        int remaining = data.Length;

        while (remaining > 0)
        {
            int chunk = remaining < nmax ? remaining : nmax;
            int end = offset + chunk;
            for (int i = offset; i < end; i++)
            {
                a += data[i];
                b += a;
            }

            a %= modAdler;
            b %= modAdler;
            offset = end;
            remaining -= chunk;
        }

        return (b << 16) | a;
    }

    internal static byte[] CompressManaged(ReadOnlySpan<byte> data, CompressionLevel compressionLevel)
    {
        if (data.IsEmpty)
        {
            return CreateEmptyZlibStream(compressionLevel);
        }

        using var output = new MemoryStream();

        output.WriteByte(DefaultCmf);
        output.WriteByte(GetHeaderFlag(compressionLevel));

        var effectiveLevel = CompressionCore.NormalizeDeflateLevel(compressionLevel);
        using (var deflate = new DeflateStream(output, effectiveLevel, leaveOpen: true))
        {
#if NETSTANDARD2_0
            var array = data.ToArray();
            deflate.Write(array, 0, array.Length);
#else
            deflate.Write(data);
#endif
        }

        uint adler = ComputeAdler32(data);
        output.WriteByte((byte)(adler >> 24));
        output.WriteByte((byte)(adler >> 16));
        output.WriteByte((byte)(adler >> 8));
        output.WriteByte((byte)adler);

        return output.ToArray();
    }

    private static byte[] CreateEmptyZlibStream(CompressionLevel compressionLevel)
    {
        // Canonical RFC 1950 empty ZLIB stream: 2-byte header + 2-byte empty DEFLATE block + 4-byte Adler-32 (1).
        return [DefaultCmf, GetHeaderFlag(compressionLevel), 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    }

    private static byte GetHeaderFlag(CompressionLevel compressionLevel)
    {
        byte flg = (int)compressionLevel switch
        {
            (int)CompressionLevel.NoCompression => 0x01,
            (int)CompressionLevel.Fastest => 0x01,
            3 => 0xDA, // CompressionLevel.SmallestSize
            _ => 0x9C, // CompressionLevel.Optimal
        };

        int check = (DefaultCmf * 256 + flg) % 31;
        if (check != 0)
        {
            flg = (byte)(flg + (31 - check));
        }

        return flg;
    }

    internal static byte[] DecompressManaged(ReadOnlySpan<byte> compressedData, int maxDecompressedSize)
    {
        CompressionCore.ValidateMaxDecompressedSize(maxDecompressedSize);
        ValidateHeader(compressedData);

        var deflatePayload = compressedData.Slice(2, compressedData.Length - MinimumZlibLength);
        using var input = new MemoryStream(deflatePayload.ToArray(), writable: false);
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        byte[] decompressed = CompressionCore.ReadBounded(deflate, maxDecompressedSize);

        uint expectedAdler =
            ((uint)compressedData[compressedData.Length - 4] << 24) |
            ((uint)compressedData[compressedData.Length - 3] << 16) |
            ((uint)compressedData[compressedData.Length - 2] << 8) |
            compressedData[compressedData.Length - 1];

        uint actualAdler = ComputeAdler32(decompressed);
        if (expectedAdler != actualAdler)
        {
            throw new InvalidDataException("Zlib checksum mismatch.");
        }

        return decompressed;
    }

    private static void ValidateHeader(ReadOnlySpan<byte> compressedData)
    {
        if (compressedData.Length < MinimumZlibLength)
        {
            throw new InvalidDataException("Zlib data too short. Need at least 6 bytes for header and checksum.");
        }

        byte cmf = compressedData[0];
        byte flg = compressedData[1];

        if ((cmf & 0x0F) != DeflateCompressionMethod)
        {
            throw new InvalidDataException($"Invalid zlib compression method: {cmf & 0x0F}. Expected 8 (deflate).");
        }

        if ((cmf >> 4) > 7)
        {
            throw new InvalidDataException($"Invalid zlib window size info: {cmf >> 4}. Maximum allowed is 7.");
        }

        if ((cmf * 256 + flg) % 31 != 0)
        {
            throw new InvalidDataException("Invalid zlib header checksum.");
        }

        if ((flg & DictFlagMask) != 0)
        {
            throw new InvalidDataException("Zlib preset dictionaries (FDICT) are not supported.");
        }
    }
}
