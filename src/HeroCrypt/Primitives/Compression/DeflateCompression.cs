using System.IO.Compression;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// RFC 1951 raw DEFLATE compression and decompression (OpenPGP ZIP, algorithm ID 1).
/// </summary>
public static class DeflateCompression
{
    /// <summary>
    /// Compresses the input bytes using raw DEFLATE (RFC 1951).
    /// </summary>
    /// <param name="data">The uncompressed input data.</param>
    /// <param name="compressionLevel">The desired compression level (default: <see cref="CompressionLevel.Optimal"/>).</param>
    /// <returns>The raw DEFLATE compressed stream.</returns>
    public static byte[] Compress(
        ReadOnlySpan<byte> data,
        CompressionLevel compressionLevel = CompressionLevel.Optimal)
    {
        if (data.IsEmpty)
        {
            // Canonical RFC 1951 empty final fixed-Huffman DEFLATE block (BFINAL=1, BTYPE=01, EOB=0000000).
            return [0x03, 0x00];
        }

        var effectiveLevel = CompressionCore.NormalizeDeflateLevel(compressionLevel);
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, effectiveLevel, leaveOpen: true))
        {
#if NETSTANDARD2_0
            var array = data.ToArray();
            deflate.Write(array, 0, array.Length);
#else
            deflate.Write(data);
#endif
        }

        return output.ToArray();
    }

    /// <summary>
    /// Decompresses raw DEFLATE (RFC 1951) data with a strict maximum decompressed output size.
    /// </summary>
    /// <param name="compressedData">The raw DEFLATE compressed bytes.</param>
    /// <param name="maxDecompressedSize">Maximum allowed decompressed output size in bytes.</param>
    /// <returns>The decompressed bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="maxDecompressedSize"/> is not positive.</exception>
    /// <exception cref="InvalidDataException">If the compressed data is malformed or exceeds <paramref name="maxDecompressedSize"/>.</exception>
    public static byte[] Decompress(
        ReadOnlySpan<byte> compressedData,
        int maxDecompressedSize = CompressionCore.DefaultMaxDecompressedSize)
    {
        CompressionCore.ValidateMaxDecompressedSize(maxDecompressedSize);

        using var input = new MemoryStream(compressedData.ToArray(), writable: false);
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        return CompressionCore.ReadBounded(deflate, maxDecompressedSize);
    }
}
