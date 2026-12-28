using System.IO.Compression;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// Pure-managed, zero-dependency BZip2 compression and decompression (OpenPGP BZip2, algorithm ID 3).
/// </summary>
/// <remarks>
/// Implements the complete standard BZip2 stream format (<c>BZh[1-9]</c> header, RLE1,
/// Burrows-Wheeler Transform, Move-To-Front, bijective base-2 zero-run RLE2, canonical
/// Huffman coding with up to 6 tables per block, block CRC-32, and combined stream CRC-32).
/// </remarks>
public static class Bzip2Compression
{
    /// <summary>
    /// Minimum BZip2 block size factor (1 = 100,000 bytes).
    /// </summary>
    public const int MinBlockSize100k = 1;

    /// <summary>
    /// Maximum BZip2 block size factor (9 = 900,000 bytes).
    /// </summary>
    public const int MaxBlockSize100k = 9;

    /// <summary>
    /// Default BZip2 block size factor (9 = 900,000 bytes).
    /// </summary>
    public const int DefaultBlockSize100k = 9;

    /// <summary>
    /// Compresses the input bytes into a standard BZip2 stream (<c>BZh[1-9]</c>).
    /// </summary>
    /// <param name="data">The uncompressed input data.</param>
    /// <param name="blockSize100k">The block size factor in multiples of 100,000 bytes (1 through 9).</param>
    /// <returns>The BZip2-compressed stream bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="blockSize100k"/> is outside 1..9.</exception>
    public static byte[] Compress(ReadOnlySpan<byte> data, int blockSize100k = DefaultBlockSize100k)
    {
        if (blockSize100k < MinBlockSize100k || blockSize100k > MaxBlockSize100k)
        {
            throw new ArgumentOutOfRangeException(
                nameof(blockSize100k),
                blockSize100k,
                $"BZip2 block size must be between {MinBlockSize100k} and {MaxBlockSize100k}.");
        }

        return Bzip2Encoder.Encode(data, blockSize100k);
    }

    /// <summary>
    /// Compresses the input bytes into a standard BZip2 stream using a <see cref="CompressionLevel"/> mapping.
    /// </summary>
    /// <param name="data">The uncompressed input data.</param>
    /// <param name="compressionLevel">
    /// The compression level (<see cref="CompressionLevel.Fastest"/>/<see cref="CompressionLevel.NoCompression"/> = level 1,
    /// <see cref="CompressionLevel.Optimal"/> = level 6, smallest size = level 9).
    /// </param>
    /// <returns>The BZip2-compressed stream bytes.</returns>
    public static byte[] Compress(ReadOnlySpan<byte> data, CompressionLevel compressionLevel)
    {
        int blockSize100k = (int)compressionLevel switch
        {
            (int)CompressionLevel.NoCompression => 1,
            (int)CompressionLevel.Fastest => 1,
            3 => 9, // CompressionLevel.SmallestSize
            _ => 6, // CompressionLevel.Optimal
        };

        return Bzip2Encoder.Encode(data, blockSize100k);
    }

    /// <summary>
    /// Decompresses a standard BZip2 stream (<c>BZh[1-9]</c>) with block/stream CRC verification and strict decompression-bomb protection.
    /// </summary>
    /// <param name="compressedData">The BZip2-compressed stream bytes.</param>
    /// <param name="maxDecompressedSize">Maximum allowed decompressed output size in bytes.</param>
    /// <returns>The decompressed bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="maxDecompressedSize"/> is not positive.</exception>
    /// <exception cref="InvalidDataException">If the stream is malformed, fails CRC verification, or exceeds <paramref name="maxDecompressedSize"/>.</exception>
    public static byte[] Decompress(
        ReadOnlySpan<byte> compressedData,
        int maxDecompressedSize = CompressionCore.DefaultMaxDecompressedSize)
    {
        CompressionCore.ValidateMaxDecompressedSize(maxDecompressedSize);
        return Bzip2Decoder.Decode(compressedData, maxDecompressedSize);
    }
}
