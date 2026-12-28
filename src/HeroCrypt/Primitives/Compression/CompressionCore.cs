using System.Buffers;
using System.IO.Compression;
using HeroCrypt.Operations;

namespace HeroCrypt.Primitives.Compression;

/// <summary>
/// Unified compression and decompression entry points for all <see cref="CompressionAlgorithm"/> variants.
/// </summary>
public static class CompressionCore
{
    /// <summary>
    /// Default maximum decompressed output size in bytes (64 MiB) to protect against decompression bombs.
    /// </summary>
    public const int DefaultMaxDecompressedSize = 64 * 1024 * 1024;

    /// <summary>
    /// Compresses the input bytes using the specified <see cref="CompressionAlgorithm"/>.
    /// </summary>
    /// <param name="data">The uncompressed input data.</param>
    /// <param name="algorithm">The compression algorithm to apply.</param>
    /// <param name="compressionLevel">The desired compression level (default: <see cref="CompressionLevel.Optimal"/>).</param>
    /// <returns>The compressed payload.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="algorithm"/> is not a defined compression algorithm.</exception>
    public static byte[] Compress(
        ReadOnlySpan<byte> data,
        CompressionAlgorithm algorithm,
        CompressionLevel compressionLevel = CompressionLevel.Optimal)
    {
        return algorithm switch
        {
            CompressionAlgorithm.Uncompressed => data.ToArray(),
            CompressionAlgorithm.Zip => DeflateCompression.Compress(data, compressionLevel),
            CompressionAlgorithm.Zlib => ZlibCompression.Compress(data, compressionLevel),
            CompressionAlgorithm.Bzip2 => Bzip2Compression.Compress(data, compressionLevel),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unknown compression algorithm: {algorithm}."),
        };
    }

    /// <summary>
    /// Decompresses the input bytes using the specified <see cref="CompressionAlgorithm"/> with a strict output size bound.
    /// </summary>
    /// <param name="compressedData">The compressed payload.</param>
    /// <param name="algorithm">The compression algorithm used to produce <paramref name="compressedData"/>.</param>
    /// <param name="maxDecompressedSize">Maximum allowed decompressed output size in bytes.</param>
    /// <returns>The decompressed payload.</returns>
    /// <exception cref="ArgumentOutOfRangeException">If <paramref name="maxDecompressedSize"/> is not positive or <paramref name="algorithm"/> is unknown.</exception>
    /// <exception cref="InvalidDataException">If the compressed payload is invalid or expands beyond <paramref name="maxDecompressedSize"/>.</exception>
    public static byte[] Decompress(
        ReadOnlySpan<byte> compressedData,
        CompressionAlgorithm algorithm,
        int maxDecompressedSize = DefaultMaxDecompressedSize)
    {
        ValidateMaxDecompressedSize(maxDecompressedSize);

        return algorithm switch
        {
            CompressionAlgorithm.Uncompressed => CopyBounded(compressedData, maxDecompressedSize),
            CompressionAlgorithm.Zip => DeflateCompression.Decompress(compressedData, maxDecompressedSize),
            CompressionAlgorithm.Zlib => ZlibCompression.Decompress(compressedData, maxDecompressedSize),
            CompressionAlgorithm.Bzip2 => Bzip2Compression.Decompress(compressedData, maxDecompressedSize),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, $"Unknown compression algorithm: {algorithm}."),
        };
    }

    internal static void ValidateMaxDecompressedSize(int maxDecompressedSize)
    {
#if NET8_0_OR_GREATER
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxDecompressedSize);
#else
        if (maxDecompressedSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDecompressedSize), maxDecompressedSize, "Maximum decompressed size must be positive.");
        }
#endif
    }

    internal static CompressionLevel NormalizeDeflateLevel(CompressionLevel compressionLevel)
    {
#if NET8_0_OR_GREATER
        return compressionLevel;
#else
        // CompressionLevel.SmallestSize (value 3) does not exist on netstandard2.0/2.1.
        return (int)compressionLevel == 3 ? CompressionLevel.Optimal : compressionLevel;
#endif
    }

    internal static byte[] ReadBounded(Stream input, int maxDecompressedSize)
    {
        ValidateMaxDecompressedSize(maxDecompressedSize);

        using var output = new MemoryStream();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(81920);
        try
        {
            int bytesRead;
            while ((bytesRead = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (output.Length > maxDecompressedSize - bytesRead)
                {
                    throw new InvalidDataException("Decompressed data exceeds the maximum allowed size.");
                }

                output.Write(buffer, 0, bytesRead);
            }

            return output.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static byte[] CopyBounded(ReadOnlySpan<byte> data, int maxDecompressedSize)
    {
        if (data.Length > maxDecompressedSize)
        {
            throw new InvalidDataException("Decompressed data exceeds the maximum allowed size.");
        }

        return data.ToArray();
    }
}
