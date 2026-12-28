using System.IO.Compression;
using HeroCrypt.Primitives.Compression;

namespace HeroCrypt.Primitives.OpenPgp;

/// <summary>
/// Represents a Compressed Data Packet (Tag 8) as defined in RFC 4880 Section 5.6.
/// </summary>
/// <remarks>
/// <para>
/// A Compressed Data Packet contains compressed data. The body of this packet
/// consists of one octet specifying the compression algorithm, followed by the
/// compressed data.
/// </para>
/// <para>
/// <b>Wire format:</b>
/// <code>
/// +----------+-------------------+
/// | Algorithm|  Compressed Data  |
/// |   1 B    |    variable       |
/// +----------+-------------------+
/// </code>
/// </para>
/// <para>
/// The compressed data, when decompressed, yields one or more OpenPGP packets
/// that make up the message body.
/// </para>
/// </remarks>
public readonly struct PgpCompressedDataPacket : IEquatable<PgpCompressedDataPacket>
{
    /// <summary>
    /// Gets the compression algorithm used.
    /// </summary>
    public PgpCompressionAlgorithm Algorithm { get; }

    /// <summary>
    /// Gets the compressed data (or uncompressed data if algorithm is Uncompressed).
    /// </summary>
    public ReadOnlyMemory<byte> CompressedData { get; }

    /// <summary>
    /// Initializes a new Compressed Data packet.
    /// </summary>
    /// <param name="algorithm">The compression algorithm.</param>
    /// <param name="compressedData">The compressed data.</param>
    public PgpCompressedDataPacket(PgpCompressionAlgorithm algorithm, ReadOnlyMemory<byte> compressedData)
    {
        Algorithm = algorithm;
        CompressedData = compressedData;
    }

    /// <summary>
    /// Creates a Compressed Data packet by compressing the given data.
    /// </summary>
    /// <param name="data">The data to compress.</param>
    /// <param name="algorithm">The compression algorithm to use.</param>
    /// <param name="compressionLevel">The compression level (default: Optimal).</param>
    /// <returns>A new Compressed Data packet.</returns>
    /// <exception cref="NotSupportedException">If the compression algorithm is not supported.</exception>
    public static PgpCompressedDataPacket Create(
        ReadOnlySpan<byte> data,
        PgpCompressionAlgorithm algorithm,
        CompressionLevel compressionLevel = CompressionLevel.Optimal)
    {
        byte[] compressedData = algorithm switch
        {
            PgpCompressionAlgorithm.Uncompressed => data.ToArray(),
            PgpCompressionAlgorithm.Zip => DeflateCompression.Compress(data, compressionLevel),
            PgpCompressionAlgorithm.Zlib => ZlibCompression.Compress(data, compressionLevel),
            PgpCompressionAlgorithm.BZip2 => Bzip2Compression.Compress(data, compressionLevel),
            _ => throw new NotSupportedException($"Unknown compression algorithm: {algorithm}"),
        };

        return new PgpCompressedDataPacket(algorithm, compressedData);
    }

    /// <summary>
    /// Decompresses the data contained in this packet.
    /// </summary>
    /// <returns>The decompressed data.</returns>
    /// <exception cref="NotSupportedException">If the compression algorithm is not supported.</exception>
    /// <exception cref="InvalidDataException">If the compressed data is invalid or exceeds the output limit.</exception>
    public byte[] Decompress() => Decompress(PgpPacketReader.DefaultMaxPacketSize);

    /// <summary>
    /// Decompresses this packet with a caller-defined output limit.
    /// </summary>
    /// <param name="maxDecompressedSize">Maximum allowed output size in bytes.</param>
    /// <returns>The decompressed data.</returns>
    /// <exception cref="InvalidDataException">If the output exceeds the limit.</exception>
    public byte[] Decompress(int maxDecompressedSize)
    {
#if NET7_0_OR_GREATER
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxDecompressedSize);
#else
        if (maxDecompressedSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDecompressedSize));
        }
#endif

        return Algorithm switch
        {
            PgpCompressionAlgorithm.Uncompressed => CopyUncompressed(maxDecompressedSize),
            PgpCompressionAlgorithm.Zip => DeflateCompression.Decompress(CompressedData.Span, maxDecompressedSize),
            PgpCompressionAlgorithm.Zlib => ZlibCompression.Decompress(CompressedData.Span, maxDecompressedSize),
            PgpCompressionAlgorithm.BZip2 => Bzip2Compression.Decompress(CompressedData.Span, maxDecompressedSize),
            _ => throw new NotSupportedException($"Unknown compression algorithm: {Algorithm}"),
        };
    }

    private byte[] CopyUncompressed(int maxDecompressedSize)
    {
        if (CompressedData.Length > maxDecompressedSize)
        {
            throw new InvalidDataException("Decompressed data exceeds the maximum allowed size.");
        }

        return CompressedData.ToArray();
    }

    /// <summary>
    /// Reads a Compressed Data packet from a span.
    /// </summary>
    /// <param name="source">The source span containing packet body data.</param>
    /// <returns>The parsed Compressed Data packet.</returns>
    /// <exception cref="ArgumentException">If the source is too short.</exception>
    public static PgpCompressedDataPacket Read(ReadOnlySpan<byte> source)
    {
        if (!TryRead(source, out var packet, out var error))
        {
            throw new ArgumentException(error, nameof(source));
        }

        return packet;
    }

    /// <summary>
    /// Tries to read a Compressed Data packet from a span.
    /// </summary>
    /// <param name="source">The source span containing packet body data.</param>
    /// <param name="packet">The parsed packet if successful.</param>
    /// <param name="error">Error message if parsing failed.</param>
    /// <returns>True if the packet was parsed successfully.</returns>
    public static bool TryRead(ReadOnlySpan<byte> source, out PgpCompressedDataPacket packet, out string error)
    {
        packet = default;

        if (source.Length < 1)
        {
            error = "Source too short for Compressed Data packet. Need at least 1 byte for algorithm.";
            return false;
        }

        var algorithm = (PgpCompressionAlgorithm)source[0];
        var compressedData = source.Slice(1).ToArray();

        packet = new PgpCompressedDataPacket(algorithm, compressedData);
        error = string.Empty;
        return true;
    }

    /// <summary>
    /// Gets the encoded length of this packet's body.
    /// </summary>
    /// <returns>The number of bytes needed to encode the packet body.</returns>
    public int GetEncodedLength()
    {
        return 1 + CompressedData.Length;
    }

    /// <summary>
    /// Writes the packet body to a span.
    /// </summary>
    /// <param name="destination">The destination span.</param>
    /// <returns>The number of bytes written.</returns>
    /// <exception cref="ArgumentException">If the destination is too small.</exception>
    public int Write(Span<byte> destination)
    {
        int encodedLength = GetEncodedLength();
        if (destination.Length < encodedLength)
        {
            throw new ArgumentException($"Destination too small. Need {encodedLength} bytes.", nameof(destination));
        }

        destination[0] = (byte)Algorithm;
        CompressedData.Span.CopyTo(destination.Slice(1));

        return encodedLength;
    }

    /// <summary>
    /// Tries to write the packet body to a span.
    /// </summary>
    /// <param name="destination">The destination span.</param>
    /// <param name="bytesWritten">The number of bytes written if successful.</param>
    /// <returns>True if the write was successful; false if the destination is too small.</returns>
    public bool TryWrite(Span<byte> destination, out int bytesWritten)
    {
        bytesWritten = 0;
        int encodedLength = GetEncodedLength();
        if (destination.Length < encodedLength)
        {
            return false;
        }

        bytesWritten = Write(destination);
        return true;
    }

    /// <summary>
    /// Writes the packet body to a byte array.
    /// </summary>
    /// <returns>The encoded packet body.</returns>
    public byte[] ToArray()
    {
        byte[] result = new byte[GetEncodedLength()];
        Write(result);
        return result;
    }

    /// <summary>
    /// Writes the complete packet (including header) using the specified writer.
    /// </summary>
    /// <param name="writer">The packet writer.</param>
    /// <param name="format">The packet format to use (default: New).</param>
    public void WriteTo(PgpPacketWriter writer, PgpPacketFormat format = PgpPacketFormat.New)
    {
        byte[] body = ToArray();
        writer.WritePacket(PgpPacketTag.CompressedData, body, format);
    }

    /// <summary>
    /// Returns a string representation of this packet.
    /// </summary>
    public override string ToString()
    {
        return $"CompressedData({Algorithm}, {CompressedData.Length} bytes)";
    }

    /// <inheritdoc />
    public bool Equals(PgpCompressedDataPacket other)
    {
        return Algorithm == other.Algorithm
            && CompressedData.Span.SequenceEqual(other.CompressedData.Span);
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is PgpCompressedDataPacket other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        unchecked
        {
            int hash = 17;
            hash = hash * 31 + Algorithm.GetHashCode();
            foreach (var b in CompressedData.Span)
            {
                hash = hash * 31 + b;
            }

            return hash;
        }
    }

    /// <summary>
    /// Equality operator.
    /// </summary>
    public static bool operator ==(PgpCompressedDataPacket left, PgpCompressedDataPacket right) => left.Equals(right);

    /// <summary>
    /// Inequality operator.
    /// </summary>
    public static bool operator !=(PgpCompressedDataPacket left, PgpCompressedDataPacket right) => !left.Equals(right);
}
