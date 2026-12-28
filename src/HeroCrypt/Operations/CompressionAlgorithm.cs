namespace HeroCrypt.Operations;

/// <summary>
/// Compression algorithms.
/// </summary>
/// <remarks>
/// <para>
/// OpenPGP (RFC 4880) uses compression to reduce message size and
/// remove patterns that could aid cryptanalysis.
/// </para>
/// <para>
/// All four RFC 4880 compression algorithms (<see cref="Uncompressed"/>, <see cref="Zip"/>,
/// <see cref="Zlib"/>, and <see cref="Bzip2"/>) are implemented across all target frameworks
/// in <see cref="Primitives.Compression.CompressionCore"/>.
/// </para>
/// </remarks>
public enum CompressionAlgorithm : byte
{
    /// <summary>
    /// Uncompressed - no compression applied.
    /// </summary>
    /// <remarks>
    /// <para>Used when compression is disabled or data is already compressed.</para>
    /// </remarks>
    [PgpAlgorithmId(0, Rfc = "RFC 4880")]
    Uncompressed = 0,

    /// <summary>
    /// ZIP - DEFLATE without zlib header (RFC 1951).
    /// </summary>
    /// <remarks>
    /// <para><b>Standard:</b> RFC 1951 (raw DEFLATE)</para>
    /// <para><b>Implementation:</b> <see cref="Primitives.Compression.DeflateCompression"/></para>
    /// <para>Most widely supported compression in OpenPGP.</para>
    /// </remarks>
    [PgpAlgorithmId(1, Rfc = "RFC 4880")]
    Zip = 1,

    /// <summary>
    /// ZLIB - DEFLATE with zlib header (RFC 1950).
    /// </summary>
    /// <remarks>
    /// <para><b>Standard:</b> RFC 1950</para>
    /// <para><b>Implementation:</b> <see cref="Primitives.Compression.ZlibCompression"/></para>
    /// <para>Recommended over ZIP for better error detection (includes Adler-32 checksum).</para>
    /// </remarks>
    [PgpAlgorithmId(2, Rfc = "RFC 4880")]
    Zlib = 2,

    /// <summary>
    /// BZIP2 - Burrows-Wheeler compression.
    /// </summary>
    /// <remarks>
    /// <para><b>Implementation:</b> Pure-managed <see cref="Primitives.Compression.Bzip2Compression"/></para>
    /// <para>Better compression ratio than DEFLATE but slower.</para>
    /// </remarks>
    [PgpAlgorithmId(3, Rfc = "RFC 4880")]
    Bzip2 = 3,
}
