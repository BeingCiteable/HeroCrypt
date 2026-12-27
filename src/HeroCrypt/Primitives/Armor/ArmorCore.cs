using System.Buffers;
using System.Text;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.Crc24;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Armor;

/// <summary>
/// OpenPGP ASCII Armor encoding implementation as specified in RFC 4880 Section 6.
/// </summary>
/// <remarks>
/// ASCII Armor is used to convert binary OpenPGP data into a printable ASCII format
/// suitable for transmission via email or other text-based channels.
/// </remarks>
internal sealed class ArmorCore
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="ArmorCore"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public ArmorCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Maximum line length for Base64 data (RFC 4880 recommends 76 characters).
    /// </summary>
    public const int MAX_LINE_LENGTH = 76;

    private const string ARMOR_BEGIN = "-----BEGIN PGP ";
    private const string ARMOR_END = "-----END PGP ";
    private const string ARMOR_SUFFIX = "-----";

#if NET8_0_OR_GREATER
    private static readonly SearchValues<char> LineBreakChars = SearchValues.Create("\r\n");

    private static readonly SearchValues<char> Base64Chars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");

    private static readonly SearchValues<char> Base64BodyChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \t");
#endif

    /// <summary>
    /// Encodes binary data into ASCII Armor format.
    /// </summary>
    /// <param name="data">The binary data to encode.</param>
    /// <param name="armorType">The type of armor (e.g., MESSAGE, PUBLIC KEY BLOCK).</param>
    /// <param name="headers">Optional armor headers (key-value pairs).</param>
    /// <returns>The ASCII Armored string.</returns>
    public string Encode(ReadOnlySpan<byte> data, ArmorType armorType, IDictionary<string, string>? headers = null)
    {
        var sb = new StringBuilder();
        var typeName = GetArmorTypeName(armorType);

        // Header line
        sb.Append(ARMOR_BEGIN).Append(typeName).AppendLine(ARMOR_SUFFIX);

        // Optional headers
        if (headers != null && headers.Count > 0)
        {
            foreach (var kvp in headers)
            {
                sb.Append(kvp.Key).Append(": ").AppendLine(kvp.Value);
            }
        }

        // Blank line separating headers from data
        sb.AppendLine();

        // Base64-encoded data with line wrapping
#if NET8_0_OR_GREATER
        var base64 = Convert.ToBase64String(data);
#else
        var base64 = Convert.ToBase64String(data.ToArray());
#endif
        for (var i = 0; i < base64.Length; i += MAX_LINE_LENGTH)
        {
            var lineLength = Math.Min(MAX_LINE_LENGTH, base64.Length - i);
#if NET8_0_OR_GREATER
            sb.Append(base64.AsSpan(i, lineLength)).AppendLine();
#else
            sb.AppendLine(base64.Substring(i, lineLength));
#endif
        }

        // CRC24 checksum
        var crc24Core = new Crc24Core(policy);
        var crc = crc24Core.Compute(data);
#if NET8_0_OR_GREATER
        Span<byte> crcBytes =
        [
            (byte)((crc >> 16) & 0xFF),
            (byte)((crc >> 8) & 0xFF),
            (byte)(crc & 0xFF)
        ];
        Span<char> crcChars = stackalloc char[4];
        Convert.TryToBase64Chars(crcBytes, crcChars, out _);
        sb.Append('=').Append(crcChars).AppendLine();
#else
        var crcBytes = new byte[3];
        crcBytes[0] = (byte)((crc >> 16) & 0xFF);
        crcBytes[1] = (byte)((crc >> 8) & 0xFF);
        crcBytes[2] = (byte)(crc & 0xFF);
        sb.Append('=').AppendLine(Convert.ToBase64String(crcBytes));
#endif

        // Tail line
        sb.Append(ARMOR_END).Append(typeName).Append(ARMOR_SUFFIX);

        return sb.ToString();
    }

    /// <summary>
    /// Decodes ASCII Armor format back to binary data.
    /// </summary>
    /// <param name="armoredText">The ASCII Armored text.</param>
    /// <returns>The decoded result including data, type, and headers.</returns>
    /// <exception cref="FormatException">If the armor format is invalid.</exception>
    public ArmorDecodeResult Decode(string armoredText)
    {
        return DecodeCore(armoredText, requireChecksum: false);
    }

    private ArmorDecodeResult DecodeCore(string armoredText, bool requireChecksum)
    {
        ArgumentHelper.ThrowIfNull(armoredText);

        var lines = new LineReader(armoredText.AsSpan());

        // Skip leading empty lines
        ReadOnlySpan<char> headerLine = default;
        var foundHeader = false;
        while (lines.TryReadLine(out var rawLine))
        {
            var trimmed = rawLine.Trim();
            if (!trimmed.IsEmpty)
            {
                headerLine = trimmed;
                foundHeader = true;
                break;
            }
        }

        if (!foundHeader)
        {
            throw new FormatException("No armor header found.");
        }

        // Parse header line
        if (!headerLine.StartsWith(ARMOR_BEGIN.AsSpan(), StringComparison.Ordinal) ||
            !headerLine.EndsWith(ARMOR_SUFFIX.AsSpan(), StringComparison.Ordinal))
        {
            throw new FormatException("Invalid armor header: " + headerLine.ToString());
        }

        var typeNameSpan = headerLine.Slice(
            ARMOR_BEGIN.Length,
            headerLine.Length - ARMOR_BEGIN.Length - ARMOR_SUFFIX.Length);
        var armorType = ParseArmorType(typeNameSpan);

        // Parse optional headers
        var headers = new Dictionary<string, string>();
        var foundBlankSeparator = false;
        while (lines.TryReadLine(out var rawLine))
        {
            var line = rawLine.Trim();
            if (line.IsEmpty)
            {
                foundBlankSeparator = true;
                break;
            }

            if (line.StartsWith(ARMOR_END.AsSpan(), StringComparison.Ordinal))
            {
                throw new FormatException("Missing blank line separator before armor end marker.");
            }

            var colonIndex = line.IndexOf(':');
            if (colonIndex <= 0)
            {
                throw new FormatException("Invalid armor header line: " + line.ToString());
            }

            var keySpan = line.Slice(0, colonIndex).Trim();
            var valueSpan = line.Slice(colonIndex + 1).Trim();
            if (keySpan.IsEmpty)
            {
                throw new FormatException("Invalid armor header line: " + line.ToString());
            }

            headers[keySpan.ToString()] = valueSpan.ToString();
        }

        if (!foundBlankSeparator)
        {
            throw new FormatException("Missing blank line separating armor headers from body.");
        }

        // Parse Base64 data and optional CRC24 (RFC 9580 Section 6.2 omits CRC24 for v6)
        var base64Builder = new StringBuilder();
        Span<byte> crcBytes = stackalloc byte[3];
        var hasCrc = false;
        var foundEnd = false;

        while (lines.TryReadLine(out var rawLine))
        {
            var line = rawLine.Trim();

            // Check for tail line
            if (line.StartsWith(ARMOR_END.AsSpan(), StringComparison.Ordinal))
            {
                if (!line.EndsWith(ARMOR_SUFFIX.AsSpan(), StringComparison.Ordinal))
                {
                    throw new FormatException("Malformed armor end marker: " + line.ToString());
                }

                var endTypeName = line.Slice(
                    ARMOR_END.Length,
                    line.Length - ARMOR_END.Length - ARMOR_SUFFIX.Length);
                if (!typeNameSpan.Equals(endTypeName, StringComparison.Ordinal))
                {
                    throw new FormatException("Mismatched armor end marker: expected '" + typeNameSpan.ToString() + "', found '" + endTypeName.ToString() + "'.");
                }

                foundEnd = true;
                break;
            }

            // Check for CRC line (must be exactly '=' + 4 Base64 chars decoding to 3 bytes, at most once)
            if (!line.IsEmpty && line[0] == '=')
            {
                if (hasCrc)
                {
                    throw new FormatException("Duplicate CRC24 line in armor.");
                }

                if (line.Length != 5)
                {
                    throw new FormatException("Invalid CRC24 line: " + line.ToString());
                }

                var crcPayload = line.Slice(1);
#if NET8_0_OR_GREATER
                if (crcPayload.IndexOfAnyExcept(Base64Chars) >= 0 ||
                    !Convert.TryFromBase64Chars(crcPayload, crcBytes, out var crcLen) ||
                    crcLen != 3)
                {
                    throw new FormatException("Invalid CRC24 line: " + line.ToString());
                }
#else
                byte[] decodedCrc;
                try
                {
                    decodedCrc = Convert.FromBase64String(crcPayload.ToString());
                }
                catch (FormatException)
                {
                    throw new FormatException($"Invalid CRC24 line: {line.ToString()}");
                }

                if (decodedCrc.Length != 3)
                {
                    throw new FormatException($"Invalid CRC24 line: {line.ToString()}");
                }

                decodedCrc.CopyTo(crcBytes);
#endif
                hasCrc = true;
                continue;
            }

            // Skip empty lines in data section
            if (!line.IsEmpty)
            {
                if (hasCrc)
                {
                    throw new FormatException("Unexpected data after CRC24 line in armor.");
                }

#if NET8_0_OR_GREATER
                if (line.IndexOfAnyExcept(Base64BodyChars) >= 0)
                {
                    throw new FormatException("Invalid Base64 data in armor.");
                }
#endif
#if NET8_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                base64Builder.Append(line);
#else
                base64Builder.Append(line.ToString());
#endif
            }
        }

        if (!foundEnd)
        {
            throw new FormatException("Missing armor end marker.");
        }

        // Reject trailing non-whitespace content after the end marker
        while (lines.TryReadLine(out var trailingLine))
        {
            if (!trailingLine.Trim().IsEmpty)
            {
                throw new FormatException("Unexpected trailing data after armor end marker.");
            }
        }

        // Decode Base64 data
        byte[] data;
        try
        {
            data = Convert.FromBase64String(base64Builder.ToString());
        }
        catch (FormatException ex)
        {
            throw new FormatException("Invalid Base64 data in armor.", ex);
        }

        // Verify CRC24 if present (or required)
        if (!hasCrc)
        {
            if (requireChecksum)
            {
                throw new FormatException("Missing CRC24 checksum in armor.");
            }
        }
        else
        {
            var crc24Core = new Crc24Core(policy);
            if (!crc24Core.Verify(crcBytes, data))
            {
                throw new FormatException("CRC24 checksum verification failed.");
            }
        }

        return new ArmorDecodeResult
        {
            Data = data,
            Type = armorType,
            Headers = headers
        };
    }

    private ref struct LineReader
    {
        private ReadOnlySpan<char> remaining;
        private bool finished;

        internal LineReader(ReadOnlySpan<char> text)
        {
            remaining = text;
            finished = false;
        }

        internal bool TryReadLine(out ReadOnlySpan<char> line)
        {
            if (finished)
            {
                line = default;
                return false;
            }

#if NET8_0_OR_GREATER
            var idx = remaining.IndexOfAny(LineBreakChars);
#else
            var idx = remaining.IndexOfAny('\r', '\n');
#endif
            if (idx < 0)
            {
                line = remaining;
                remaining = default;
                finished = true;
                return true;
            }

            line = remaining.Slice(0, idx);
            var advance = (remaining[idx] == '\r' && idx + 1 < remaining.Length && remaining[idx + 1] == '\n') ? 2 : 1;
            remaining = remaining.Slice(idx + advance);
            return true;
        }
    }

    /// <summary>
    /// Verifies that the armored text is well-formed and contains a valid CRC24 checksum.
    /// </summary>
    /// <param name="armoredText">The ASCII Armored text.</param>
    /// <returns>True if the armor is valid and its CRC24 checksum matches; otherwise false.</returns>
    public bool VerifyChecksum(string armoredText)
    {
        try
        {
            DecodeCore(armoredText, requireChecksum: true);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>
    /// Gets the armor type name string for encoding.
    /// </summary>
    private static string GetArmorTypeName(ArmorType type) => type switch
    {
        ArmorType.Message => "MESSAGE",
        ArmorType.PublicKey => "PUBLIC KEY BLOCK",
        ArmorType.PrivateKey => "PRIVATE KEY BLOCK",
        ArmorType.Signature => "SIGNATURE",
        ArmorType.SignedMessage => "SIGNED MESSAGE",
        _ => throw new ArgumentException($"Unknown armor type: {type}", nameof(type))
    };

    /// <summary>
    /// Parses the armor type name span.
    /// </summary>
    private static ArmorType ParseArmorType(ReadOnlySpan<char> typeName)
    {
        if (typeName.Equals("MESSAGE".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return ArmorType.Message;
        }

        if (typeName.Equals("PUBLIC KEY BLOCK".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return ArmorType.PublicKey;
        }

        if (typeName.Equals("PRIVATE KEY BLOCK".AsSpan(), StringComparison.OrdinalIgnoreCase) ||
            typeName.Equals("SECRET KEY BLOCK".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return ArmorType.PrivateKey;
        }

        if (typeName.Equals("SIGNATURE".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return ArmorType.Signature;
        }

        if (typeName.Equals("SIGNED MESSAGE".AsSpan(), StringComparison.OrdinalIgnoreCase))
        {
            return ArmorType.SignedMessage;
        }

        throw new FormatException("Unknown armor type: " + typeName.ToString());
    }
}

/// <summary>
/// Types of OpenPGP ASCII Armor.
/// </summary>
public enum ArmorType
{
    /// <summary>Encrypted message.</summary>
    Message,

    /// <summary>Public key block.</summary>
    PublicKey,

    /// <summary>Private (secret) key block.</summary>
    PrivateKey,

    /// <summary>Detached signature.</summary>
    Signature,

    /// <summary>Cleartext signed message.</summary>
    SignedMessage
}

/// <summary>
/// Result of decoding ASCII Armor.
/// </summary>
public sealed class ArmorDecodeResult
{
    /// <summary>The decoded binary data.</summary>
    public required byte[] Data { get; init; }

    /// <summary>The armor type.</summary>
    public required ArmorType Type { get; init; }

    /// <summary>The armor headers (if any).</summary>
    public required IDictionary<string, string> Headers { get; init; }
}
