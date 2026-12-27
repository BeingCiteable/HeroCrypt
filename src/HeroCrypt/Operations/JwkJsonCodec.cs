using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Security;
#if NET8_0_OR_GREATER
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// Holds parsed JWK members with zeroizable UTF-8 buffers for all private key parameters.
/// </summary>
internal sealed class ParsedJwk : IDisposable
{
    internal string? Kty { get; set; }
    internal string? Crv { get; set; }
    internal string? Alg { get; set; }
    internal string? Use { get; set; }
    internal string? Kid { get; set; }
    internal string? X { get; set; }
    internal string? Y { get; set; }
    internal string? N { get; set; }
    internal string? E { get; set; }
    internal string? Pub { get; set; }
    internal bool HasOth { get; set; }

    internal byte[]? D { get; set; }
    internal byte[]? P { get; set; }
    internal byte[]? Q { get; set; }
    internal byte[]? Dp { get; set; }
    internal byte[]? Dq { get; set; }
    internal byte[]? Qi { get; set; }
    internal byte[]? Priv { get; set; }

    /// <summary>
    /// Securely clears all buffered private key UTF-8 payloads.
    /// </summary>
    public void Dispose()
    {
        ClearBuffer(D);
        D = null;
        ClearBuffer(P);
        P = null;
        ClearBuffer(Q);
        Q = null;
        ClearBuffer(Dp);
        Dp = null;
        ClearBuffer(Dq);
        Dq = null;
        ClearBuffer(Qi);
        Qi = null;
        ClearBuffer(Priv);
        Priv = null;
    }

    private static void ClearBuffer(byte[]? buffer)
    {
        if (buffer is not null)
        {
            SecureMemoryOperations.SecureClear(buffer);
        }
    }
}

/// <summary>
/// Strict, zero-extra-dependency RFC 8259 JSON and RFC 4648 §5 Base64Url codec for JWK interop.
/// Uses AOT-safe <c>Utf8JsonReader</c>/<c>Utf8JsonWriter</c> on .NET 8+ and a compact strict
/// RFC 8259 reader/writer on .NET Standard 2.0/2.1.
/// </summary>
internal static class JwkJsonCodec
{
    private const int MaxJsonDepth = 32;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

#if NET8_0_OR_GREATER
    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    private static readonly SearchValues<byte> Base64UrlBytes =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"u8);

    private static readonly SearchValues<byte> JsonWhitespaceBytes =
        SearchValues.Create(" \t\r\n"u8);

    private static readonly SearchValues<byte> JsonStringSpecialBytes =
        SearchValues.Create([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
            (byte)'"', (byte)'\\']);
#endif

    private static ReadOnlySpan<byte> Base64UrlAlphabet =>
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"u8;

    private static ReadOnlySpan<sbyte> Base64UrlDecodeMap =>
    [
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1,
        52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
        -1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
        15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, 63,
        -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1
    ];

    internal static int GetBase64UrlEncodedLength(int byteLength)
    {
        var fullGroups = byteLength / 3;
        var remainder = byteLength % 3;
        return (fullGroups * 4) + (remainder == 0 ? 0 : remainder + 1);
    }

    internal static string EncodeBase64Url(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return string.Empty;
        }

        var encodedLength = GetBase64UrlEncodedLength(bytes.Length);
        var buffer = ArrayPool<byte>.Shared.Rent(encodedLength);
        try
        {
            EncodeBase64UrlUtf8(bytes, buffer.AsSpan(0, encodedLength));
            return Encoding.ASCII.GetString(buffer, 0, encodedLength);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(buffer.AsSpan(0, encodedLength));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    internal static int EncodeBase64UrlUtf8(ReadOnlySpan<byte> bytes, Span<byte> destination)
    {
        var alphabet = Base64UrlAlphabet;
        var dst = 0;
        var i = 0;
        var fullLimit = bytes.Length - (bytes.Length % 3);

        while (i < fullLimit)
        {
            var b0 = bytes[i++];
            var b1 = bytes[i++];
            var b2 = bytes[i++];
            var triple = (b0 << 16) | (b1 << 8) | b2;

            destination[dst++] = alphabet[(triple >> 18) & 0x3F];
            destination[dst++] = alphabet[(triple >> 12) & 0x3F];
            destination[dst++] = alphabet[(triple >> 6) & 0x3F];
            destination[dst++] = alphabet[triple & 0x3F];
        }

        var remaining = bytes.Length - i;
        if (remaining == 1)
        {
            var b0 = bytes[i];
            destination[dst++] = alphabet[b0 >> 2];
            destination[dst++] = alphabet[(b0 & 0x03) << 4];
        }
        else if (remaining == 2)
        {
            var b0 = bytes[i];
            var b1 = bytes[i + 1];
            destination[dst++] = alphabet[b0 >> 2];
            destination[dst++] = alphabet[((b0 & 0x03) << 4) | (b1 >> 4)];
            destination[dst++] = alphabet[(b1 & 0x0F) << 2];
        }

        return dst;
    }

    internal static byte[] DecodeBase64UrlStrict(string value, string fieldName)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new CryptographicException($"JWK parameter '{fieldName}' cannot be empty.");
        }

        var utf8Length = value.Length;
#if NET8_0_OR_GREATER
        if ((utf8Length & 3) == 1)
        {
            // Preserve invalid-char error if non-ASCII, otherwise invalid-length error
            if (value.AsSpan().IndexOfAnyExcept(Base64UrlChars) >= 0)
            {
                foreach (var c in value)
                {
                    if (c > 0x7F)
                    {
                        throw new CryptographicException($"JWK parameter '{fieldName}' contains invalid Base64Url characters.");
                    }
                }
            }

            throw new CryptographicException($"JWK parameter '{fieldName}' has an invalid Base64Url length.");
        }

        if (value.AsSpan().IndexOfAnyExcept(Base64UrlChars) >= 0)
        {
            throw new CryptographicException($"JWK parameter '{fieldName}' contains invalid Base64Url characters.");
        }

        byte[]? rented = null;
        Span<byte> ascii = utf8Length <= 512
            ? stackalloc byte[utf8Length]
            : (rented = ArrayPool<byte>.Shared.Rent(utf8Length)).AsSpan(0, utf8Length);
        try
        {
            for (var i = 0; i < value.Length; i++)
            {
                ascii[i] = (byte)value[i];
            }

            return DecodeBase64UrlValidated(ascii, fieldName);
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
#else
        byte[]? rented = null;
        Span<byte> ascii = utf8Length <= 512
            ? stackalloc byte[utf8Length]
            : (rented = ArrayPool<byte>.Shared.Rent(utf8Length)).AsSpan(0, utf8Length);
        try
        {
            for (var i = 0; i < value.Length; i++)
            {
                var c = value[i];
                if (c > 0x7F)
                {
                    throw new CryptographicException($"JWK parameter '{fieldName}' contains invalid Base64Url characters.");
                }

                ascii[i] = (byte)c;
            }

            return DecodeBase64UrlStrict(ascii, fieldName);
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
#endif
    }

    internal static byte[] DecodeBase64UrlStrict(ReadOnlySpan<byte> base64UrlUtf8, string fieldName)
    {
        if (base64UrlUtf8.IsEmpty)
        {
            throw new CryptographicException($"JWK parameter '{fieldName}' cannot be empty.");
        }

        var len = base64UrlUtf8.Length;
        var rem = len & 3;
        if (rem == 1)
        {
            throw new CryptographicException($"JWK parameter '{fieldName}' has an invalid Base64Url length.");
        }

#if NET8_0_OR_GREATER
        if (base64UrlUtf8.IndexOfAnyExcept(Base64UrlBytes) >= 0)
        {
            throw new CryptographicException($"JWK parameter '{fieldName}' contains invalid Base64Url characters.");
        }

        return DecodeBase64UrlValidated(base64UrlUtf8, fieldName);
    }

    private static byte[] DecodeBase64UrlValidated(ReadOnlySpan<byte> base64UrlUtf8, string fieldName)
    {
        var len = base64UrlUtf8.Length;
        var rem = len & 3;
        var map = Base64UrlDecodeMap;
        var outputLength = ((len >> 2) * 3) + (rem == 0 ? 0 : rem - 1);
        var output = new byte[outputLength];

        var src = 0;
        var dst = 0;
        var fullLimit = len - rem;

        try
        {
            while (src < fullLimit)
            {
                var c0 = (int)map[base64UrlUtf8[src++]];
                var c1 = (int)map[base64UrlUtf8[src++]];
                var c2 = (int)map[base64UrlUtf8[src++]];
                var c3 = (int)map[base64UrlUtf8[src++]];

                var triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
                output[dst++] = (byte)(triple >> 16);
                output[dst++] = (byte)(triple >> 8);
                output[dst++] = (byte)triple;
            }

            if (rem == 2)
            {
                var c0 = (int)map[base64UrlUtf8[src++]];
                var c1 = (int)map[base64UrlUtf8[src]];
                if ((c1 & 0x0F) != 0)
                {
                    throw new CryptographicException(
                        $"JWK parameter '{fieldName}' contains non-canonical Base64Url trailing bits.");
                }

                output[dst] = (byte)((c0 << 2) | (c1 >> 4));
            }
            else if (rem == 3)
            {
                var c0 = (int)map[base64UrlUtf8[src++]];
                var c1 = (int)map[base64UrlUtf8[src++]];
                var c2 = (int)map[base64UrlUtf8[src]];
                if ((c2 & 0x03) != 0)
                {
                    throw new CryptographicException(
                        $"JWK parameter '{fieldName}' contains non-canonical Base64Url trailing bits.");
                }

                output[dst++] = (byte)((c0 << 2) | (c1 >> 4));
                output[dst] = (byte)(((c1 & 0x0F) << 4) | (c2 >> 2));
            }

            return output;
        }
        catch
        {
            SecureMemoryOperations.SecureClear(output);
            throw;
        }
    }
#else
        var map = Base64UrlDecodeMap;
        var outputLength = ((len >> 2) * 3) + (rem == 0 ? 0 : rem - 1);
        var output = new byte[outputLength];

        var src = 0;
        var dst = 0;
        var fullLimit = len - rem;

        try
        {
            while (src < fullLimit)
            {
                var c0 = DecodeBase64UrlChar(base64UrlUtf8[src++], map, fieldName);
                var c1 = DecodeBase64UrlChar(base64UrlUtf8[src++], map, fieldName);
                var c2 = DecodeBase64UrlChar(base64UrlUtf8[src++], map, fieldName);
                var c3 = DecodeBase64UrlChar(base64UrlUtf8[src++], map, fieldName);

                var triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
                output[dst++] = (byte)(triple >> 16);
                output[dst++] = (byte)(triple >> 8);
                output[dst++] = (byte)triple;
            }

            if (rem == 2)
            {
                var c0 = DecodeBase64UrlChar(base64UrlUtf8[src++], map, fieldName);
                var c1 = DecodeBase64UrlChar(base64UrlUtf8[src], map, fieldName);
                if ((c1 & 0x0F) != 0)
                {
                    throw new CryptographicException(
                        $"JWK parameter '{fieldName}' contains non-canonical Base64Url trailing bits.");
                }

                output[dst] = (byte)((c0 << 2) | (c1 >> 4));
            }
            else if (rem == 3)
            {
                var c0 = DecodeBase64UrlChar(base64UrlUtf8[src++], map, fieldName);
                var c1 = DecodeBase64UrlChar(base64UrlUtf8[src++], map, fieldName);
                var c2 = DecodeBase64UrlChar(base64UrlUtf8[src], map, fieldName);
                if ((c2 & 0x03) != 0)
                {
                    throw new CryptographicException(
                        $"JWK parameter '{fieldName}' contains non-canonical Base64Url trailing bits.");
                }

                output[dst++] = (byte)((c0 << 2) | (c1 >> 4));
                output[dst] = (byte)(((c1 & 0x0F) << 4) | (c2 >> 2));
            }

            return output;
        }
        catch
        {
            SecureMemoryOperations.SecureClear(output);
            throw;
        }
    }
#endif

    internal static ParsedJwk ParseJwk(string jwkJson)
    {
#if NET8_0_OR_GREATER
        ArgumentNullException.ThrowIfNull(jwkJson);
#else
        if (jwkJson is null)
        {
            throw new ArgumentNullException(nameof(jwkJson));
        }
#endif

        if (jwkJson.Length == 0)
        {
            throw new ArgumentException("JWK JSON cannot be empty.", nameof(jwkJson));
        }

        byte[] utf8;
        try
        {
            utf8 = StrictUtf8.GetBytes(jwkJson);
        }
        catch (EncoderFallbackException ex)
        {
            throw new CryptographicException("JWK JSON contains invalid Unicode surrogate code units.", ex);
        }

        try
        {
            return ParseJwk(utf8);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(utf8);
        }
    }

    internal static ParsedJwk ParseJwk(ReadOnlySpan<byte> jwkUtf8)
    {
        if (jwkUtf8.IsEmpty)
        {
            throw new ArgumentException("JWK JSON cannot be empty.", nameof(jwkUtf8));
        }

        // RFC 8259 §8.1 forbids UTF-8 BOM
        if (jwkUtf8.Length >= 3 && jwkUtf8[0] == 0xEF && jwkUtf8[1] == 0xBB && jwkUtf8[2] == 0xBF)
        {
            throw new CryptographicException("JWK JSON must not start with a UTF-8 byte order mark (BOM).");
        }

#if NET8_0_OR_GREATER
        if (!Utf8.IsValid(jwkUtf8))
        {
            throw new CryptographicException("JWK JSON contains invalid UTF-8 byte sequences.");
        }

        return ParseJwkNet8(jwkUtf8);
#else
        return ParseJwkManaged(jwkUtf8);
#endif
    }

    internal static ParsedJwk ParseJwkManaged(ReadOnlySpan<byte> jwkUtf8)
    {
        if (jwkUtf8.IsEmpty)
        {
            throw new ArgumentException("JWK JSON cannot be empty.", nameof(jwkUtf8));
        }

        if (jwkUtf8.Length >= 3 && jwkUtf8[0] == 0xEF && jwkUtf8[1] == 0xBB && jwkUtf8[2] == 0xBF)
        {
            throw new CryptographicException("JWK JSON must not start with a UTF-8 byte order mark (BOM).");
        }

        ValidateStrictUtf8(jwkUtf8);
        var parser = new StrictUtf8JsonParser(jwkUtf8);
        return parser.ParseRootObject();
    }

    internal static byte[] ComputeSha256(ReadOnlySpan<byte> data)
    {
#if NET8_0_OR_GREATER
        return SHA256.HashData(data);
#else
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(data.ToArray());
#endif
    }

#if !NET8_0_OR_GREATER
    private static int DecodeBase64UrlChar(byte b, ReadOnlySpan<sbyte> map, string fieldName)
    {
        if (b >= 128)
        {
            throw new CryptographicException($"JWK parameter '{fieldName}' contains invalid Base64Url characters.");
        }

        var value = map[b];
        if (value < 0)
        {
            throw new CryptographicException($"JWK parameter '{fieldName}' contains invalid Base64Url characters.");
        }

        return value;
    }
#endif

    private static bool IsSensitiveField(string propertyName) =>
        propertyName is "d" or "p" or "q" or "dp" or "dq" or "qi" or "priv";

    private static bool IsPublicStringField(string propertyName) =>
        propertyName is "kty" or "crv" or "alg" or "use" or "kid" or "x" or "y" or "n" or "e" or "pub";

    private static void AssignPublicField(ParsedJwk jwk, string propertyName, string value)
    {
        switch (propertyName)
        {
            case "kty": jwk.Kty = value; break;
            case "crv": jwk.Crv = value; break;
            case "alg": jwk.Alg = value; break;
            case "use": jwk.Use = value; break;
            case "kid": jwk.Kid = value; break;
            case "x": jwk.X = value; break;
            case "y": jwk.Y = value; break;
            case "n": jwk.N = value; break;
            case "e": jwk.E = value; break;
            case "pub": jwk.Pub = value; break;
            default: break;
        }
    }

    private static void AssignSensitiveField(ParsedJwk jwk, string propertyName, byte[] value)
    {
        switch (propertyName)
        {
            case "d": jwk.D = value; break;
            case "p": jwk.P = value; break;
            case "q": jwk.Q = value; break;
            case "dp": jwk.Dp = value; break;
            case "dq": jwk.Dq = value; break;
            case "qi": jwk.Qi = value; break;
            case "priv": jwk.Priv = value; break;
            default: break;
        }
    }

#if NET8_0_OR_GREATER
    private static ParsedJwk ParseJwkNet8(ReadOnlySpan<byte> jwkUtf8)
    {
        var jwk = new ParsedJwk();
        try
        {
            var options = new JsonReaderOptions
            {
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false,
                MaxDepth = MaxJsonDepth
            };

            var reader = new Utf8JsonReader(jwkUtf8, options);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                throw new CryptographicException("JWK JSON must be a top-level JSON object.");
            }

            var seenKeys = new HashSet<string>(StringComparer.Ordinal);
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                {
                    if (reader.Read())
                    {
                        throw new CryptographicException("JWK JSON contains unexpected trailing content.");
                    }

                    return jwk;
                }

                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    throw new CryptographicException("Expected JSON property name in JWK object.");
                }

                var propertyName = reader.GetString()
                    ?? throw new CryptographicException("JSON property name cannot be null.");

                if (!seenKeys.Add(propertyName))
                {
                    throw new CryptographicException($"Duplicate JSON property '{propertyName}' in JWK object.");
                }

                if (!reader.Read())
                {
                    throw new CryptographicException($"Unexpected end of JSON while reading property '{propertyName}'.");
                }

                if (IsSensitiveField(propertyName))
                {
                    if (reader.TokenType != JsonTokenType.String)
                    {
                        throw new CryptographicException($"JWK parameter '{propertyName}' must be a JSON string.");
                    }

                    AssignSensitiveField(jwk, propertyName, ReadSensitiveStringBytes(ref reader));
                }
                else if (IsPublicStringField(propertyName))
                {
                    if (reader.TokenType != JsonTokenType.String)
                    {
                        throw new CryptographicException($"JWK parameter '{propertyName}' must be a JSON string.");
                    }

                    AssignPublicField(jwk, propertyName, reader.GetString()!);
                }
                else
                {
                    if (string.Equals(propertyName, "oth", StringComparison.Ordinal))
                    {
                        jwk.HasOth = true;
                    }

                    SkipAndValidateValueNet8(ref reader, depth: 1);
                }
            }

            throw new CryptographicException("Unexpected end of JWK JSON object.");
        }
        catch (JsonException ex)
        {
            jwk.Dispose();
            throw new CryptographicException("Invalid JWK JSON syntax.", ex);
        }
        catch (InvalidOperationException ex)
        {
            jwk.Dispose();
            throw new CryptographicException("Invalid JWK JSON value.", ex);
        }
        catch
        {
            jwk.Dispose();
            throw;
        }
    }

    private static byte[] ReadSensitiveStringBytes(ref Utf8JsonReader reader)
    {
        var rawLen = reader.HasValueSequence ? checked((int)reader.ValueSequence.Length) : reader.ValueSpan.Length;
        var temp = new byte[rawLen];
        try
        {
            var written = reader.CopyString(temp);
            if (written == rawLen)
            {
                var result = temp;
                temp = null!;
                return result;
            }

            var exact = new byte[written];
            Buffer.BlockCopy(temp, 0, exact, 0, written);
            return exact;
        }
        finally
        {
            if (temp is not null)
            {
                SecureMemoryOperations.SecureClear(temp);
            }
        }
    }

    private static void SkipAndValidateValueNet8(ref Utf8JsonReader reader, int depth)
    {
        if (depth > MaxJsonDepth)
        {
            throw new CryptographicException("JWK JSON exceeds maximum allowed nesting depth.");
        }

        switch (reader.TokenType)
        {
            case JsonTokenType.String:
                _ = reader.GetString();
                return;
            case JsonTokenType.Number:
            case JsonTokenType.True:
            case JsonTokenType.False:
            case JsonTokenType.Null:
                return;
            case JsonTokenType.StartArray:
                while (reader.Read())
                {
                    if (reader.TokenType == JsonTokenType.EndArray)
                    {
                        return;
                    }

                    SkipAndValidateValueNet8(ref reader, depth + 1);
                }

                throw new CryptographicException("Unterminated JSON array in JWK.");
            case JsonTokenType.StartObject:
                var nestedKeys = new HashSet<string>(StringComparer.Ordinal);
                while (reader.Read())
                {
                    if (reader.TokenType == JsonTokenType.EndObject)
                    {
                        return;
                    }

                    if (reader.TokenType != JsonTokenType.PropertyName)
                    {
                        throw new CryptographicException("Expected property name in nested JSON object.");
                    }

                    var key = reader.GetString()
                        ?? throw new CryptographicException("Nested JSON property name cannot be null.");

                    if (!nestedKeys.Add(key))
                    {
                        throw new CryptographicException($"Duplicate JSON property '{key}' in nested JWK object.");
                    }

                    if (!reader.Read())
                    {
                        throw new CryptographicException("Unexpected end of nested JSON object.");
                    }

                    SkipAndValidateValueNet8(ref reader, depth + 1);
                }

                throw new CryptographicException("Unterminated nested JSON object in JWK.");
            case JsonTokenType.None:
            case JsonTokenType.EndObject:
            case JsonTokenType.EndArray:
            case JsonTokenType.PropertyName:
            case JsonTokenType.Comment:
            default:
                throw new CryptographicException($"Unexpected JSON token '{reader.TokenType}' in JWK.");
        }
    }
#endif

    private static void ValidateStrictUtf8(ReadOnlySpan<byte> utf8)
    {
        var i = 0;
        while (i < utf8.Length)
        {
            var b0 = utf8[i];
            if (b0 <= 0x7F)
            {
                i++;
                continue;
            }

            if (b0 is >= 0xC2 and <= 0xDF)
            {
                if (i + 1 >= utf8.Length || (utf8[i + 1] & 0xC0) != 0x80)
                {
                    throw new CryptographicException("Invalid 2-byte UTF-8 sequence in JWK JSON.");
                }

                i += 2;
                continue;
            }

            if (b0 is >= 0xE0 and <= 0xEF)
            {
                if (i + 2 >= utf8.Length)
                {
                    throw new CryptographicException("Truncated 3-byte UTF-8 sequence in JWK JSON.");
                }

                var b1 = utf8[i + 1];
                var b2 = utf8[i + 2];
                if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80)
                {
                    throw new CryptographicException("Invalid 3-byte UTF-8 sequence in JWK JSON.");
                }

                // Reject overlong encodings (E0 80..9F) and UTF-16 surrogates (ED A0..BF)
                if ((b0 == 0xE0 && b1 < 0xA0) || (b0 == 0xED && b1 >= 0xA0))
                {
                    throw new CryptographicException("Non-canonical or surrogate UTF-8 sequence in JWK JSON.");
                }

                i += 3;
                continue;
            }

            if (b0 is >= 0xF0 and <= 0xF4)
            {
                if (i + 3 >= utf8.Length)
                {
                    throw new CryptographicException("Truncated 4-byte UTF-8 sequence in JWK JSON.");
                }

                var b1 = utf8[i + 1];
                var b2 = utf8[i + 2];
                var b3 = utf8[i + 3];
                if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80)
                {
                    throw new CryptographicException("Invalid 4-byte UTF-8 sequence in JWK JSON.");
                }

                // Reject overlong encodings (F0 80..8F) and > U+10FFFF (F4 90..BF)
                if ((b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 > 0x8F))
                {
                    throw new CryptographicException("Out-of-range or overlong 4-byte UTF-8 sequence in JWK JSON.");
                }

                i += 4;
                continue;
            }

            throw new CryptographicException("Invalid UTF-8 lead byte in JWK JSON.");
        }
    }

    private ref struct StrictUtf8JsonParser
    {
        private readonly ReadOnlySpan<byte> data;
        private int pos;

        internal StrictUtf8JsonParser(ReadOnlySpan<byte> data)
        {
            this.data = data;
            pos = 0;
        }

        internal ParsedJwk ParseRootObject()
        {
            var jwk = new ParsedJwk();
            try
            {
                SkipWhitespace();
                if (pos >= data.Length || data[pos] != (byte)'{')
                {
                    throw new CryptographicException("JWK JSON must be a top-level JSON object.");
                }

                pos++;
                SkipWhitespace();

                var seenKeys = new HashSet<string>(StringComparer.Ordinal);
                if (pos < data.Length && data[pos] == (byte)'}')
                {
                    pos++;
                }
                else
                {
                    while (true)
                    {
                        SkipWhitespace();
                        if (pos >= data.Length || data[pos] != (byte)'"')
                        {
                            throw new CryptographicException("Expected JSON property name in JWK object.");
                        }

                        var propertyName = ParseStringToString();
                        if (!seenKeys.Add(propertyName))
                        {
                            throw new CryptographicException($"Duplicate JSON property '{propertyName}' in JWK object.");
                        }

                        SkipWhitespace();
                        if (pos >= data.Length || data[pos] != (byte)':')
                        {
                            throw new CryptographicException($"Expected ':' after JWK property '{propertyName}'.");
                        }

                        pos++;
                        SkipWhitespace();

                        if (IsSensitiveField(propertyName))
                        {
                            if (pos >= data.Length || data[pos] != (byte)'"')
                            {
                                throw new CryptographicException($"JWK parameter '{propertyName}' must be a JSON string.");
                            }

                            AssignSensitiveField(jwk, propertyName, ParseStringToUtf8Bytes());
                        }
                        else if (IsPublicStringField(propertyName))
                        {
                            if (pos >= data.Length || data[pos] != (byte)'"')
                            {
                                throw new CryptographicException($"JWK parameter '{propertyName}' must be a JSON string.");
                            }

                            AssignPublicField(jwk, propertyName, ParseStringToString());
                        }
                        else
                        {
                            if (string.Equals(propertyName, "oth", StringComparison.Ordinal))
                            {
                                jwk.HasOth = true;
                            }

                            SkipAndValidateValue(depth: 1);
                        }

                        SkipWhitespace();
                        if (pos >= data.Length)
                        {
                            throw new CryptographicException("Unexpected end of JWK JSON object.");
                        }

                        if (data[pos] == (byte)',')
                        {
                            pos++;
                            continue;
                        }

                        if (data[pos] == (byte)'}')
                        {
                            pos++;
                            break;
                        }

                        throw new CryptographicException("Expected ',' or '}' in JWK JSON object.");
                    }
                }

                SkipWhitespace();
                if (pos != data.Length)
                {
                    throw new CryptographicException("JWK JSON contains unexpected trailing content.");
                }

                return jwk;
            }
            catch
            {
                jwk.Dispose();
                throw;
            }
        }

        private void SkipWhitespace()
        {
#if NET8_0_OR_GREATER
            var nonWs = data.Slice(pos).IndexOfAnyExcept(JsonWhitespaceBytes);
            pos = nonWs < 0 ? data.Length : pos + nonWs;
#else
            while (pos < data.Length && data[pos] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
            {
                pos++;
            }
#endif
        }

        private void SkipAndValidateValue(int depth)
        {
            if (depth > MaxJsonDepth)
            {
                throw new CryptographicException("JWK JSON exceeds maximum allowed nesting depth.");
            }

            SkipWhitespace();
            if (pos >= data.Length)
            {
                throw new CryptographicException("Unexpected end of JWK JSON value.");
            }

            var b = data[pos];
            switch (b)
            {
                case (byte)'"':
                    var bytes = ParseStringToUtf8Bytes();
                    SecureMemoryOperations.SecureClear(bytes);
                    return;
                case (byte)'{':
                    SkipNestedObject(depth + 1);
                    return;
                case (byte)'[':
                    SkipArray(depth + 1);
                    return;
                case (byte)'t':
                    ExpectLiteral("true"u8);
                    return;
                case (byte)'f':
                    ExpectLiteral("false"u8);
                    return;
                case (byte)'n':
                    ExpectLiteral("null"u8);
                    return;
                default:
                    if (b == (byte)'-' || (b >= (byte)'0' && b <= (byte)'9'))
                    {
                        SkipNumber();
                        return;
                    }

                    throw new CryptographicException("Unexpected token in JWK JSON.");
            }
        }

        private void SkipNestedObject(int depth)
        {
            pos++; // '{'
            SkipWhitespace();
            if (pos < data.Length && data[pos] == (byte)'}')
            {
                pos++;
                return;
            }

            var seenKeys = new HashSet<string>(StringComparer.Ordinal);
            while (true)
            {
                SkipWhitespace();
                if (pos >= data.Length || data[pos] != (byte)'"')
                {
                    throw new CryptographicException("Expected property name in nested JSON object.");
                }

                var key = ParseStringToString();
                if (!seenKeys.Add(key))
                {
                    throw new CryptographicException($"Duplicate JSON property '{key}' in nested JWK object.");
                }

                SkipWhitespace();
                if (pos >= data.Length || data[pos] != (byte)':')
                {
                    throw new CryptographicException("Expected ':' in nested JSON object.");
                }

                pos++;
                SkipAndValidateValue(depth);
                SkipWhitespace();

                if (pos >= data.Length)
                {
                    throw new CryptographicException("Unterminated nested JSON object in JWK.");
                }

                if (data[pos] == (byte)',')
                {
                    pos++;
                    continue;
                }

                if (data[pos] == (byte)'}')
                {
                    pos++;
                    return;
                }

                throw new CryptographicException("Expected ',' or '}' in nested JSON object.");
            }
        }

        private void SkipArray(int depth)
        {
            pos++; // '['
            SkipWhitespace();
            if (pos < data.Length && data[pos] == (byte)']')
            {
                pos++;
                return;
            }

            while (true)
            {
                SkipAndValidateValue(depth);
                SkipWhitespace();

                if (pos >= data.Length)
                {
                    throw new CryptographicException("Unterminated JSON array in JWK.");
                }

                if (data[pos] == (byte)',')
                {
                    pos++;
                    continue;
                }

                if (data[pos] == (byte)']')
                {
                    pos++;
                    return;
                }

                throw new CryptographicException("Expected ',' or ']' in JSON array.");
            }
        }

        private void ExpectLiteral(ReadOnlySpan<byte> literal)
        {
            if (pos + literal.Length > data.Length || !data.Slice(pos, literal.Length).SequenceEqual(literal))
            {
                throw new CryptographicException("Invalid JSON literal in JWK.");
            }

            pos += literal.Length;
        }

        private void SkipNumber()
        {
            if (data[pos] == (byte)'-')
            {
                pos++;
                if (pos >= data.Length)
                {
                    throw new CryptographicException("Invalid JSON number in JWK.");
                }
            }

            if (data[pos] == (byte)'0')
            {
                pos++;
            }
            else if (data[pos] is >= (byte)'1' and <= (byte)'9')
            {
                pos++;
                while (pos < data.Length && data[pos] is >= (byte)'0' and <= (byte)'9')
                {
                    pos++;
                }
            }
            else
            {
                throw new CryptographicException("Invalid JSON number in JWK.");
            }

            if (pos < data.Length && data[pos] == (byte)'.')
            {
                pos++;
                if (pos >= data.Length || data[pos] is < (byte)'0' or > (byte)'9')
                {
                    throw new CryptographicException("Invalid JSON fractional number in JWK.");
                }

                while (pos < data.Length && data[pos] is >= (byte)'0' and <= (byte)'9')
                {
                    pos++;
                }
            }

            if (pos < data.Length && data[pos] is (byte)'e' or (byte)'E')
            {
                pos++;
                if (pos < data.Length && data[pos] is (byte)'+' or (byte)'-')
                {
                    pos++;
                }

                if (pos >= data.Length || data[pos] is < (byte)'0' or > (byte)'9')
                {
                    throw new CryptographicException("Invalid JSON number exponent in JWK.");
                }

                while (pos < data.Length && data[pos] is >= (byte)'0' and <= (byte)'9')
                {
                    pos++;
                }
            }
        }

        private string ParseStringToString()
        {
            var bytes = ParseStringToUtf8Bytes();
            return StrictUtf8.GetString(bytes);
        }

        private byte[] ParseStringToUtf8Bytes()
        {
            if (pos >= data.Length || data[pos] != (byte)'"')
            {
                throw new CryptographicException("Expected JSON string in JWK.");
            }

            pos++; // opening quote
            var start = pos;
            var hasEscapes = false;

#if NET8_0_OR_GREATER
            var specialOffset = data.Slice(pos).IndexOfAny(JsonStringSpecialBytes);
            if (specialOffset < 0)
            {
                throw new CryptographicException("Unterminated JSON string in JWK.");
            }

            pos += specialOffset;
            var specialByte = data[pos];
            if (specialByte == (byte)'"')
            {
                var slice = data.Slice(start, pos - start);
                pos++;
                return slice.ToArray();
            }

            hasEscapes = specialByte == (byte)'\\' ? true : throw new CryptographicException("Unescaped control character in JWK JSON string.");
#else
            while (pos < data.Length)
            {
                var b = data[pos];
                if (b == (byte)'"')
                {
                    var slice = data.Slice(start, pos - start);
                    pos++;
                    return slice.ToArray();
                }

                if (b == (byte)'\\')
                {
                    hasEscapes = true;
                    break;
                }

                if (b < 0x20)
                {
                    throw new CryptographicException("Unescaped control character in JWK JSON string.");
                }

                pos++;
            }
#endif

            if (!hasEscapes)
            {
                throw new CryptographicException("Unterminated JSON string in JWK.");
            }

            // Re-parse with unescaping from start
            pos = start;
            using var buffer = new PooledByteBufferWriter(64, clearOnDispose: true);
            while (pos < data.Length)
            {
                var b = data[pos++];
                if (b == (byte)'"')
                {
                    return buffer.ToArray();
                }

                if (b < 0x20)
                {
                    throw new CryptographicException("Unescaped control character in JWK JSON string.");
                }

                if (b != (byte)'\\')
                {
                    buffer.WriteByte(b);
                    continue;
                }

                if (pos >= data.Length)
                {
                    throw new CryptographicException("Unterminated escape sequence in JWK JSON string.");
                }

                var esc = data[pos++];
                switch (esc)
                {
                    case (byte)'"': buffer.WriteByte((byte)'"'); break;
                    case (byte)'\\': buffer.WriteByte((byte)'\\'); break;
                    case (byte)'/': buffer.WriteByte((byte)'/'); break;
                    case (byte)'b': buffer.WriteByte((byte)'\b'); break;
                    case (byte)'f': buffer.WriteByte((byte)'\f'); break;
                    case (byte)'n': buffer.WriteByte((byte)'\n'); break;
                    case (byte)'r': buffer.WriteByte((byte)'\r'); break;
                    case (byte)'t': buffer.WriteByte((byte)'\t'); break;
                    case (byte)'u':
                        var codeUnit = ReadHex4();
                        if (codeUnit is >= 0xDC00 and <= 0xDFFF)
                        {
                            throw new CryptographicException("Unexpected lone low surrogate in JWK JSON string.");
                        }

                        int codePoint;
                        if (codeUnit is >= 0xD800 and <= 0xDBFF)
                        {
                            if (pos + 6 > data.Length || data[pos] != (byte)'\\' || data[pos + 1] != (byte)'u')
                            {
                                throw new CryptographicException("High surrogate in JWK JSON string must be followed by a low surrogate.");
                            }

                            pos += 2;
                            var low = ReadHex4();
                            if (low is < 0xDC00 or > 0xDFFF)
                            {
                                throw new CryptographicException("Invalid low surrogate in JWK JSON string.");
                            }

                            codePoint = 0x10000 + (((codeUnit - 0xD800) << 10) | (low - 0xDC00));
                        }
                        else
                        {
                            codePoint = codeUnit;
                        }

                        WriteUtf8CodePoint(buffer, codePoint);
                        break;
                    default:
                        throw new CryptographicException("Invalid escape sequence in JWK JSON string.");
                }
            }

            throw new CryptographicException("Unterminated JSON string in JWK.");
        }

        private int ReadHex4()
        {
            if (pos + 4 > data.Length)
            {
                throw new CryptographicException("Truncated \\uXXXX escape in JWK JSON string.");
            }

            var value = 0;
            for (var i = 0; i < 4; i++)
            {
                var b = data[pos++];
                int nibble = b switch
                {
                    >= (byte)'0' and <= (byte)'9' => b - (byte)'0',
                    >= (byte)'a' and <= (byte)'f' => b - (byte)'a' + 10,
                    >= (byte)'A' and <= (byte)'F' => b - (byte)'A' + 10,
                    _ => throw new CryptographicException("Invalid hex digit in \\uXXXX escape in JWK JSON string.")
                };
                value = (value << 4) | nibble;
            }

            return value;
        }

        private static void WriteUtf8CodePoint(PooledByteBufferWriter buffer, int codePoint)
        {
            if (codePoint <= 0x7F)
            {
                buffer.WriteByte((byte)codePoint);
            }
            else if (codePoint <= 0x7FF)
            {
                buffer.WriteByte((byte)(0xC0 | (codePoint >> 6)));
                buffer.WriteByte((byte)(0x80 | (codePoint & 0x3F)));
            }
            else if (codePoint <= 0xFFFF)
            {
                buffer.WriteByte((byte)(0xE0 | (codePoint >> 12)));
                buffer.WriteByte((byte)(0x80 | ((codePoint >> 6) & 0x3F)));
                buffer.WriteByte((byte)(0x80 | (codePoint & 0x3F)));
            }
            else
            {
                buffer.WriteByte((byte)(0xF0 | (codePoint >> 18)));
                buffer.WriteByte((byte)(0x80 | ((codePoint >> 12) & 0x3F)));
                buffer.WriteByte((byte)(0x80 | ((codePoint >> 6) & 0x3F)));
                buffer.WriteByte((byte)(0x80 | (codePoint & 0x3F)));
            }
        }
    }

    internal sealed class PooledByteBufferWriter :
#if NET8_0_OR_GREATER
        IBufferWriter<byte>,
#endif
        IDisposable
    {
        private byte[] buffer;
        private int written;
        private readonly bool clearOnDispose;

        internal PooledByteBufferWriter(int initialCapacity, bool clearOnDispose)
        {
            buffer = ArrayPool<byte>.Shared.Rent(initialCapacity);
            written = 0;
            this.clearOnDispose = clearOnDispose;
        }

        internal ReadOnlySpan<byte> WrittenSpan => buffer.AsSpan(0, written);

        internal byte[] ToArray()
        {
            var result = new byte[written];
            Buffer.BlockCopy(buffer, 0, result, 0, written);
            return result;
        }

        internal string GetUtf8String() => StrictUtf8.GetString(buffer, 0, written);

#if NET8_0_OR_GREATER
        /// <summary>
        /// Advances the buffer writer position by the specified number of bytes.
        /// </summary>
        public void Advance(int count) => written += count;

        /// <summary>
        /// Returns a writable memory segment of at least <paramref name="sizeHint"/> bytes.
        /// </summary>
        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            return buffer.AsMemory(written);
        }

        /// <summary>
        /// Returns a writable span of at least <paramref name="sizeHint"/> bytes.
        /// </summary>
        public Span<byte> GetSpan(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            return buffer.AsSpan(written);
        }
#endif

        internal void WriteByte(byte value)
        {
            EnsureCapacity(1);
            buffer[written++] = value;
        }

        internal void Write(ReadOnlySpan<byte> bytes)
        {
            EnsureCapacity(bytes.Length);
            bytes.CopyTo(buffer.AsSpan(written));
            written += bytes.Length;
        }

        /// <summary>
        /// Securely clears sensitive written bytes and returns the underlying buffer to the shared pool.
        /// </summary>
        public void Dispose()
        {
            if (clearOnDispose && written > 0)
            {
                SecureMemoryOperations.SecureClear(buffer.AsSpan(0, written));
            }

            ArrayPool<byte>.Shared.Return(buffer);
            buffer = [];
            written = 0;
        }

        private void EnsureCapacity(int sizeHint)
        {
            var needed = Math.Max(sizeHint, 1);
            if (buffer.Length - written >= needed)
            {
                return;
            }

            var newSize = Math.Max(buffer.Length * 2, written + needed);
            var next = ArrayPool<byte>.Shared.Rent(newSize);
            Buffer.BlockCopy(buffer, 0, next, 0, written);
            if (clearOnDispose && written > 0)
            {
                SecureMemoryOperations.SecureClear(buffer.AsSpan(0, written));
            }

            ArrayPool<byte>.Shared.Return(buffer);
            buffer = next;
        }
    }

    internal sealed class JwkObjectWriter : IDisposable
    {
        private readonly PooledByteBufferWriter buffer;
#if NET8_0_OR_GREATER
        private readonly Utf8JsonWriter jsonWriter;
#else
        private bool hasProperties;
#endif

        internal JwkObjectWriter(bool containsSensitiveMaterial)
        {
            buffer = new PooledByteBufferWriter(256, clearOnDispose: containsSensitiveMaterial);
#if NET8_0_OR_GREATER
            jsonWriter = new Utf8JsonWriter(
                buffer,
                new JsonWriterOptions
                {
                    Indented = false,
                    Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
                });
            jsonWriter.WriteStartObject();
#else
            buffer.WriteByte((byte)'{');
#endif
        }

        internal void WriteString(string name, string value)
        {
#if NET8_0_OR_GREATER
            jsonWriter.WriteString(name, value);
#else
            WritePropertySeparatorAndName(name);
            WriteJsonEscapedString(value);
#endif
        }

        internal void WriteBase64Url(string name, ReadOnlySpan<byte> rawBytes, bool isSensitive)
        {
            var encodedLength = GetBase64UrlEncodedLength(rawBytes.Length);
            byte[]? rented = null;
            Span<byte> encoded = encodedLength <= 512
                ? stackalloc byte[encodedLength]
                : (rented = ArrayPool<byte>.Shared.Rent(encodedLength)).AsSpan(0, encodedLength);
            try
            {
                EncodeBase64UrlUtf8(rawBytes, encoded);
#if NET8_0_OR_GREATER
                jsonWriter.WriteString(name, encoded);
#else
                WritePropertySeparatorAndName(name);
                buffer.WriteByte((byte)'"');
                buffer.Write(encoded);
                buffer.WriteByte((byte)'"');
#endif
            }
            finally
            {
                if (isSensitive)
                {
                    SecureMemoryOperations.SecureClear(encoded);
                }

                if (rented is not null)
                {
                    ArrayPool<byte>.Shared.Return(rented);
                }
            }
        }

        internal string FinishAndGetString()
        {
#if NET8_0_OR_GREATER
            jsonWriter.WriteEndObject();
            jsonWriter.Flush();
            return Encoding.UTF8.GetString(buffer.WrittenSpan);
#else
            buffer.WriteByte((byte)'}');
            return buffer.GetUtf8String();
#endif
        }

        /// <summary>
        /// Disposes the underlying JSON writer and clears sensitive buffers.
        /// </summary>
        public void Dispose()
        {
#if NET8_0_OR_GREATER
            jsonWriter.Dispose();
#endif
            buffer.Dispose();
        }

#if !NET8_0_OR_GREATER
        private void WritePropertySeparatorAndName(string name)
        {
            if (hasProperties)
            {
                buffer.WriteByte((byte)',');
            }

            hasProperties = true;
            WriteJsonEscapedString(buffer, name);
            buffer.WriteByte((byte)':');
        }

        private void WriteJsonEscapedString(string value) => WriteJsonEscapedString(buffer, value);
#endif

        internal static void WriteJsonEscapedString(PooledByteBufferWriter target, string value)
        {
            Span<byte> esc = stackalloc byte[6];
            Span<byte> utf8 = stackalloc byte[4];
            target.WriteByte((byte)'"');
            for (var i = 0; i < value.Length; i++)
            {
                var ch = value[i];
                switch (ch)
                {
                    case '"':
                        target.Write("\\\""u8);
                        break;
                    case '\\':
                        target.Write("\\\\"u8);
                        break;
                    case '\b':
                        target.Write("\\b"u8);
                        break;
                    case '\f':
                        target.Write("\\f"u8);
                        break;
                    case '\n':
                        target.Write("\\n"u8);
                        break;
                    case '\r':
                        target.Write("\\r"u8);
                        break;
                    case '\t':
                        target.Write("\\t"u8);
                        break;
                    default:
                        if (ch < 0x20)
                        {
                            esc[0] = (byte)'\\';
                            esc[1] = (byte)'u';
                            esc[2] = (byte)'0';
                            esc[3] = (byte)'0';
                            esc[4] = HexDigit((ch >> 4) & 0xF);
                            esc[5] = HexDigit(ch & 0xF);
                            target.Write(esc);
                        }
                        else if (ch <= 0x7F)
                        {
                            target.WriteByte((byte)ch);
                        }
                        else if (char.IsHighSurrogate(ch))
                        {
                            if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                            {
                                throw new ArgumentException("String contains an unpaired UTF-16 high surrogate.");
                            }

                            var low = value[++i];
                            var codePoint = char.ConvertToUtf32(ch, low);
                            utf8[0] = (byte)(0xF0 | (codePoint >> 18));
                            utf8[1] = (byte)(0x80 | ((codePoint >> 12) & 0x3F));
                            utf8[2] = (byte)(0x80 | ((codePoint >> 6) & 0x3F));
                            utf8[3] = (byte)(0x80 | (codePoint & 0x3F));
                            target.Write(utf8);
                        }
                        else if (char.IsLowSurrogate(ch))
                        {
                            throw new ArgumentException("String contains an unpaired UTF-16 low surrogate.");
                        }
                        else if (ch <= 0x7FF)
                        {
                            utf8[0] = (byte)(0xC0 | (ch >> 6));
                            utf8[1] = (byte)(0x80 | (ch & 0x3F));
                            target.Write(utf8.Slice(0, 2));
                        }
                        else
                        {
                            utf8[0] = (byte)(0xE0 | (ch >> 12));
                            utf8[1] = (byte)(0x80 | ((ch >> 6) & 0x3F));
                            utf8[2] = (byte)(0x80 | (ch & 0x3F));
                            target.Write(utf8.Slice(0, 3));
                        }

                        break;
                }
            }

            target.WriteByte((byte)'"');
        }

        private static byte HexDigit(int nibble) =>
            (byte)(nibble < 10 ? '0' + nibble : 'a' + (nibble - 10));
    }
}
