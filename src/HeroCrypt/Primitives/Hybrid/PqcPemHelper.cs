using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
#if !NET8_0_OR_GREATER
using System.Text;
#endif
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hybrid;

/// <summary>
/// Strict PEM and ASN.1 DER encoding/decoding helpers for post-quantum cryptographic keys
/// across all target frameworks.
/// </summary>
internal static class PqcPemHelper
{
    /// <summary>
    /// Expected PEM label for SubjectPublicKeyInfo public keys.
    /// </summary>
    public const string PublicKeyLabel = "PUBLIC KEY";

    /// <summary>
    /// Expected PEM label for PKCS#8 private keys.
    /// </summary>
    public const string PrivateKeyLabel = "PRIVATE KEY";

    /// <summary>NIST OID for ML-KEM-512 (FIPS 203).</summary>
    public const string MlKem512Oid = "2.16.840.1.101.3.4.4.1";

    /// <summary>NIST OID for ML-KEM-768 (FIPS 203).</summary>
    public const string MlKem768Oid = "2.16.840.1.101.3.4.4.2";

    /// <summary>NIST OID for ML-KEM-1024 (FIPS 203).</summary>
    public const string MlKem1024Oid = "2.16.840.1.101.3.4.4.3";

    /// <summary>NIST OID for ML-DSA-44 (FIPS 204).</summary>
    public const string MlDsa44Oid = "2.16.840.1.101.3.4.3.17";

    /// <summary>NIST OID for ML-DSA-65 (FIPS 204).</summary>
    public const string MlDsa65Oid = "2.16.840.1.101.3.4.3.18";

    /// <summary>NIST OID for ML-DSA-87 (FIPS 204).</summary>
    public const string MlDsa87Oid = "2.16.840.1.101.3.4.3.19";

    /// <summary>NIST OID for SLH-DSA-SHA2-128s (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaSha2_128sOid = "2.16.840.1.101.3.4.3.20";

    /// <summary>NIST OID for SLH-DSA-SHA2-128f (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaSha2_128fOid = "2.16.840.1.101.3.4.3.21";

    /// <summary>NIST OID for SLH-DSA-SHA2-192s (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaSha2_192sOid = "2.16.840.1.101.3.4.3.22";

    /// <summary>NIST OID for SLH-DSA-SHA2-192f (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaSha2_192fOid = "2.16.840.1.101.3.4.3.23";

    /// <summary>NIST OID for SLH-DSA-SHA2-256s (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaSha2_256sOid = "2.16.840.1.101.3.4.3.24";

    /// <summary>NIST OID for SLH-DSA-SHA2-256f (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaSha2_256fOid = "2.16.840.1.101.3.4.3.25";

    /// <summary>NIST OID for SLH-DSA-SHAKE-128s (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaShake128sOid = "2.16.840.1.101.3.4.3.26";

    /// <summary>NIST OID for SLH-DSA-SHAKE-128f (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaShake128fOid = "2.16.840.1.101.3.4.3.27";

    /// <summary>NIST OID for SLH-DSA-SHAKE-192s (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaShake192sOid = "2.16.840.1.101.3.4.3.28";

    /// <summary>NIST OID for SLH-DSA-SHAKE-192f (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaShake192fOid = "2.16.840.1.101.3.4.3.29";

    /// <summary>NIST OID for SLH-DSA-SHAKE-256s (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaShake256sOid = "2.16.840.1.101.3.4.3.30";

    /// <summary>NIST OID for SLH-DSA-SHAKE-256f (FIPS 205 / RFC 9909).</summary>
    public const string SlhDsaShake256fOid = "2.16.840.1.101.3.4.3.31";

    /// <summary>
    /// Encodes <paramref name="data"/> as an RFC 7468 PEM block with the specified <paramref name="label"/>.
    /// </summary>
    public static string EncodePem(string label, ReadOnlySpan<byte> data)
    {
#if NET8_0_OR_GREATER
        return PemEncoding.WriteString(label, data);
#else
        var base64 = Convert.ToBase64String(data.ToArray());
        var sb = new StringBuilder(base64.Length + (base64.Length / 64) + (label.Length * 2) + 40);
        sb.Append("-----BEGIN ").Append(label).Append("-----\n");
        for (var i = 0; i < base64.Length; i += 64)
        {
            var len = Math.Min(64, base64.Length - i);
            sb.Append(base64, i, len).Append('\n');
        }

        sb.Append("-----END ").Append(label).Append("-----");
        return sb.ToString();
#endif
    }

    /// <summary>
    /// Validates that <paramref name="pem"/> contains exactly one PEM block with the exact
    /// <paramref name="expectedLabel"/> and decodes its DER/raw payload.
    /// </summary>
    public static byte[] DecodePem(string pem, string expectedLabel, string paramName)
    {
        if (pem is null)
        {
            throw new ArgumentNullException(paramName);
        }

#if NET8_0_OR_GREATER
        var text = pem.AsSpan().Trim();
        if (text.IsEmpty)
        {
            throw new ArgumentException("PEM string cannot be empty or whitespace.", paramName);
        }

        if (!PemEncoding.TryFind(text, out var fields))
        {
            throw new ArgumentException(
                $"Invalid PEM format. Expected a single '{expectedLabel}' PEM block.",
                paramName);
        }

        if (fields.Location.GetOffsetAndLength(text.Length) != (0, text.Length))
        {
            throw new ArgumentException(
                $"Expected exactly one '{expectedLabel}' PEM block with no surrounding or trailing data.",
                paramName);
        }

        var actualLabel = text[fields.Label];
        if (!actualLabel.SequenceEqual(expectedLabel.AsSpan()))
        {
            throw new ArgumentException(
                $"Expected PEM label '{expectedLabel}', but found '{actualLabel}'.",
                paramName);
        }

        var raw = new byte[fields.DecodedDataLength];
        if (!Convert.TryFromBase64Chars(text[fields.Base64Data], raw, out var bytesWritten) || bytesWritten != raw.Length)
        {
            SecureMemoryOperations.SecureClear(raw);
            throw new ArgumentException("Invalid PEM base64 data.", paramName);
        }

        return raw;
#else
        var trimmed = pem.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("PEM string cannot be empty or whitespace.", paramName);
        }

        const string beginPrefix = "-----BEGIN ";
        const string suffix = "-----";
        if (!trimmed.StartsWith(beginPrefix, StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"Invalid PEM format. Expected a single '{expectedLabel}' PEM block.",
                paramName);
        }

        var headerEnd = trimmed.IndexOf(suffix, beginPrefix.Length, StringComparison.Ordinal);
        if (headerEnd < 0)
        {
            throw new ArgumentException(
                $"Invalid PEM format. Expected a single '{expectedLabel}' PEM block.",
                paramName);
        }

        var actualLabel = trimmed.Substring(beginPrefix.Length, headerEnd - beginPrefix.Length);
        var expectedFooter = $"-----END {actualLabel}-----";
        var footerIndex = trimmed.IndexOf(expectedFooter, headerEnd + suffix.Length, StringComparison.Ordinal);
        if (footerIndex < 0)
        {
            throw new ArgumentException(
                $"Invalid PEM format. Expected a single '{expectedLabel}' PEM block.",
                paramName);
        }

        if (footerIndex + expectedFooter.Length != trimmed.Length)
        {
            throw new ArgumentException(
                $"Expected exactly one '{expectedLabel}' PEM block with no surrounding or trailing data.",
                paramName);
        }

        if (!string.Equals(actualLabel, expectedLabel, StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"Expected PEM label '{expectedLabel}', but found '{actualLabel}'.",
                paramName);
        }

        var bodyStart = headerEnd + suffix.Length;
        var base64Body = trimmed.Substring(bodyStart, footerIndex - bodyStart);
        if (base64Body.Contains("-----"))
        {
            throw new ArgumentException(
                $"Expected exactly one '{expectedLabel}' PEM block with no surrounding or trailing data.",
                paramName);
        }

        try
        {
            return Convert.FromBase64String(base64Body);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Invalid PEM base64 data.", paramName, ex);
        }
#endif
    }

    /// <summary>
    /// Validates that <paramref name="der"/> is a single canonical DER ASN.1 SEQUENCE whose
    /// declared length matches <paramref name="der"/> exactly (rejecting truncated or trailing bytes).
    /// </summary>
    public static void ValidateExactDerSequence(ReadOnlySpan<byte> der)
    {
        if (der.Length < 2 || der[0] != 0x30)
        {
            throw new CryptographicException("Invalid DER-encoded key: expected ASN.1 SEQUENCE.");
        }

        var lengthByte = der[1];
        int headerLength;
        int contentLength;

        if ((lengthByte & 0x80) == 0)
        {
            headerLength = 2;
            contentLength = lengthByte;
        }
        else
        {
            var lengthOfLength = lengthByte & 0x7F;
            if (lengthOfLength == 0 || lengthOfLength > 4 || der.Length < 2 + lengthOfLength)
            {
                throw new CryptographicException("Invalid DER-encoded key: malformed ASN.1 length.");
            }

            if (der[2] == 0)
            {
                throw new CryptographicException("Invalid DER-encoded key: non-canonical ASN.1 length.");
            }

            long parsed = 0;
            for (var i = 0; i < lengthOfLength; i++)
            {
                parsed = (parsed << 8) | der[2 + i];
            }

            if (parsed < 128 || parsed > int.MaxValue)
            {
                throw new CryptographicException("Invalid DER-encoded key: non-canonical ASN.1 length.");
            }

            headerLength = 2 + lengthOfLength;
            contentLength = (int)parsed;
        }

        if ((long)headerLength + contentLength != der.Length)
        {
            throw new CryptographicException("Invalid DER-encoded key: trailing or truncated bytes detected.");
        }
    }

    /// <summary>
    /// Encodes a raw PQC public key into DER SubjectPublicKeyInfo with absent algorithm parameters.
    /// </summary>
    public static byte[] EncodeSubjectPublicKeyInfo(string oid, ReadOnlySpan<byte> rawPublicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }

            writer.WriteBitString(rawPublicKey, unusedBitCount: 0);
        }

        return writer.Encode();
    }

    /// <summary>
    /// Attempts to encode a raw PQC public key into DER SubjectPublicKeyInfo directly into <paramref name="destination"/>.
    /// </summary>
    public static bool TryEncodeSubjectPublicKeyInfo(string oid, ReadOnlySpan<byte> rawPublicKey, Span<byte> destination, out int bytesWritten)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }

            writer.WriteBitString(rawPublicKey, unusedBitCount: 0);
        }

        return writer.TryEncode(destination, out bytesWritten);
    }

    /// <summary>
    /// Decodes a DER SubjectPublicKeyInfo for a PQC algorithm (requiring absent algorithm parameters and 0 unused bits).
    /// </summary>
    public static (string Oid, byte[] PublicKey) DecodeSubjectPublicKeyInfo(ReadOnlySpan<byte> der)
    {
        ValidateExactDerSequence(der);

        try
        {
            var reader = new AsnReader(der.ToArray(), AsnEncodingRules.DER);
            var spki = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("Invalid SubjectPublicKeyInfo: trailing data detected.");
            }

            var algId = spki.ReadSequence();
            var oid = algId.ReadObjectIdentifier();
            if (algId.HasData)
            {
                throw new CryptographicException("Invalid SubjectPublicKeyInfo: PQC AlgorithmIdentifier must have absent parameters.");
            }

            var publicKey = spki.ReadBitString(out var unusedBitCount);
            if (unusedBitCount != 0)
            {
                throw new CryptographicException("Invalid SubjectPublicKeyInfo: unexpected unused bits.");
            }

            if (spki.HasData)
            {
                throw new CryptographicException("Invalid SubjectPublicKeyInfo: unexpected trailing fields.");
            }

            return (oid, publicKey);
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid DER-encoded SubjectPublicKeyInfo.", ex);
        }
    }

    /// <summary>
    /// Encodes a PQC private key into DER PKCS#8 PrivateKeyInfo using the standard IETF/NIST CHOICE:
    /// <c>[0] IMPLICIT OCTET STRING</c> when <paramref name="isSeed"/> is <see langword="true"/>,
    /// or universal <c>OCTET STRING</c> for expanded private keys.
    /// </summary>
    public static byte[] EncodePkcs8PrivateKey(string oid, ReadOnlySpan<byte> keyBytes, bool isSeed)
    {
        var innerWriter = new AsnWriter(AsnEncodingRules.DER);
        if (isSeed)
        {
            innerWriter.WriteOctetString(keyBytes, new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: false));
        }
        else
        {
            innerWriter.WriteOctetString(keyBytes);
        }

        var innerBytes = innerWriter.Encode();
        try
        {
            var outerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (outerWriter.PushSequence())
            {
                outerWriter.WriteInteger(0);
                using (outerWriter.PushSequence())
                {
                    outerWriter.WriteObjectIdentifier(oid);
                }

                outerWriter.WriteOctetString(innerBytes);
            }

            return outerWriter.Encode();
        }
        finally
        {
            SecureMemoryOperations.SecureClear(innerBytes);
        }
    }

    /// <summary>
    /// Attempts to encode a PQC private key into DER PKCS#8 PrivateKeyInfo directly into <paramref name="destination"/>.
    /// </summary>
    public static bool TryEncodePkcs8PrivateKey(string oid, ReadOnlySpan<byte> keyBytes, bool isSeed, Span<byte> destination, out int bytesWritten)
    {
        var encoded = EncodePkcs8PrivateKey(oid, keyBytes, isSeed);
        try
        {
            if (destination.Length < encoded.Length)
            {
                bytesWritten = 0;
                return false;
            }

            encoded.AsSpan().CopyTo(destination);
            bytesWritten = encoded.Length;
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(encoded);
        }
    }

    /// <summary>
    /// Decodes a DER PKCS#8 PrivateKeyInfo for a PQC algorithm, supporting all three IETF/RFC 9881/9935 CHOICE forms:
    /// <c>[0] IMPLICIT OCTET STRING</c> (seed), <c>OCTET STRING</c> (expandedKey), and <c>SEQUENCE { seed, expandedKey }</c> (both).
    /// Callers must securely clear the returned buffers.
    /// </summary>
    public static (string Oid, byte[]? Seed, byte[]? ExpandedKey) DecodePkcs8PrivateKey(ReadOnlySpan<byte> der)
    {
        ValidateExactDerSequence(der);

        byte[]? derCopy = der.ToArray();
        byte[]? innerBytes = null;
        try
        {
            var reader = new AsnReader(derCopy, AsnEncodingRules.DER);
            var pki = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: trailing data detected.");
            }

            if (!pki.TryReadInt32(out var version) || (version != 0 && version != 1))
            {
                throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: unsupported version.");
            }

            var algId = pki.ReadSequence();
            var oid = algId.ReadObjectIdentifier();
            if (algId.HasData)
            {
                throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: PQC AlgorithmIdentifier must have absent parameters.");
            }

            innerBytes = pki.ReadOctetString();

            // Skip optional attributes [0] / publicKey [1] if present per RFC 5958, rejecting unknown tags
            if (pki.HasData && pki.PeekTag() == new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))
            {
                _ = pki.ReadEncodedValue();
            }

            if (pki.HasData && pki.PeekTag() == new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: false))
            {
                _ = pki.ReadEncodedValue();
            }

            if (pki.HasData)
            {
                throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: unexpected trailing fields.");
            }

            var innerReader = new AsnReader(innerBytes, AsnEncodingRules.DER);
            var tag = innerReader.PeekTag();

            if (tag == new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: false))
            {
                var seed = innerReader.ReadOctetString(tag);
                if (innerReader.HasData)
                {
                    SecureMemoryOperations.SecureClear(seed);
                    throw new CryptographicException("Invalid PKCS#8 private key: trailing data inside privateKey.");
                }

                return (oid, seed, null);
            }

            if (tag == Asn1Tag.PrimitiveOctetString)
            {
                var expanded = innerReader.ReadOctetString();
                if (innerReader.HasData)
                {
                    SecureMemoryOperations.SecureClear(expanded);
                    throw new CryptographicException("Invalid PKCS#8 private key: trailing data inside privateKey.");
                }

                return (oid, null, expanded);
            }

            if (tag == Asn1Tag.Sequence)
            {
                var both = innerReader.ReadSequence();
                if (innerReader.HasData)
                {
                    throw new CryptographicException("Invalid PKCS#8 private key: trailing data inside privateKey.");
                }

                var seed = both.ReadOctetString();
                byte[]? expanded = null;
                try
                {
                    expanded = both.ReadOctetString();
                    if (both.HasData)
                    {
                        throw new CryptographicException("Invalid PKCS#8 private key: unexpected trailing data in both sequence.");
                    }

                    return (oid, seed, expanded);
                }
                catch
                {
                    SecureMemoryOperations.SecureClear(seed);
                    if (expanded != null)
                    {
                        SecureMemoryOperations.SecureClear(expanded);
                    }

                    throw;
                }
            }

            throw new CryptographicException("Invalid PKCS#8 private key: unrecognized PQC privateKey ASN.1 structure.");
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid DER-encoded PKCS#8 PrivateKeyInfo.", ex);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(derCopy);
            if (innerBytes != null)
            {
                SecureMemoryOperations.SecureClear(innerBytes);
            }
        }
    }

    /// <summary>
    /// Encodes a raw private key directly into the PKCS#8 <c>OneAsymmetricKey.privateKey</c>
    /// <c>OCTET STRING</c> with absent algorithm parameters (RFC 9909 SLH-DSA format).
    /// </summary>
    public static byte[] EncodeRawPkcs8PrivateKey(string oid, ReadOnlySpan<byte> rawPrivateKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }

            writer.WriteOctetString(rawPrivateKey);
        }

        return writer.Encode();
    }

    /// <summary>
    /// Attempts to encode a raw private key directly into PKCS#8 PrivateKeyInfo in <paramref name="destination"/>
    /// (RFC 9909 SLH-DSA format).
    /// </summary>
    public static bool TryEncodeRawPkcs8PrivateKey(
        string oid,
        ReadOnlySpan<byte> rawPrivateKey,
        Span<byte> destination,
        out int bytesWritten)
    {
        var encoded = EncodeRawPkcs8PrivateKey(oid, rawPrivateKey);
        try
        {
            if (destination.Length < encoded.Length)
            {
                bytesWritten = 0;
                return false;
            }

            encoded.AsSpan().CopyTo(destination);
            bytesWritten = encoded.Length;
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(encoded);
        }
    }

    /// <summary>
    /// Decodes a DER PKCS#8 PrivateKeyInfo whose <c>privateKey</c> <c>OCTET STRING</c> directly
    /// holds the raw private key bytes (RFC 9909 SLH-DSA format).
    /// Callers must securely clear the returned buffer.
    /// </summary>
    public static (string Oid, byte[] PrivateKey) DecodeRawPkcs8PrivateKey(ReadOnlySpan<byte> der)
    {
        ValidateExactDerSequence(der);

        var derCopy = der.ToArray();
        try
        {
            var reader = new AsnReader(derCopy, AsnEncodingRules.DER);
            var pki = reader.ReadSequence();
            if (reader.HasData)
            {
                throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: trailing data detected.");
            }

            if (!pki.TryReadInt32(out var version) || (version != 0 && version != 1))
            {
                throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: unsupported version.");
            }

            var algId = pki.ReadSequence();
            var oid = algId.ReadObjectIdentifier();
            if (algId.HasData)
            {
                throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: PQC AlgorithmIdentifier must have absent parameters.");
            }

            var rawPrivateKey = pki.ReadOctetString();
            try
            {
                if (pki.HasData && pki.PeekTag() == new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))
                {
                    _ = pki.ReadEncodedValue();
                }

                if (pki.HasData && pki.PeekTag() == new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: false))
                {
                    _ = pki.ReadEncodedValue();
                }

                if (pki.HasData)
                {
                    throw new CryptographicException("Invalid PKCS#8 PrivateKeyInfo: unexpected trailing fields.");
                }

                return (oid, rawPrivateKey);
            }
            catch
            {
                SecureMemoryOperations.SecureClear(rawPrivateKey);
                throw;
            }
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Invalid DER-encoded PKCS#8 PrivateKeyInfo.", ex);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(derCopy);
        }
    }

    /// <summary>
    /// Fills <paramref name="buffer"/> with cryptographically strong random bytes across all target frameworks.
    /// </summary>
    public static void FillRandom(Span<byte> buffer) => SecureRandomNumberGenerator.Fill(buffer);

    /// <summary>
    /// Throws an <see cref="ArgumentNullException"/> if <paramref name="argument"/> is <see langword="null"/>.
    /// </summary>
    public static void ThrowIfNull([NotNull] object? argument, [CallerArgumentExpression(nameof(argument))] string? paramName = null)
    {
#if NET8_0_OR_GREATER
        ArgumentNullException.ThrowIfNull(argument, paramName);
#else
        if (argument is null)
        {
            throw new ArgumentNullException(paramName);
        }
#endif
    }

    /// <summary>
    /// Throws an <see cref="ObjectDisposedException"/> if <paramref name="condition"/> is <see langword="true"/>.
    /// </summary>
    public static void ThrowIfDisposed(bool condition, object instance)
    {
#if NET8_0_OR_GREATER
        ObjectDisposedException.ThrowIf(condition, instance);
#else
        if (condition)
        {
            throw new ObjectDisposedException(instance.GetType().FullName);
        }
#endif
    }
}
