using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesEax;
#if NETSTANDARD
using HeroCrypt.Primitives.AesGcm;
#endif
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.S2K;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.OpenPgp;

/// <summary>
/// Represents a Symmetric-Key Encrypted Session Key (SKESK) Packet (Tag 3) as defined
/// in RFC 4880 Section 5.3 and RFC 9580.
/// </summary>
/// <remarks>
/// <para>
/// A Symmetric-Key Encrypted Session Key packet contains the session key used to
/// encrypt a message, encrypted with a passphrase-derived key using String-to-Key (S2K).
/// </para>
/// <para>
/// <b>Wire format (v4):</b>
/// <code>
/// +----------+-----------+----------------+----------------------+
/// | Version  | Algorithm | S2K Specifier  | Encrypted Session Key|
/// | 1 byte   |  1 byte   |   variable     |  optional/variable   |
/// +----------+-----------+----------------+----------------------+
/// </code>
/// </para>
/// <para>
/// <b>Wire format (v6 - RFC 9580):</b>
/// <code>
/// +----------+-------+-----------+------+-------+----------------+----+----------------------+
/// | Version  | Count | Algorithm | AEAD | S2KCnt| S2K Specifier  | IV | Encrypted SK + Tag   |
/// | 1 byte   |1 byte |  1 byte   |1 byte|1 byte |   variable     |var |      variable        |
/// +----------+-------+-----------+------+-------+----------------+----+----------------------+
/// </code>
/// </para>
/// </remarks>
public readonly struct PgpSymmetricKeyEncryptedSessionKeyPacket : IEquatable<PgpSymmetricKeyEncryptedSessionKeyPacket>
{
    /// <summary>
    /// Version 4 packet (RFC 4880).
    /// </summary>
    public const int Version4 = 4;

    /// <summary>
    /// Version 6 packet (RFC 9580).
    /// </summary>
    public const int Version6 = 6;

    /// <summary>
    /// Minimum packet size for v4: version (1) + algorithm (1) + s2k type (1).
    /// </summary>
    public const int MinSizeV4 = 3;

    /// <summary>
    /// Minimum packet size for v6: version (1) + count (1) + algorithm (1) + aead (1) + s2k count (1).
    /// </summary>
    public const int MinSizeV6 = 5;

    /// <summary>
    /// Gets the version number.
    /// </summary>
    public int Version { get; }

    /// <summary>
    /// Gets the symmetric cipher algorithm.
    /// </summary>
    public SymmetricCipherAlgorithm CipherAlgorithm { get; }

    /// <summary>
    /// Gets the AEAD algorithm (v6 only).
    /// </summary>
    public AeadAlgorithm AeadAlgorithm { get; }

    /// <summary>
    /// Gets the S2K specifier data.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The S2K specifier defines how the passphrase is converted to a key.
    /// The format depends on the S2K type (first byte): Simple (0), Salted (1),
    /// Iterated and Salted (3), or Argon2 (4).
    /// </para>
    /// </remarks>
    public ReadOnlyMemory<byte> S2kSpecifier { get; }

    /// <summary>
    /// Gets the initialization vector (v6 only).
    /// </summary>
    public ReadOnlyMemory<byte> IV { get; }

    /// <summary>
    /// Gets the encrypted session key data.
    /// </summary>
    /// <remarks>
    /// <para>
    /// For v4: Optional. If present, contains the encrypted session key.
    /// If absent, the S2K-derived key is used directly.
    /// </para>
    /// <para>
    /// For v6: Contains the AEAD-encrypted session key with authentication tag.
    /// </para>
    /// </remarks>
    public ReadOnlyMemory<byte> EncryptedSessionKey { get; }

    /// <summary>
    /// Initializes a new v4 SKESK packet.
    /// </summary>
    /// <param name="cipherAlgorithm">The symmetric cipher algorithm.</param>
    /// <param name="s2kSpecifier">The S2K specifier data.</param>
    /// <param name="encryptedSessionKey">The encrypted session key (optional).</param>
    public PgpSymmetricKeyEncryptedSessionKeyPacket(
        SymmetricCipherAlgorithm cipherAlgorithm,
        ReadOnlyMemory<byte> s2kSpecifier,
        ReadOnlyMemory<byte> encryptedSessionKey = default)
    {
        Version = Version4;
        CipherAlgorithm = cipherAlgorithm;
        AeadAlgorithm = AeadAlgorithm.None;
        S2kSpecifier = s2kSpecifier;
        IV = ReadOnlyMemory<byte>.Empty;
        EncryptedSessionKey = encryptedSessionKey;
    }

    /// <summary>
    /// Initializes a new v6 SKESK packet.
    /// </summary>
    /// <param name="cipherAlgorithm">The symmetric cipher algorithm.</param>
    /// <param name="aeadAlgorithm">The AEAD algorithm.</param>
    /// <param name="s2kSpecifier">The S2K specifier data.</param>
    /// <param name="iv">The initialization vector.</param>
    /// <param name="encryptedSessionKey">The AEAD-encrypted session key with tag.</param>
    public PgpSymmetricKeyEncryptedSessionKeyPacket(
        SymmetricCipherAlgorithm cipherAlgorithm,
        AeadAlgorithm aeadAlgorithm,
        ReadOnlyMemory<byte> s2kSpecifier,
        ReadOnlyMemory<byte> iv,
        ReadOnlyMemory<byte> encryptedSessionKey)
    {
        Version = Version6;
        CipherAlgorithm = cipherAlgorithm;
        AeadAlgorithm = aeadAlgorithm;
        S2kSpecifier = s2kSpecifier;
        IV = iv;
        EncryptedSessionKey = encryptedSessionKey;
    }

    // Internal constructor for reading
    private PgpSymmetricKeyEncryptedSessionKeyPacket(
        int version,
        SymmetricCipherAlgorithm cipherAlgorithm,
        AeadAlgorithm aeadAlgorithm,
        ReadOnlyMemory<byte> s2kSpecifier,
        ReadOnlyMemory<byte> iv,
        ReadOnlyMemory<byte> encryptedSessionKey)
    {
        Version = version;
        CipherAlgorithm = cipherAlgorithm;
        AeadAlgorithm = aeadAlgorithm;
        S2kSpecifier = s2kSpecifier;
        IV = iv;
        EncryptedSessionKey = encryptedSessionKey;
    }

    /// <summary>
    /// Reads a SKESK packet from a span.
    /// </summary>
    /// <param name="source">The source span containing packet body data.</param>
    /// <returns>The parsed packet.</returns>
    /// <exception cref="ArgumentException">If the source is invalid.</exception>
    public static PgpSymmetricKeyEncryptedSessionKeyPacket Read(ReadOnlySpan<byte> source)
    {
        if (!TryRead(source, out var packet, out var error))
        {
            throw new ArgumentException(error, nameof(source));
        }

        return packet;
    }

    /// <summary>
    /// Tries to read a SKESK packet from a span.
    /// </summary>
    /// <param name="source">The source span containing packet body data.</param>
    /// <param name="packet">The parsed packet if successful.</param>
    /// <param name="error">Error message if parsing failed.</param>
    /// <returns>True if the packet was parsed successfully.</returns>
    public static bool TryRead(ReadOnlySpan<byte> source, out PgpSymmetricKeyEncryptedSessionKeyPacket packet, out string error)
    {
        packet = default;

        if (source.Length < 1)
        {
            error = "Source too short for SKESK packet.";
            return false;
        }

        int version = source[0];

        if (version == Version4)
        {
            return TryReadV4(source, out packet, out error);
        }
        else if (version == Version6)
        {
            return TryReadV6(source, out packet, out error);
        }
        else
        {
            error = $"Unsupported SKESK version {version}. Supported: 4, 6.";
            return false;
        }
    }

    private static bool TryReadV4(ReadOnlySpan<byte> source, out PgpSymmetricKeyEncryptedSessionKeyPacket packet, out string error)
    {
        packet = default;

        if (source.Length < MinSizeV4)
        {
            error = $"Source too short for v4 SKESK packet. Need at least {MinSizeV4} bytes.";
            return false;
        }

        var cipherAlgorithm = (SymmetricCipherAlgorithm)source[1];

        // Parse S2K specifier
        if (!TryGetS2kLength(source.Slice(2), out int s2kLength, out error))
        {
            return false;
        }

        if (source.Length < 2 + s2kLength)
        {
            error = "Source too short for v4 SKESK S2K specifier.";
            return false;
        }

        var s2kSpecifier = source.Slice(2, s2kLength).ToArray();
        var encryptedSessionKey = source.Slice(2 + s2kLength).ToArray();

        packet = new PgpSymmetricKeyEncryptedSessionKeyPacket(
            Version4,
            cipherAlgorithm,
            AeadAlgorithm.None,
            s2kSpecifier,
            ReadOnlyMemory<byte>.Empty,
            encryptedSessionKey);
        error = string.Empty;
        return true;
    }

    private static bool TryReadV6(ReadOnlySpan<byte> source, out PgpSymmetricKeyEncryptedSessionKeyPacket packet, out string error)
    {
        packet = default;

        if (source.Length < MinSizeV6)
        {
            error = $"Source too short for v6 SKESK packet. Need at least {MinSizeV6} bytes.";
            return false;
        }

        int count = source[1];
        if (source.Length < 2 + count)
        {
            error = "Source too short for v6 SKESK packet fields.";
            return false;
        }

        var cipherAlgorithm = (SymmetricCipherAlgorithm)source[2];
        var aeadAlgorithm = (AeadAlgorithm)source[3];

        // S2K count byte at offset 4
        // S2K specifier follows
        if (!TryGetS2kLength(source.Slice(5), out int s2kLength, out error))
        {
            return false;
        }

        int ivOffset = 5 + s2kLength;
        int ivLength = GetIvLength(aeadAlgorithm);

        if (ivLength == 0 || source[4] != s2kLength || count != 3 + s2kLength + ivLength ||
            source.Length < ivOffset + ivLength)
        {
            error = "Invalid v6 SKESK field counts or IV.";
            return false;
        }

        var s2kSpecifier = source.Slice(5, s2kLength).ToArray();
        var iv = source.Slice(ivOffset, ivLength).ToArray();
        var encryptedSessionKey = source.Slice(ivOffset + ivLength).ToArray();

        packet = new PgpSymmetricKeyEncryptedSessionKeyPacket(
            Version6,
            cipherAlgorithm,
            aeadAlgorithm,
            s2kSpecifier,
            iv,
            encryptedSessionKey);
        error = string.Empty;
        return true;
    }

    private static bool TryGetS2kLength(ReadOnlySpan<byte> s2kData, out int length, out string error)
    {
        length = 0;
        error = string.Empty;

        if (s2kData.Length < 1)
        {
            error = "S2K data too short.";
            return false;
        }

        byte s2kType = s2kData[0];

        // S2K length depends on type (RFC 4880 Section 3.7, RFC 9580 Section 3.7.1.4)
        // Type 0 (Simple): 2 bytes (type + hash)
        // Type 1 (Salted): 10 bytes (type + hash + 8-byte salt)
        // Type 3 (Iterated): 11 bytes (type + hash + 8-byte salt + count)
        // Type 4 (Argon2): 20 bytes (type + 16-byte salt + t + p + m)
        length = s2kType switch
        {
            0 => 2,  // Simple S2K
            1 => 10, // Salted S2K
            3 => 11, // Iterated and Salted S2K
            4 => 20, // Argon2 S2K (RFC 9580)
            _ => 0
        };

        if (length == 0 || s2kData.Length < length)
        {
            error = "Unsupported or truncated S2K specifier.";
            return false;
        }

        return true;
    }

    private static int GetIvLength(AeadAlgorithm aeadAlgorithm)
    {
        return aeadAlgorithm switch
        {
            AeadAlgorithm.Eax => 16,
            AeadAlgorithm.Ocb => 15,
            AeadAlgorithm.Gcm => 12,
            _ => 0
        };
    }

    /// <summary>
    /// Gets the encoded length of this packet's body.
    /// </summary>
    /// <returns>The number of bytes needed to encode the packet body.</returns>
    public int GetEncodedLength()
    {
        if (Version == Version4)
        {
            return 1 + 1 + S2kSpecifier.Length + EncryptedSessionKey.Length;
        }
        else
        {
            // v6: version + count + algorithm + aead + s2k count (1) + s2k + iv + encrypted
            int fieldsLength = 1 + 1 + 1 + S2kSpecifier.Length + IV.Length;
            return 1 + 1 + fieldsLength + EncryptedSessionKey.Length;
        }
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

        int offset = 0;
        destination[offset++] = (byte)Version;

        if (Version == Version4)
        {
            destination[offset++] = (byte)CipherAlgorithm;
            S2kSpecifier.Span.CopyTo(destination.Slice(offset));
            offset += S2kSpecifier.Length;
        }
        else
        {
            // v6 format
            int fieldsLength = 1 + 1 + 1 + S2kSpecifier.Length + IV.Length;
            destination[offset++] = (byte)fieldsLength;
            destination[offset++] = (byte)CipherAlgorithm;
            destination[offset++] = (byte)AeadAlgorithm;
            destination[offset++] = (byte)S2kSpecifier.Length;
            S2kSpecifier.Span.CopyTo(destination.Slice(offset));
            offset += S2kSpecifier.Length;
            IV.Span.CopyTo(destination.Slice(offset));
            offset += IV.Length;
        }

        EncryptedSessionKey.Span.CopyTo(destination.Slice(offset));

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
        var result = new byte[GetEncodedLength()];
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
        writer.WritePacket(PgpPacketTag.SymmetricKeyEncryptedSessionKey, body, format);
    }

    /// <summary>
    /// Decrypts the session key using the provided passphrase.
    /// </summary>
    /// <param name="passphrase">The passphrase bytes.</param>
    /// <returns>The decrypted session key.</returns>
    /// <exception cref="CryptographicException">If decryption fails.</exception>
    /// <remarks>
    /// <para>
    /// For v4 packets without an encrypted session key, the S2K-derived key is returned directly.
    /// For v4 packets with an encrypted session key, the S2K-derived key is used to decrypt it.
    /// For v6 packets, AEAD decryption is used.
    /// A v4 session-key packet has no authentication of its own; authenticate the
    /// encrypted message with MDC before accepting a passphrase or releasing data.
    /// </para>
    /// </remarks>
    public byte[] DecryptSessionKey(ReadOnlySpan<byte> passphrase)
        => DecryptSessionKeyWithAlgorithm(passphrase, CipherAlgorithm).SessionKey;

    /// <summary>
    /// Decrypts the session key using an explicit algorithm policy and S2K resource limits.
    /// </summary>
    /// <param name="passphrase">The passphrase bytes.</param>
    /// <param name="policy">Optional policy; null uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>The decrypted session key; authenticate the enclosing message before use.</returns>
    public byte[] DecryptSessionKey(ReadOnlySpan<byte> passphrase, SecurityPolicyOptions? policy)
        => DecryptSessionKeyWithAlgorithm(passphrase, CipherAlgorithm, policy).SessionKey;

    internal (SymmetricCipherAlgorithm Algorithm, byte[] SessionKey) DecryptSessionKeyWithAlgorithm(
        ReadOnlySpan<byte> passphrase, SymmetricCipherAlgorithm dataAlgorithm, SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);

        if (Version == Version6)
        {
            ValidateV6WrappingCipher(CipherAlgorithm);
        }
        else if (!EncryptedSessionKey.IsEmpty)
        {
            ValidateV4WrappingCipher(CipherAlgorithm);
            effectivePolicy.ValidateOpenPgpSymmetric((byte)CipherAlgorithm);
        }

        var s2kParams = S2KParameters.Parse(S2kSpecifier.Span);
        var derived = s2kParams.DeriveKey(passphrase, GetKeySize(CipherAlgorithm), effectivePolicy);
        try
        {
            if (Version == Version4)
            {
                if (EncryptedSessionKey.IsEmpty)
                {
                    return (CipherAlgorithm, (byte[])derived.Clone());
                }

                if (S2kSpecifier.Span[0] == (byte)S2KType.Simple)
                {
                    throw new CryptographicException("Encrypted v4 SKESK requires salted S2K.");
                }

                var plaintext = PgpSymmetricCipherHelper.DecryptCfb(
                    EncryptedSessionKey.Span, derived, [], CipherAlgorithm, effectivePolicy);
                try
                {
                    if (plaintext.Length < 1)
                    {
                        throw new CryptographicException("Decrypted session key data too short.");
                    }

                    var algorithm = (SymmetricCipherAlgorithm)plaintext[0];
                    int keySize = GetKeySize(algorithm);
                    if (plaintext.Length != 1 + keySize)
                    {
                        throw new CryptographicException("SKESK session key length does not match its algorithm.");
                    }

                    return (algorithm, plaintext.AsSpan(1).ToArray());
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(plaintext);
                }
            }

            var session = DecryptSessionKeyV6(derived, effectivePolicy);
            // The container supplies the data algorithm. The public primitive returns
            // the key only; message decryption checks it against the container.
            return (dataAlgorithm, session);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(derived);
        }
    }

    private byte[] DecryptSessionKeyV6(byte[] derived, SecurityPolicyOptions? policy)
    {
        if (AeadAlgorithm is not (AeadAlgorithm.Eax or AeadAlgorithm.Ocb or AeadAlgorithm.Gcm))
        {
            throw new NotSupportedException($"SKESK v6 does not support AEAD algorithm {AeadAlgorithm}.");
        }

        PgpSeipdAead.ValidateAeadPolicy(AeadAlgorithm, policy);

        int expectedIvLength = GetIvLength(AeadAlgorithm);
        int length = EncryptedSessionKey.Length - 16;
        if (IV.Length != expectedIvLength || length is not (16 or 24 or 32))
        {
            throw new CryptographicException("Invalid SKESK v6 IV or encrypted session key length.");
        }

        byte[] aad = [0xC3, 6, (byte)CipherAlgorithm, (byte)AeadAlgorithm];
        var kek = new Hkdf.HkdfCore(policy).DeriveKey(derived, [], aad, derived.Length, HashAlgorithmName.SHA256);
        var plaintext = new byte[length];
        bool authenticated = false;
        try
        {
            switch (AeadAlgorithm)
            {
                case AeadAlgorithm.Gcm:
#if NETSTANDARD
                    if (!ManagedAesGcm.TryDecrypt(
                            kek,
                            IV.Span,
                            EncryptedSessionKey.Span.Slice(0, length),
                            EncryptedSessionKey.Span.Slice(length, 16),
                            plaintext,
                            aad))
                    {
                        throw new CryptographicException("SKESK v6 authentication tag verification failed.");
                    }
#else
                    using (var gcm = new System.Security.Cryptography.AesGcm(kek, 16))
                    {
                        gcm.Decrypt(IV.Span, EncryptedSessionKey.Span.Slice(0, length),
                            EncryptedSessionKey.Span.Slice(length, 16), plaintext, aad);
                    }
#endif
                    break;

                case AeadAlgorithm.Eax:
                    if (!AesEaxCore.TryDecryptStatic(
                            plaintext,
                            EncryptedSessionKey.Span.Slice(0, length),
                            EncryptedSessionKey.Span.Slice(length, 16),
                            kek,
                            IV.Span,
                            aad,
                            policy))
                    {
                        throw new CryptographicException("SKESK v6 AES-EAX authentication tag verification failed.");
                    }
                    break;

                case AeadAlgorithm.Ocb:
                    byte[] ocbPlaintext = new AesOcbCore(policy).Decrypt(EncryptedSessionKey.Span, kek, IV.Span, aad);
                    try
                    {
                        ocbPlaintext.CopyTo(plaintext, 0);
                    }
                    finally
                    {
                        SecureMemoryOperations.SecureClear(ocbPlaintext);
                    }
                    break;

                case AeadAlgorithm.None:
                default:
                    throw new NotSupportedException($"SKESK v6 does not support AEAD algorithm {AeadAlgorithm}.");
            }

            authenticated = true;
            return plaintext;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(kek);
            if (!authenticated)
            {
                SecureMemoryOperations.SecureClear(plaintext);
            }
        }
    }

    /// <summary>
    /// Creates a new v4 SKESK packet for password-based encryption.
    /// </summary>
    /// <param name="passphrase">The passphrase to derive the key from.</param>
    /// <param name="sessionKey">The session key to encrypt (or null to use derived key directly).</param>
    /// <param name="cipherAlgorithm">The symmetric cipher algorithm.</param>
    /// <param name="s2kType">The S2K type to use.</param>
    /// <param name="hashAlgorithm">The hash algorithm for S2K.</param>
    /// <returns>A new SKESK packet.</returns>
    public static PgpSymmetricKeyEncryptedSessionKeyPacket Create(
        ReadOnlySpan<byte> passphrase,
        byte[]? sessionKey,
        SymmetricCipherAlgorithm cipherAlgorithm = SymmetricCipherAlgorithm.Aes256,
        S2KType s2kType = S2KType.IteratedAndSalted,
        HashingAlgorithm hashAlgorithm = HashingAlgorithm.Sha256)
        => CreateV4(passphrase, sessionKey, cipherAlgorithm, s2kType, hashAlgorithm, null);

    internal static PgpSymmetricKeyEncryptedSessionKeyPacket CreateV4(
        ReadOnlySpan<byte> passphrase, byte[]? sessionKey, SymmetricCipherAlgorithm cipherAlgorithm,
        S2KType s2kType, HashingAlgorithm hashAlgorithm, SecurityPolicyOptions? policy)
    {
        if (s2kType == S2KType.Simple)
        {
            throw new ArgumentException("New SKESK packets require salted S2K.", nameof(s2kType));
        }

        var effectivePolicy = SecurityPolicy.GetEffective(policy);

        if (sessionKey != null)
        {
            ValidateV4WrappingCipher(cipherAlgorithm);
            effectivePolicy.ValidateOpenPgpSymmetric((byte)cipherAlgorithm);
        }

        if (sessionKey != null && sessionKey.Length != GetKeySize(cipherAlgorithm))
        {
            throw new ArgumentException("Encrypted v4 SKESK requires a matching session key and salted S2K.", nameof(sessionKey));
        }

        var s2kParams = CreateS2kParameters(s2kType, hashAlgorithm);

        // Serialize S2K specifier
        var s2kSpecifier = s2kParams.Serialize();

        // Derive the key encryption key
        int keySize = GetKeySize(cipherAlgorithm);
        var kek = s2kParams.DeriveKey(passphrase, keySize, effectivePolicy);

        try
        {
            ReadOnlyMemory<byte> encryptedSessionKey;

            if (sessionKey == null)
            {
                // No session key - KEK will be used directly
                encryptedSessionKey = ReadOnlyMemory<byte>.Empty;
            }
            else
            {
                // RFC 9580 v4 SKESK has no checksum: algorithm followed by key.
                var plaintext = new byte[1 + sessionKey.Length];
                plaintext[0] = (byte)cipherAlgorithm;
                sessionKey.CopyTo(plaintext.AsSpan(1));

                try
                {
                    encryptedSessionKey = PgpSymmetricCipherHelper.EncryptCfb(
                        plaintext, kek, [], cipherAlgorithm, effectivePolicy);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(plaintext);
                }
            }

            return new PgpSymmetricKeyEncryptedSessionKeyPacket(
                cipherAlgorithm,
                s2kSpecifier,
                encryptedSessionKey);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(kek);
        }
    }

    /// <summary>Creates an RFC 9580 v6 SKESK packet with AEAD (EAX, OCB, or GCM) authentication.</summary>
    /// <param name="passphrase">The passphrase bytes.</param>
    /// <param name="sessionKey">The AES session key to wrap.</param>
    /// <param name="cipherAlgorithm">The AES wrapping cipher.</param>
    /// <param name="aeadAlgorithm">The AEAD mode (EAX, OCB, or GCM).</param>
    /// <param name="s2kType">The S2K derivation type.</param>
    /// <param name="hashAlgorithm">The S2K hash algorithm.</param>
    /// <param name="securityPolicy">The cryptographic validation policy.</param>
    /// <returns>An authenticated v6 session key packet.</returns>
    public static PgpSymmetricKeyEncryptedSessionKeyPacket CreateV6(
        ReadOnlySpan<byte> passphrase, byte[] sessionKey,
        SymmetricCipherAlgorithm cipherAlgorithm = SymmetricCipherAlgorithm.Aes256,
        AeadAlgorithm aeadAlgorithm = AeadAlgorithm.Gcm,
        S2KType s2kType = S2KType.IteratedAndSalted,
        HashingAlgorithm hashAlgorithm = HashingAlgorithm.Sha256,
        SecurityPolicyOptions? securityPolicy = null)
    {
        ValidateV6WrappingCipher(cipherAlgorithm);
        if (s2kType == S2KType.Simple)
        {
            throw new ArgumentException("New SKESK packets require salted S2K.", nameof(s2kType));
        }

        if (aeadAlgorithm is not (AeadAlgorithm.Eax or AeadAlgorithm.Ocb or AeadAlgorithm.Gcm))
        {
            throw new NotSupportedException($"SKESK v6 does not support AEAD algorithm {aeadAlgorithm}.");
        }

        PgpSeipdAead.ValidateAeadPolicy(aeadAlgorithm, securityPolicy);

        if (sessionKey.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("SKESK v6 requires an AES session key.", nameof(sessionKey));
        }

        var parameters = CreateS2kParameters(s2kType, hashAlgorithm);
        var derived = parameters.DeriveKey(passphrase, GetKeySize(cipherAlgorithm), securityPolicy);
        byte[] aad = [0xC3, 6, (byte)cipherAlgorithm, (byte)aeadAlgorithm];
        byte[]? kek = null;
        try
        {
            kek = new Hkdf.HkdfCore(securityPolicy).DeriveKey(derived, [], aad, derived.Length, HashAlgorithmName.SHA256);
            int ivLength = GetIvLength(aeadAlgorithm);
            var iv = new byte[ivLength];
            SecureRandomNumberGenerator.Fill(iv);

            byte[] encrypted;
            switch (aeadAlgorithm)
            {
                case AeadAlgorithm.Gcm:
                    encrypted = new byte[sessionKey.Length + 16];
#if NETSTANDARD
                    ManagedAesGcm.Encrypt(kek, iv, sessionKey, encrypted.AsSpan(0, sessionKey.Length), encrypted.AsSpan(sessionKey.Length), aad);
#else
                    using (var gcm = new System.Security.Cryptography.AesGcm(kek, 16))
                    {
                        gcm.Encrypt(iv, sessionKey, encrypted.AsSpan(0, sessionKey.Length), encrypted.AsSpan(sessionKey.Length), aad);
                    }
#endif
                    break;

                case AeadAlgorithm.Eax:
                    encrypted = new byte[sessionKey.Length + 16];
                    if (!AesEaxCore.TryEncryptStatic(
                            encrypted.AsSpan(0, sessionKey.Length),
                            encrypted.AsSpan(sessionKey.Length, 16),
                            sessionKey,
                            kek,
                            iv,
                            aad,
                            16,
                            securityPolicy))
                    {
                        throw new CryptographicException("SKESK v6 AES-EAX encryption failed.");
                    }
                    break;

                case AeadAlgorithm.Ocb:
                    encrypted = new AesOcbCore(securityPolicy).Encrypt(sessionKey, kek, iv, aad).Ciphertext;
                    break;

                case AeadAlgorithm.None:
                default:
                    throw new NotSupportedException($"SKESK v6 does not support AEAD algorithm {aeadAlgorithm}.");
            }

            return new PgpSymmetricKeyEncryptedSessionKeyPacket(cipherAlgorithm, aeadAlgorithm,
                parameters.Serialize(), iv, encrypted);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(derived);
            if (kek != null)
            {
                SecureMemoryOperations.SecureClear(kek);
            }
        }
    }

    private static S2KParameters CreateS2kParameters(S2KType s2kType, HashingAlgorithm hashAlgorithm)
    {
        // Create S2K parameters
        S2KParameters s2kParams;
        if (s2kType == S2KType.Argon2)
        {
            s2kParams = S2KParameters.CreateArgon2();
        }
        else
        {
            byte encodedCount = s2kType == S2KType.IteratedAndSalted ? (byte)0xC0 : (byte)0;
            s2kParams = s2kType switch
            {
                S2KType.Salted => S2KParameters.CreateSalted(hashAlgorithm),
                S2KType.IteratedAndSalted => S2KParameters.CreateIterated(hashAlgorithm, encodedCount),
                _ => throw new ArgumentException($"Unsupported S2K type: {s2kType}", nameof(s2kType))
            };
        }

        return s2kParams;
    }

    private static void ValidateV4WrappingCipher(SymmetricCipherAlgorithm algorithm)
    {
        if (!PgpSymmetricCipherHelper.IsSupported(algorithm))
        {
            throw new NotSupportedException($"SKESK v4 session wrapping does not support {algorithm}.");
        }
    }

    private static void ValidateV6WrappingCipher(SymmetricCipherAlgorithm algorithm)
    {
        if (algorithm is not (SymmetricCipherAlgorithm.Aes128 or SymmetricCipherAlgorithm.Aes192 or SymmetricCipherAlgorithm.Aes256))
        {
            throw new NotSupportedException("SKESK v6 session wrapping currently supports only AES.");
        }
    }

    /// <summary>
    /// Gets the key size in bytes for a cipher algorithm.
    /// </summary>
    private static int GetKeySize(SymmetricCipherAlgorithm algorithm)
        => PgpSymmetricCipherHelper.GetKeySize(algorithm);

    /// <summary>
    /// Returns a string representation of this packet.
    /// </summary>
    public override string ToString()
    {
        if (Version == Version4)
        {
            string eskInfo = EncryptedSessionKey.Length > 0
                ? $", ESK={EncryptedSessionKey.Length} bytes"
                : ", direct key";
            return $"SKESK(v4, {CipherAlgorithm}, S2K={S2kSpecifier.Length} bytes{eskInfo})";
        }
        else
        {
            return $"SKESK(v6, {CipherAlgorithm}, {AeadAlgorithm}, IV={IV.Length}, ESK={EncryptedSessionKey.Length} bytes)";
        }
    }

    /// <inheritdoc />
    public bool Equals(PgpSymmetricKeyEncryptedSessionKeyPacket other)
    {
        return Version == other.Version
            && CipherAlgorithm == other.CipherAlgorithm
            && AeadAlgorithm == other.AeadAlgorithm
            && S2kSpecifier.Span.SequenceEqual(other.S2kSpecifier.Span)
            && IV.Span.SequenceEqual(other.IV.Span)
            && EncryptedSessionKey.Span.SequenceEqual(other.EncryptedSessionKey.Span);
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is PgpSymmetricKeyEncryptedSessionKeyPacket other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        unchecked
        {
            int hash = 17;
            hash = hash * 31 + Version;
            hash = hash * 31 + (int)CipherAlgorithm;
            hash = hash * 31 + (int)AeadAlgorithm;
            foreach (var b in S2kSpecifier.Span)
            {
                hash = hash * 31 + b;
            }

            foreach (var b in EncryptedSessionKey.Span)
            {
                hash = hash * 31 + b;
            }

            return hash;
        }
    }

    /// <summary>
    /// Equality operator.
    /// </summary>
    public static bool operator ==(PgpSymmetricKeyEncryptedSessionKeyPacket left, PgpSymmetricKeyEncryptedSessionKeyPacket right) => left.Equals(right);

    /// <summary>
    /// Inequality operator.
    /// </summary>
    public static bool operator !=(PgpSymmetricKeyEncryptedSessionKeyPacket left, PgpSymmetricKeyEncryptedSessionKeyPacket right) => !left.Equals(right);
}
