using System.Security.Cryptography;
using HeroCrypt.Operations;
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
        if (Version == Version6 || !EncryptedSessionKey.IsEmpty)
        {
            ValidateWrappingCipher(CipherAlgorithm);
        }

        var s2kParams = S2KParameters.Parse(S2kSpecifier.Span);
        var derived = s2kParams.DeriveKey(passphrase, GetKeySize(CipherAlgorithm), policy);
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

                var plaintext = DecryptCfb(EncryptedSessionKey.Span, derived, CipherAlgorithm);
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

            var session = DecryptSessionKeyV6(derived, policy);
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
#if NETSTANDARD
        throw new PlatformNotSupportedException("AEAD decryption requires .NET Core 3.0 or later.");
#else
        if (AeadAlgorithm != AeadAlgorithm.Gcm)
        {
            throw new NotSupportedException("SKESK v6 currently supports only GCM.");
        }

        int length = EncryptedSessionKey.Length - 16;
        if (IV.Length != 12 || length is not (16 or 24 or 32))
        {
            throw new CryptographicException("Invalid SKESK v6 IV or encrypted session key length.");
        }

        byte[] aad = [0xC3, 6, (byte)CipherAlgorithm, (byte)AeadAlgorithm];
        var kek = new Hkdf.HkdfCore(policy).DeriveKey(derived, [], aad, derived.Length, HashAlgorithmName.SHA256);
        var plaintext = new byte[length];
        bool authenticated = false;
        try
        {
            using var gcm = new System.Security.Cryptography.AesGcm(kek, 16);
            gcm.Decrypt(IV.Span, EncryptedSessionKey.Span.Slice(0, length),
                EncryptedSessionKey.Span.Slice(length, 16), plaintext, aad);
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
#endif
    }

    private static byte[] DecryptCfb(ReadOnlySpan<byte> ciphertext, byte[] key, SymmetricCipherAlgorithm algorithm)
    {
        // OpenPGP CFB decryption with zero IV
        // Implemented manually to handle non-block-aligned input
        int blockSize = GetBlockSize(algorithm);
        var feedback = new byte[blockSize]; // Start with zero IV
        var plaintext = new byte[ciphertext.Length];

        using var aes = Aes.Create();
        aes.Key = key;
        // OpenPGP CFB encrypts feedback blocks into keystream; data is XORed separately.
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        using var encryptor = aes.CreateEncryptor();
        var keystreamBlock = new byte[blockSize];

        int offset = 0;
        while (offset < ciphertext.Length)
        {
            // Encrypt the feedback to get keystream
            encryptor.TransformBlock(feedback, 0, blockSize, keystreamBlock, 0);

            // Process up to one block
            int bytesToProcess = Math.Min(blockSize, ciphertext.Length - offset);
            for (int i = 0; i < bytesToProcess; i++)
            {
                plaintext[offset + i] = (byte)(ciphertext[offset + i] ^ keystreamBlock[i]);
            }

            // Update feedback with ciphertext (for full-block CFB)
            if (bytesToProcess == blockSize)
            {
                ciphertext.Slice(offset, blockSize).CopyTo(feedback);
            }
            else
            {
                // Partial block: shift feedback left and append ciphertext bytes
                Array.Copy(feedback, bytesToProcess, feedback, 0, blockSize - bytesToProcess);
                ciphertext.Slice(offset, bytesToProcess).CopyTo(feedback.AsSpan(blockSize - bytesToProcess));
            }

            offset += bytesToProcess;
        }

        return plaintext;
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

        if (sessionKey != null)
        {
            ValidateWrappingCipher(cipherAlgorithm);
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
        var kek = s2kParams.DeriveKey(passphrase, keySize, policy);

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
                    encryptedSessionKey = EncryptCfb(plaintext, kek, cipherAlgorithm);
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

    /// <summary>Creates an RFC 9580 v6 SKESK packet with AES-GCM authentication.</summary>
    /// <param name="passphrase">The passphrase bytes.</param>
    /// <param name="sessionKey">The AES session key to wrap.</param>
    /// <param name="cipherAlgorithm">The AES wrapping cipher.</param>
    /// <param name="aeadAlgorithm">The AEAD mode; GCM is supported.</param>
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
#if NETSTANDARD
        throw new PlatformNotSupportedException("AEAD encryption requires .NET Core 3.0 or later.");
#else
        ValidateWrappingCipher(cipherAlgorithm);
        if (s2kType == S2KType.Simple)
        {
            throw new ArgumentException("New SKESK packets require salted S2K.", nameof(s2kType));
        }

        if (aeadAlgorithm != AeadAlgorithm.Gcm)
        {
            throw new NotSupportedException("SKESK v6 currently supports only GCM.");
        }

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
            var iv = new byte[12];
            SecureRandomNumberGenerator.Fill(iv);

            var encrypted = new byte[sessionKey.Length + 16];
            using var gcm = new System.Security.Cryptography.AesGcm(kek, 16);
            gcm.Encrypt(iv, sessionKey, encrypted.AsSpan(0, sessionKey.Length), encrypted.AsSpan(sessionKey.Length), aad);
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
#endif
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

    private static void ValidateWrappingCipher(SymmetricCipherAlgorithm algorithm)
    {
        if (algorithm is not (SymmetricCipherAlgorithm.Aes128 or SymmetricCipherAlgorithm.Aes192 or SymmetricCipherAlgorithm.Aes256))
        {
            throw new NotSupportedException("SKESK session wrapping currently supports only AES.");
        }
    }

    private static byte[] EncryptCfb(byte[] plaintext, byte[] key, SymmetricCipherAlgorithm algorithm)
    {
        // OpenPGP CFB encryption with zero IV
        // Implemented manually to handle non-block-aligned input
        int blockSize = GetBlockSize(algorithm);
        var feedback = new byte[blockSize]; // Start with zero IV
        var ciphertext = new byte[plaintext.Length];

        using var aes = Aes.Create();
        aes.Key = key;
        // OpenPGP CFB encrypts feedback blocks into keystream; data is XORed separately.
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        using var encryptor = aes.CreateEncryptor();
        var keystreamBlock = new byte[blockSize];

        int offset = 0;
        while (offset < plaintext.Length)
        {
            // Encrypt the feedback to get keystream
            encryptor.TransformBlock(feedback, 0, blockSize, keystreamBlock, 0);

            // Process up to one block
            int bytesToProcess = Math.Min(blockSize, plaintext.Length - offset);
            for (int i = 0; i < bytesToProcess; i++)
            {
                ciphertext[offset + i] = (byte)(plaintext[offset + i] ^ keystreamBlock[i]);
            }

            // Update feedback with ciphertext (for full-block CFB)
            if (bytesToProcess == blockSize)
            {
                Array.Copy(ciphertext, offset, feedback, 0, blockSize);
            }
            else
            {
                // Partial block: shift feedback left and append ciphertext bytes
                Array.Copy(feedback, bytesToProcess, feedback, 0, blockSize - bytesToProcess);
                Array.Copy(ciphertext, offset, feedback, blockSize - bytesToProcess, bytesToProcess);
            }

            offset += bytesToProcess;
        }

        return ciphertext;
    }

    /// <summary>
    /// Gets the key size in bytes for a cipher algorithm.
    /// </summary>
    private static int GetKeySize(SymmetricCipherAlgorithm algorithm)
    {
#pragma warning disable CS0618 // Suppress obsolete warning for OpenPGP compatibility
        return algorithm switch
        {
            SymmetricCipherAlgorithm.Idea => 16,
            SymmetricCipherAlgorithm.TripleDes => 24,
            SymmetricCipherAlgorithm.Cast5 => 16,
            SymmetricCipherAlgorithm.Blowfish => 16,
            SymmetricCipherAlgorithm.Aes128 => 16,
            SymmetricCipherAlgorithm.Aes192 => 24,
            SymmetricCipherAlgorithm.Aes256 => 32,
            SymmetricCipherAlgorithm.Twofish => 32,
            SymmetricCipherAlgorithm.Camellia128 => 16,
            SymmetricCipherAlgorithm.Camellia192 => 24,
            SymmetricCipherAlgorithm.Camellia256 => 32,
            _ => throw new ArgumentException($"Unknown cipher algorithm: {algorithm}", nameof(algorithm))
        };
#pragma warning restore CS0618
    }

    /// <summary>
    /// Gets the block size in bytes for a cipher algorithm.
    /// </summary>
    private static int GetBlockSize(SymmetricCipherAlgorithm algorithm)
    {
#pragma warning disable CS0618 // Suppress obsolete warning for OpenPGP compatibility
        return algorithm switch
        {
            // 64-bit block size ciphers
            SymmetricCipherAlgorithm.Idea => 8,
            SymmetricCipherAlgorithm.TripleDes => 8,
            SymmetricCipherAlgorithm.Cast5 => 8,
            SymmetricCipherAlgorithm.Blowfish => 8,
            // 128-bit block size ciphers
            SymmetricCipherAlgorithm.Aes128 => 16,
            SymmetricCipherAlgorithm.Aes192 => 16,
            SymmetricCipherAlgorithm.Aes256 => 16,
            SymmetricCipherAlgorithm.Twofish => 16,
            SymmetricCipherAlgorithm.Camellia128 => 16,
            SymmetricCipherAlgorithm.Camellia192 => 16,
            SymmetricCipherAlgorithm.Camellia256 => 16,
            _ => throw new ArgumentException($"Unknown cipher algorithm: {algorithm}", nameof(algorithm))
        };
#pragma warning restore CS0618
    }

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
