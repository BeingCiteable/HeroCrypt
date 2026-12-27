using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.S2K;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.OpenPgp;

/// <summary>
/// Fluent builder for encrypting OpenPGP messages.
/// </summary>
/// <remarks>
/// <para>
/// <b>Usage example:</b>
/// <code>
/// var encrypted = PgpMessageEncryptor.Create()
///     .AddRecipient(publicKeyRing)
///     .WithAes256()
///     .Encrypt(plaintext);
/// </code>
/// </para>
/// <para>
/// <b>Default behavior:</b>
/// <list type="bullet">
///   <item>Symmetric algorithm: AES-256</item>
///   <item>SEIPD version: 1 (CFB + MDC for compatibility)</item>
///   <item>Data format: Binary</item>
/// </list>
/// </para>
/// </remarks>
public sealed class PgpMessageEncryptor : IDisposable
{
    private readonly List<PgpPublicKeyPacket> recipients = [];
    private readonly List<PgpPublicKeyRing> recipientRings = [];
    private readonly List<byte[]> passphrases = [];
    private SymmetricCipherAlgorithm symmetricAlgorithm = SymmetricCipherAlgorithm.Aes256;
    private AeadAlgorithm aeadAlgorithm = AeadAlgorithm.None;
    private PgpCompressionAlgorithm compressionAlgorithm = PgpCompressionAlgorithm.Uncompressed;
    private PgpLiteralDataFormat dataFormat = PgpLiteralDataFormat.Binary;
    private string fileName = string.Empty;
    private DateTimeOffset fileDate = DateTimeOffset.UtcNow;
    private S2KType s2kType = S2KType.IteratedAndSalted;
    private readonly HashingAlgorithm s2kHashAlgorithm = HashingAlgorithm.Sha256;
    private SecurityPolicyOptions securityPolicy = SecurityPolicy.CurrentPolicy;
    private bool disposed;

    private PgpMessageEncryptor()
    {
    }

    /// <summary>
    /// Creates a new message encryptor.
    /// </summary>
    /// <returns>A new PgpMessageEncryptor instance.</returns>
    public static PgpMessageEncryptor Create() => new();

    /// <summary>
    /// Sets the security policy for cryptographic validation.
    /// </summary>
    /// <param name="policy">The security policy to use.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        ThrowIfDisposed();
        securityPolicy = policy;
        return this;
    }

    /// <summary>
    /// Sets the security policy for cryptographic validation.
    /// </summary>
    /// <param name="configure">Function to configure the security policy.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithSecurityPolicy(Func<SecurityPolicyOptions, SecurityPolicyOptions> configure)
    {
        ThrowIfDisposed();
        securityPolicy = configure(SecurityPolicy.CurrentPolicy);
        return this;
    }

    /// <summary>
    /// Adds a recipient by their public key ring.
    /// </summary>
    /// <param name="keyRing">The recipient's public key ring.</param>
    /// <returns>This encryptor for chaining.</returns>
    /// <remarks>
    /// At encryption time, selects a currently authorized encryption subkey,
    /// or a primary key with authenticated encryption permission. Binding,
    /// expiration and revocation evidence is checked; external key trust and
    /// freshness remain the caller's responsibility.
    /// </remarks>
    public PgpMessageEncryptor AddRecipient(PgpPublicKeyRing keyRing)
    {
        ThrowIfDisposed();

        // Keep a stable packet snapshot, but evaluate current policy at Encrypt.
        recipientRings.Add(PgpPublicKeyRing.Read(keyRing.ToArray()));
        return this;
    }

    /// <summary>
    /// Adds a recipient by their public key packet.
    /// </summary>
    /// <param name="publicKey">The recipient's public key.</param>
    /// <returns>This encryptor for chaining.</returns>
    /// <remarks>Trust and usage policy are caller-managed unless the same key is also in a configured ring.</remarks>
    public PgpMessageEncryptor AddRecipient(PgpPublicKeyPacket publicKey)
    {
        ThrowIfDisposed();
        recipients.Add(publicKey);
        return this;
    }

    /// <summary>
    /// Adds a passphrase for password-based encryption.
    /// </summary>
    /// <param name="passphrase">The passphrase bytes.</param>
    /// <returns>This encryptor for chaining.</returns>
    /// <remarks>
    /// Multiple passphrases can be added to allow decryption with any of them.
    /// Password-based encryption can be combined with public-key encryption.
    /// </remarks>
    public PgpMessageEncryptor WithPassphrase(byte[] passphrase)
    {
        ThrowIfDisposed();
        if (passphrase == null || passphrase.Length == 0)
        {
            throw new ArgumentException("Passphrase cannot be null or empty.", nameof(passphrase));
        }

        passphrases.Add([.. passphrase]);
        return this;
    }

    /// <summary>
    /// Adds a passphrase for password-based encryption.
    /// </summary>
    /// <param name="passphrase">The passphrase string (UTF-8 encoded).</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithPassphrase(string passphrase)
    {
        ThrowIfDisposed();
        if (string.IsNullOrEmpty(passphrase))
        {
            throw new ArgumentException("Passphrase cannot be null or empty.", nameof(passphrase));
        }

        passphrases.Add(Encoding.UTF8.GetBytes(passphrase));
        return this;
    }

    /// <summary>
    /// Sets the S2K type for password-based encryption.
    /// </summary>
    /// <param name="type">The S2K type to use.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithS2KType(S2KType type)
    {
        ThrowIfDisposed();
        s2kType = type;
        return this;
    }

    /// <summary>
    /// Uses Argon2 for password-based key derivation (RFC 9580).
    /// </summary>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithArgon2()
    {
        return WithS2KType(S2KType.Argon2);
    }

    /// <summary>
    /// Sets the symmetric cipher algorithm.
    /// </summary>
    /// <param name="algorithm">The symmetric algorithm to use.</param>
    /// <returns>This encryptor for chaining.</returns>
    /// <remarks>
    /// <para>
    /// <b>Security Warning:</b> Legacy algorithms (3DES, Blowfish, CAST5, IDEA) have
    /// 64-bit block sizes and are vulnerable to birthday attacks. Use AES-256 for new messages.
    /// </para>
    /// </remarks>
    public PgpMessageEncryptor WithSymmetricAlgorithm(SymmetricCipherAlgorithm algorithm)
    {
        ThrowIfDisposed();

        // Emit runtime warnings for weak algorithms
        // Suppress obsolete warning - we're intentionally checking for deprecated algorithms
#pragma warning disable CS0618
        var algorithmName = algorithm switch
        {
            SymmetricCipherAlgorithm.TripleDes => "3DES",
            SymmetricCipherAlgorithm.Blowfish => "Blowfish",
            SymmetricCipherAlgorithm.Cast5 => "CAST5",
            SymmetricCipherAlgorithm.Idea => "IDEA",
            _ => null
        };
#pragma warning restore CS0618

        if (algorithmName != null)
        {
            CryptoAudit.CheckAlgorithm(algorithmName);
            securityPolicy.ValidateOpenPgpSymmetric((byte)algorithm);
        }

        symmetricAlgorithm = algorithm;
        return this;
    }

    /// <summary>
    /// Uses AES-128 for session key encryption.
    /// </summary>
    public PgpMessageEncryptor WithAes128() => WithSymmetricAlgorithm(SymmetricCipherAlgorithm.Aes128);

    /// <summary>
    /// Uses AES-192 for session key encryption.
    /// </summary>
    public PgpMessageEncryptor WithAes192() => WithSymmetricAlgorithm(SymmetricCipherAlgorithm.Aes192);

    /// <summary>
    /// Uses AES-256 for session key encryption (default).
    /// </summary>
    public PgpMessageEncryptor WithAes256() => WithSymmetricAlgorithm(SymmetricCipherAlgorithm.Aes256);

    /// <summary>
    /// Enables AEAD encryption (SEIPD v2) with the specified algorithm.
    /// </summary>
    /// <param name="algorithm">GCM, the supported AEAD mode; None selects CFB/MDC.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithAead(AeadAlgorithm algorithm = AeadAlgorithm.Gcm)
    {
        ThrowIfDisposed();
        aeadAlgorithm = algorithm;
        return this;
    }

    /// <summary>
    /// Enables compression before encryption.
    /// </summary>
    /// <param name="algorithm">The compression algorithm.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithCompression(PgpCompressionAlgorithm algorithm)
    {
        ThrowIfDisposed();
        compressionAlgorithm = algorithm;
        return this;
    }

    /// <summary>
    /// Sets the filename stored in the literal data packet.
    /// </summary>
    /// <param name="fileName">The filename (optional, can be empty).</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithFileName(string fileName)
    {
        ThrowIfDisposed();
        this.fileName = fileName ?? string.Empty;
        return this;
    }

    /// <summary>
    /// Sets the file modification date stored in the literal data packet.
    /// </summary>
    /// <param name="date">The modification date.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithFileDate(DateTimeOffset date)
    {
        ThrowIfDisposed();
        fileDate = date;
        return this;
    }

    /// <summary>
    /// Sets the data format for the literal data packet.
    /// </summary>
    /// <param name="format">The data format (Binary, Text, or Utf8).</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithFormat(PgpLiteralDataFormat format)
    {
        ThrowIfDisposed();
        dataFormat = format;
        return this;
    }

    /// <summary>
    /// Encrypts the specified plaintext.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <returns>The encrypted message.</returns>
    /// <exception cref="InvalidOperationException">If no recipients or passphrases have been added.</exception>
    public PgpEncryptedMessage Encrypt(ReadOnlySpan<byte> plaintext)
    {
        ThrowIfDisposed();

        if (recipients.Count == 0 && recipientRings.Count == 0 && passphrases.Count == 0)
        {
            throw new InvalidOperationException("At least one recipient or passphrase must be added before encryption.");
        }

        if (symmetricAlgorithm is not (SymmetricCipherAlgorithm.Aes128 or SymmetricCipherAlgorithm.Aes192 or SymmetricCipherAlgorithm.Aes256))
            throw new NotSupportedException("OpenPGP message encryption currently supports only AES-128, AES-192 and AES-256.");
        securityPolicy.ValidateOpenPgpSymmetric((byte)symmetricAlgorithm);

        var atTime = DateTimeOffset.UtcNow;
        var encryptionRecipients = new List<PgpPublicKeyPacket>(recipients);
        foreach (var ring in recipientRings)
            encryptionRecipients.Add(PgpEncryptionKeyPolicy.Select(ring, atTime));
        foreach (var recipient in encryptionRecipients)
        {
            foreach (var ring in recipientRings)
            {
                if (PgpSigningKeyPolicy.Contains(ring, recipient) &&
                    !PgpEncryptionKeyPolicy.TryAuthorize(ring, recipient, atTime, out var error))
                    throw new InvalidOperationException("Configured recipient ring does not authorize encryption: " + error);
            }
        }

        // 1. Create literal data packet and serialize with header
        var literalPacket = new PgpLiteralDataPacket(dataFormat, fileName, fileDate, plaintext.ToArray());
        byte[] literalPacketData;
        using (var literalMs = new MemoryStream())
        {
            using var literalWriter = new PgpPacketWriter(literalMs);
            literalPacket.WriteTo(literalWriter);
            literalPacketData = literalMs.ToArray();
        }

        // 2. Optionally compress
        byte[] dataToEncrypt;
        bool isCompressed = compressionAlgorithm != PgpCompressionAlgorithm.Uncompressed;

        if (isCompressed)
        {
            var compressedPacket = PgpCompressedDataPacket.Create(literalPacketData, compressionAlgorithm);
            byte[] compressedBody = compressedPacket.ToArray();
            // Write compressed packet with header
            using var compressedMs = new MemoryStream();
            using var compressedWriter = new PgpPacketWriter(compressedMs);
            compressedWriter.WritePacket(PgpPacketTag.CompressedData, compressedBody, PgpPacketFormat.New);
            dataToEncrypt = compressedMs.ToArray();
        }
        else
        {
            dataToEncrypt = literalPacketData;
        }

        // 3. Generate session key
        byte[] sessionKey = PgpKeyEncryption.GenerateSessionKey(symmetricAlgorithm);

        try
        {
            // 4. Create PKESK packets for each recipient
            var pkeskPackets = new List<byte[]>();
            var recipientInfos = new List<PgpRecipientInfo>();
            foreach (var recipient in encryptionRecipients)
            {
                var pkeskData = CreatePkeskPacket(recipient, sessionKey);
                pkeskPackets.Add(pkeskData);
                recipientInfos.Add(PgpRecipientInfo.FromPacket(PgpPublicKeyEncryptedSessionKeyPacket.Read(pkeskData)));
            }

            // 4b. Create SKESK packets for each passphrase
            var skeskPackets = new List<byte[]>();
            foreach (var passphrase in passphrases)
            {
                var skeskData = CreateSkeskPacket(passphrase, sessionKey);
                skeskPackets.Add(skeskData);
            }

            // 5. Encrypt with SEIPD
            byte[] seipdData;
            int seipdVersion;

            if (aeadAlgorithm != AeadAlgorithm.None)
            {
                // SEIPD v2 with AEAD
                seipdData = EncryptSeipdV2(dataToEncrypt, sessionKey);
                seipdVersion = 2;
            }
            else
            {
                // SEIPD v1 with CFB + MDC
                seipdData = EncryptSeipdV1(dataToEncrypt, sessionKey);
                seipdVersion = 1;
            }

            // 6. Combine all packets
            using var output = new MemoryStream();
            using var writer = new PgpPacketWriter(output);

            // Write SKESK packets first (per OpenPGP convention)
            foreach (var skesk in skeskPackets)
            {
                writer.WritePacket(PgpPacketTag.SymmetricKeyEncryptedSessionKey, skesk, PgpPacketFormat.New);
            }

            // Write PKESK packets
            foreach (var pkesk in pkeskPackets)
            {
                writer.WritePacket(PgpPacketTag.PublicKeyEncryptedSessionKey, pkesk, PgpPacketFormat.New);
            }

            writer.WritePacket(PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData, seipdData, PgpPacketFormat.New);

            return new PgpEncryptedMessage(
                output.ToArray(),
                recipientInfos.ToArray(),
                seipdVersion,
                symmetricAlgorithm,
                aeadAlgorithm,
                isCompressed,
                skeskPackets.Count > 0);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sessionKey);
        }
    }

    /// <summary>
    /// Encrypts a text string as UTF-8.
    /// </summary>
    /// <param name="text">The text to encrypt.</param>
    /// <returns>The encrypted message.</returns>
    public PgpEncryptedMessage EncryptText(string text)
    {
        ThrowIfDisposed();
#if !NETSTANDARD
        ArgumentNullException.ThrowIfNull(text);
#else
        if (text == null) throw new ArgumentNullException(nameof(text));
#endif

        return WithFormat(PgpLiteralDataFormat.Utf8).Encrypt(Encoding.UTF8.GetBytes(text));
    }

    private byte[] CreatePkeskPacket(PgpPublicKeyPacket recipient, byte[] sessionKey)
    {
        byte[] encryptedSessionKey;

        if (recipient.Algorithm == PgpPublicKeyAlgorithm.RsaEncryptOrSign ||
#pragma warning disable CS0618 // Obsolete member
            recipient.Algorithm == PgpPublicKeyAlgorithm.RsaEncryptOnly)
#pragma warning restore CS0618
        {
            encryptedSessionKey = PgpKeyEncryption.EncryptSessionKeyRsa(sessionKey, symmetricAlgorithm, recipient, securityPolicy, aeadAlgorithm != AeadAlgorithm.None);
        }
        else
        {
            encryptedSessionKey = recipient.Algorithm == PgpPublicKeyAlgorithm.X25519
                ? PgpKeyEncryption.EncryptSessionKeyX25519(sessionKey, recipient, securityPolicy)
                : throw new NotSupportedException($"Public key algorithm {recipient.Algorithm} is not supported for encryption.");
        }

        if (recipient.Algorithm == PgpPublicKeyAlgorithm.X25519 && aeadAlgorithm == AeadAlgorithm.None)
        {
            var v3Payload = new byte[encryptedSessionKey.Length + 1];
            encryptedSessionKey.AsSpan(0, 33).CopyTo(v3Payload);
            v3Payload[32]++;
            v3Payload[33] = (byte)symmetricAlgorithm;
            encryptedSessionKey.AsSpan(33).CopyTo(v3Payload.AsSpan(34));
            encryptedSessionKey = v3Payload;
        }

        // The data container determines the session-packet version.
        PgpPublicKeyEncryptedSessionKeyPacket pkesk;

        if (aeadAlgorithm != AeadAlgorithm.None)
        {
            // Version 6 PKESK uses fingerprint
            pkesk = new PgpPublicKeyEncryptedSessionKeyPacket(
                recipient.Version,
                recipient.ComputeFingerprint(),
                recipient.Algorithm,
                encryptedSessionKey);
        }
        else
        {
            // Version 3 PKESK uses key ID
            pkesk = new PgpPublicKeyEncryptedSessionKeyPacket(
                recipient.GetKeyId(),
                recipient.Algorithm,
                encryptedSessionKey);
        }

        return pkesk.ToArray();
    }

    private byte[] CreateSkeskPacket(byte[] passphrase, byte[] sessionKey)
    {
        var skesk = aeadAlgorithm == AeadAlgorithm.None
            ? PgpSymmetricKeyEncryptedSessionKeyPacket.CreateV4(passphrase, sessionKey,
                symmetricAlgorithm, s2kType, s2kHashAlgorithm, securityPolicy)
            : PgpSymmetricKeyEncryptedSessionKeyPacket.CreateV6(passphrase, sessionKey,
                symmetricAlgorithm, aeadAlgorithm, s2kType, s2kHashAlgorithm, securityPolicy);

        return skesk.ToArray();
    }

    private byte[] EncryptSeipdV1(byte[] plaintext, byte[] sessionKey)
    {
        int blockSize = GetBlockSize(symmetricAlgorithm);

        // Generate random prefix (block size bytes)
        byte[] prefix = new byte[blockSize + 2];
        SecureRandomNumberGenerator.Fill(prefix.AsSpan(0, blockSize));

        // Quick check: repeat last 2 bytes
        prefix[blockSize] = prefix[blockSize - 2];
        prefix[blockSize + 1] = prefix[blockSize - 1];

        // Build plaintext for MDC calculation: prefix || literal || MDC header
        // MDC header is 0xD3 0x14 (packet tag 19 new format, length 20)
        byte[] mdcHeader = [0xD3, 0x14];

        // Calculate MDC: SHA-1(prefix || plaintext || mdcHeader)
        // SHA-1 is required by RFC 4880 for SEIPD v1 MDC - we cannot use a different hash
#pragma warning disable CA5350 // SHA-1 is weak, but required by OpenPGP SEIPD v1 specification
        byte[] mdcHash;
#if NETSTANDARD
        using (var sha1 = SHA1.Create())
        {
            sha1.TransformBlock(prefix, 0, prefix.Length, null, 0);
            sha1.TransformBlock(plaintext, 0, plaintext.Length, null, 0);
            sha1.TransformFinalBlock(mdcHeader, 0, mdcHeader.Length);
            mdcHash = sha1.Hash!;
        }
#else
        using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1))
        {
            sha1.AppendData(prefix);
            sha1.AppendData(plaintext);
            sha1.AppendData(mdcHeader);
            mdcHash = sha1.GetHashAndReset();
        }
#endif
#pragma warning restore CA5350

        // Full plaintext: prefix || data || MDC packet (0xD3 0x14 || hash)
        byte[] fullPlaintext = new byte[prefix.Length + plaintext.Length + 2 + 20];
        int offset = 0;
        prefix.CopyTo(fullPlaintext.AsSpan(offset));
        offset += prefix.Length;
        plaintext.CopyTo(fullPlaintext.AsSpan(offset));
        offset += plaintext.Length;
        mdcHeader.CopyTo(fullPlaintext.AsSpan(offset));
        offset += 2;
        mdcHash.CopyTo(fullPlaintext.AsSpan(offset));

        // CFB encrypt
        byte[] encrypted = CfbEncrypt(fullPlaintext, sessionKey, blockSize);

        // SEIPD v1 packet: version(1) || encrypted data
        byte[] seipdBody = new byte[1 + encrypted.Length];
        seipdBody[0] = 1; // version
        encrypted.CopyTo(seipdBody.AsSpan(1));

        return seipdBody;
    }

    private byte[] CfbEncrypt(byte[] plaintext, byte[] key, int blockSize)
    {
        // OpenPGP CFB mode per RFC 4880 Section 13.9
        // Note: The "resync" described in RFC 4880 is confusingly written. In practice:
        // 1. Encrypt the blockSize+2 byte prefix using standard CFB
        // 2. After the quick check, continue CFB using the REMAINING FRE bytes
        // 3. This means we don't reset FRE, we continue from where we left off
        //
        // This matches the decryption approach and is compatible with BouncyCastle.

        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB; // We implement CFB manually for OpenPGP variant
        aes.Padding = PaddingMode.None;

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] fr = new byte[blockSize]; // Feedback register (starts as zeros - this is the IV)
        byte[] fre = new byte[blockSize]; // Encrypted feedback register

        using var encryptor = aes.CreateEncryptor();

        try
        {
            // Phase 1: Encrypt the first blockSize bytes
            encryptor.TransformBlock(fr, 0, blockSize, fre, 0);
            for (int i = 0; i < blockSize; i++)
            {
                ciphertext[i] = (byte)(plaintext[i] ^ fre[i]);
            }

            // Update FR to first ciphertext block
            Array.Copy(ciphertext, 0, fr, 0, blockSize);

            // Encrypt FR for the quick check and continuation
            encryptor.TransformBlock(fr, 0, blockSize, fre, 0);

            // Encrypt quick check bytes (positions blockSize and blockSize+1)
            ciphertext[blockSize] = (byte)(plaintext[blockSize] ^ fre[0]);
            ciphertext[blockSize + 1] = (byte)(plaintext[blockSize + 1] ^ fre[1]);

            // Phase 2: Continue with remaining FRE bytes (no resync reset)
            // We have fre[2..blockSize-1] still unused, use them for the first blockSize-2 bytes after prefix
            int prefixLen = blockSize + 2;
            int freOffset = 2; // We've used fre[0] and fre[1] for quick check
            int pos = prefixLen;

            // Use remaining FRE bytes for positions prefixLen to prefixLen+(blockSize-2)-1
            while (freOffset < blockSize && pos < plaintext.Length)
            {
                ciphertext[pos] = (byte)(plaintext[pos] ^ fre[freOffset]);
                freOffset++;
                pos++;
            }

            // Update FR for continuation
            // After using all of FRE, FR should be the ciphertext that aligned with FRE
            // FRE was computed from ciphertext[0:blockSize], and was XORed with ciphertext[blockSize:2*blockSize]
            // So FR = ciphertext[blockSize:2*blockSize]
            Array.Copy(ciphertext, blockSize, fr, 0, blockSize);

            // Phase 3: Continue with standard CFB for the rest
            while (pos < plaintext.Length)
            {
                encryptor.TransformBlock(fr, 0, blockSize, fre, 0);

                int bytesToProcess = Math.Min(blockSize, plaintext.Length - pos);
                for (int i = 0; i < bytesToProcess; i++)
                {
                    ciphertext[pos + i] = (byte)(plaintext[pos + i] ^ fre[i]);
                }

                // Update FR with the ciphertext block we just produced
                Array.Copy(ciphertext, pos, fr, 0, bytesToProcess);
                if (bytesToProcess < blockSize)
                {
                    Array.Clear(fr, bytesToProcess, blockSize - bytesToProcess);
                }

                pos += bytesToProcess;
            }

            return ciphertext;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(fr);
            SecureMemoryOperations.SecureClear(fre);
        }
    }

    private byte[] EncryptSeipdV2(byte[] plaintext, byte[] sessionKey)
    {
        var salt = new byte[32];
        SecureRandomNumberGenerator.Fill(salt);

        var encryptedData = PgpSeipdAead.Encrypt(plaintext, sessionKey, symmetricAlgorithm,
            aeadAlgorithm, PgpSeipdAead.DefaultChunkSize, salt, securityPolicy);
        return PgpSymEncryptedIntegrityProtectedDataPacket.CreateV2(symmetricAlgorithm,
            aeadAlgorithm, PgpSeipdAead.DefaultChunkSize, salt, encryptedData).ToArray();
    }

    private static int GetBlockSize(SymmetricCipherAlgorithm algorithm)
    {
        // Suppress obsolete warnings - OpenPGP requires legacy algorithm support for interoperability
#pragma warning disable CS0618
        return algorithm switch
        {
            SymmetricCipherAlgorithm.Aes128 or
            SymmetricCipherAlgorithm.Aes192 or
            SymmetricCipherAlgorithm.Aes256 => 16,
            SymmetricCipherAlgorithm.TripleDes or
            SymmetricCipherAlgorithm.Cast5 or
            SymmetricCipherAlgorithm.Blowfish or
            SymmetricCipherAlgorithm.Idea => 8,
            SymmetricCipherAlgorithm.Twofish or
            SymmetricCipherAlgorithm.Camellia128 or
            SymmetricCipherAlgorithm.Camellia192 or
            SymmetricCipherAlgorithm.Camellia256 => 16,
            _ => throw new ArgumentException($"Unknown symmetric algorithm: {algorithm}", nameof(algorithm))
        };
#pragma warning restore CS0618
    }



    private void ThrowIfDisposed()
    {
#if NET8_0_OR_GREATER
        ObjectDisposedException.ThrowIf(disposed, this);
#else
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(PgpMessageEncryptor));
        }
#endif
    }

    /// <summary>
    /// Disposes of resources.
    /// </summary>
    public void Dispose()
    {
        if (!disposed)
        {
            recipients.Clear();
            recipientRings.Clear();
            foreach (var passphrase in passphrases)
            {
                SecureMemoryOperations.SecureClear(passphrase);
            }

            passphrases.Clear();
            disposed = true;
        }
    }
}
