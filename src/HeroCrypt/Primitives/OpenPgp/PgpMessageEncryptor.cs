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
    private PgpSecretKeyPacket? signingKey;
    private PgpSecretKeyRing? signingKeyRing;
    private string? signingPassphrase;
    private PgpHashAlgorithmId signingHashAlgorithm = PgpHashAlgorithmId.Sha256;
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
    /// Uses Twofish (256-bit key, 128-bit block) for message encryption.
    /// </summary>
    public PgpMessageEncryptor WithTwofish() => WithSymmetricAlgorithm(SymmetricCipherAlgorithm.Twofish);

    /// <summary>
    /// Uses Camellia-128 for message encryption.
    /// </summary>
    public PgpMessageEncryptor WithCamellia128() => WithSymmetricAlgorithm(SymmetricCipherAlgorithm.Camellia128);

    /// <summary>
    /// Uses Camellia-192 for message encryption.
    /// </summary>
    public PgpMessageEncryptor WithCamellia192() => WithSymmetricAlgorithm(SymmetricCipherAlgorithm.Camellia192);

    /// <summary>
    /// Uses Camellia-256 for message encryption.
    /// </summary>
    public PgpMessageEncryptor WithCamellia256() => WithSymmetricAlgorithm(SymmetricCipherAlgorithm.Camellia256);

    /// <summary>
    /// Enables AEAD encryption (SEIPD v2) with the specified algorithm.
    /// </summary>
    /// <param name="algorithm">The AEAD mode (EAX, OCB, or GCM); None selects CFB/MDC.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithAead(AeadAlgorithm algorithm = AeadAlgorithm.Gcm)
    {
        ThrowIfDisposed();
        aeadAlgorithm = algorithm;
        return this;
    }

    /// <summary>
    /// Configures a secret key to sign the message before compression and encryption
    /// (RFC 4880 / RFC 9580 One-Pass-Signature + Literal Data + Signature).
    /// </summary>
    /// <param name="secretKey">The secret key packet used for signing (v4 or v6 RSA or Ed25519).</param>
    /// <returns>This encryptor for chaining.</returns>
    /// <exception cref="ArgumentException">If the key algorithm does not support signing.</exception>
    public PgpMessageEncryptor WithSigningKey(PgpSecretKeyPacket secretKey)
    {
        ThrowIfDisposed();
        ValidateSigningAlgorithm(secretKey.Algorithm);
        signingKey = secretKey;
        signingKeyRing = null;
        return this;
    }

    /// <summary>
    /// Configures a secret key ring to sign the message before compression and encryption
    /// (RFC 4880 / RFC 9580 One-Pass-Signature + Literal Data + Signature).
    /// </summary>
    /// <param name="secretKeyRing">The secret key ring containing an authorized signing key.</param>
    /// <returns>This encryptor for chaining.</returns>
    /// <remarks>
    /// At encryption time, selects a currently authorized signing subkey or primary key
    /// using <see cref="PgpSigningKeyPolicy"/>.
    /// </remarks>
    public PgpMessageEncryptor WithSigningKeyRing(PgpSecretKeyRing secretKeyRing)
    {
        ThrowIfDisposed();
        signingKeyRing = PgpSecretKeyRing.Read(secretKeyRing.ToArray());
        signingKey = null;
        return this;
    }

    /// <summary>
    /// Sets the passphrase used to unlock an encrypted signing key configured via
    /// <see cref="WithSigningKey"/> or <see cref="WithSigningKeyRing"/>.
    /// </summary>
    /// <param name="passphrase">The signing key passphrase.</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithSigningPassphrase(string passphrase)
    {
        ThrowIfDisposed();
        signingPassphrase = passphrase;
        return this;
    }

    /// <summary>
    /// Sets the hash algorithm used when signing the message.
    /// </summary>
    /// <param name="algorithm">The hash algorithm (SHA-256, SHA-384, SHA-512, SHA3-256, or SHA3-512).</param>
    /// <returns>This encryptor for chaining.</returns>
    public PgpMessageEncryptor WithSigningHashAlgorithm(PgpHashAlgorithmId algorithm)
    {
        ThrowIfDisposed();
        if (algorithm != PgpHashAlgorithmId.Sha256 && algorithm != PgpHashAlgorithmId.Sha384 &&
            algorithm != PgpHashAlgorithmId.Sha512 && algorithm != PgpHashAlgorithmId.Sha3_256 &&
            algorithm != PgpHashAlgorithmId.Sha3_512)
        {
            throw new ArgumentException("Signature hash algorithm is unsupported or weak.", nameof(algorithm));
        }

        signingHashAlgorithm = algorithm;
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

        if (!PgpSymmetricCipherHelper.IsSupported(symmetricAlgorithm))
        {
            throw new NotSupportedException($"OpenPGP message encryption does not support symmetric cipher algorithm {symmetricAlgorithm}.");
        }

        securityPolicy.ValidateOpenPgpSymmetric((byte)symmetricAlgorithm);

        if (aeadAlgorithm != AeadAlgorithm.None)
        {
            if (PgpSymmetricCipherHelper.IsLegacy64Bit(symmetricAlgorithm))
            {
                throw new NotSupportedException(
                    $"Legacy 64-bit cipher {symmetricAlgorithm} cannot be used with AEAD (SEIPD v2). Use CFB/SEIPD v1 or a 128-bit cipher.");
            }

            PgpSeipdAead.ValidateAeadPolicy(aeadAlgorithm, securityPolicy);
        }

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

        // 1. Create literal data packet (optionally wrapped in One-Pass-Signature + Literal + Signature)
        var literalPacket = new PgpLiteralDataPacket(dataFormat, fileName, fileDate, plaintext.ToArray());
        byte[] innerPayloadData = BuildInnerPayload(literalPacket, plaintext, atTime);

        // 2. Optionally compress
        byte[] dataToEncrypt;
        bool isCompressed = compressionAlgorithm != PgpCompressionAlgorithm.Uncompressed;

        if (isCompressed)
        {
            var compressedPacket = PgpCompressedDataPacket.Create(innerPayloadData, compressionAlgorithm);
            byte[] compressedBody = compressedPacket.ToArray();
            // Write compressed packet with header
            using var compressedMs = new MemoryStream();
            using var compressedWriter = new PgpPacketWriter(compressedMs);
            compressedWriter.WritePacket(PgpPacketTag.CompressedData, compressedBody, PgpPacketFormat.New);
            dataToEncrypt = compressedMs.ToArray();
        }
        else
        {
            dataToEncrypt = innerPayloadData;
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
        byte[] encrypted = PgpSymmetricCipherHelper.EncryptCfb(
            fullPlaintext, sessionKey, [], symmetricAlgorithm, securityPolicy);

        // SEIPD v1 packet: version(1) || encrypted data
        byte[] seipdBody = new byte[1 + encrypted.Length];
        seipdBody[0] = 1; // version
        encrypted.CopyTo(seipdBody.AsSpan(1));

        return seipdBody;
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

    private byte[] BuildInnerPayload(PgpLiteralDataPacket literalPacket, ReadOnlySpan<byte> plaintext, DateTimeOffset atTime)
    {
        if (!signingKey.HasValue && !signingKeyRing.HasValue)
        {
            using var literalMs = new MemoryStream();
            using var literalWriter = new PgpPacketWriter(literalMs);
            literalPacket.WriteTo(literalWriter);
            return literalMs.ToArray();
        }

        securityPolicy.ValidateOpenPgpHash((byte)signingHashAlgorithm);

        var selectedKey = ResolveSigningKey(atTime);
        bool ownsDecryptedKey = false;
        if (selectedKey.IsEncrypted)
        {
            if (string.IsNullOrEmpty(signingPassphrase))
            {
                throw new InvalidOperationException("Signing key is encrypted. Decrypt it first or call WithSigningPassphrase().");
            }

            selectedKey = selectedKey.Decrypt(signingPassphrase!, securityPolicy);
            ownsDecryptedKey = true;
        }

        try
        {
            using var signer = PgpSignatureSigner.Create()
                .WithSecretKey(selectedKey)
                .WithHashAlgorithm(signingHashAlgorithm)
                .WithSignatureType(PgpSignatureType.BinaryDocument);
            var signedMessage = signer.Sign(plaintext);

            using var signedMs = new MemoryStream();
            using var signedWriter = new PgpPacketWriter(signedMs);

            if (signedMessage.OnePassSignature.HasValue)
            {
                signedMessage.OnePassSignature.Value.WriteTo(signedWriter);
            }

            literalPacket.WriteTo(signedWriter);
            signedMessage.Signature.WriteTo(signedWriter);

            return signedMs.ToArray();
        }
        finally
        {
            if (ownsDecryptedKey)
            {
                selectedKey.ClearSensitiveData();
            }
        }
    }

    private PgpSecretKeyPacket ResolveSigningKey(DateTimeOffset atTime)
    {
        if (signingKey.HasValue)
        {
            return signingKey.Value;
        }

        var ring = signingKeyRing!.Value;
        var publicRing = ring.ExtractPublicKeyRing();
        string? lastError = null;

        foreach (var subkey in ring.Subkeys)
        {
            if (PgpSigningKeyPolicy.TryAuthorize(publicRing, subkey.PublicKey, atTime, out var subkeyError))
            {
                if (subkey.IsEncrypted && string.IsNullOrEmpty(signingPassphrase))
                {
                    lastError = "Signing subkey is encrypted. Decrypt it first or call WithSigningPassphrase().";
                    continue;
                }

                return subkey;
            }

            lastError = subkeyError;
        }

        if (PgpSigningKeyPolicy.TryAuthorize(publicRing, ring.MasterKey.PublicKey, atTime, out var masterError))
        {
            return ring.MasterKey;
        }

        throw new InvalidOperationException("No current authenticated signing key is available: " + (masterError ?? lastError));
    }

    private static void ValidateSigningAlgorithm(PgpPublicKeyAlgorithm algo)
    {
        if (algo != PgpPublicKeyAlgorithm.RsaEncryptOrSign &&
#pragma warning disable CS0618 // Obsolete
            algo != PgpPublicKeyAlgorithm.RsaSignOnly &&
#pragma warning restore CS0618
            algo != PgpPublicKeyAlgorithm.Dsa &&
            algo != PgpPublicKeyAlgorithm.Ecdsa &&
            algo != PgpPublicKeyAlgorithm.Ed25519 &&
#pragma warning disable CS0618 // Obsolete
            algo != PgpPublicKeyAlgorithm.EdDsaLegacy)
#pragma warning restore CS0618
        {
            throw new ArgumentException($"Key algorithm {algo} does not support signing.", nameof(algo));
        }
    }

    private static int GetBlockSize(SymmetricCipherAlgorithm algorithm)
        => PgpSymmetricCipherHelper.GetBlockSize(algorithm);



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
            signingKey = null;
            signingKeyRing = null;
            signingPassphrase = null;
            foreach (var passphrase in passphrases)
            {
                SecureMemoryOperations.SecureClear(passphrase);
            }

            passphrases.Clear();
            disposed = true;
        }
    }
}
