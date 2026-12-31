using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.OpenPgp;

/// <summary>
/// Fluent builder for decrypting OpenPGP messages.
/// </summary>
/// <remarks>
/// <para>
/// <b>Usage example:</b>
/// <code>
/// var decrypted = PgpMessageDecryptor.Create()
///     .WithSecretKeyRing(secretKeyRing)
///     .Decrypt(encryptedMessage);
/// </code>
/// </para>
/// <para>
/// <b>Security Note:</b> String-based passphrases cannot be securely cleared from memory
/// due to .NET string immutability. For high-security applications, use the byte array
/// overloads (e.g., <see cref="WithMessagePassphrase(byte[])"/>) and manually clear the
/// byte array after use with <see cref="SecureMemoryOperations.SecureClear(byte[])"/>.
/// </para>
/// </remarks>
public sealed class PgpMessageDecryptor : IDisposable
{
    private const string AuthenticationFailure = "Message integrity could not be verified.";
    private const int MaxSkeskPackets = 64;
    private readonly List<PgpSecretKeyPacket> secretKeys = [];
    private readonly List<byte[]> messagePassphrases = [];
    private readonly List<PgpPublicKeyPacket> verificationPublicKeys = [];
    private readonly List<PgpPublicKeyRing> verificationKeyRings = [];
    private string? passphrase;
    private int maxDecompressedSize = PgpPacketReader.DefaultMaxPacketSize;
    private bool disposed;
    private SecurityPolicyOptions securityPolicy = SecurityPolicy.CurrentPolicy;

    private PgpMessageDecryptor()
    {
    }

    /// <summary>
    /// Creates a new message decryptor.
    /// </summary>
    /// <returns>A new PgpMessageDecryptor instance.</returns>
    public static PgpMessageDecryptor Create() => new();

    /// <summary>
    /// Sets the security policy for cryptographic validation.
    /// </summary>
    /// <param name="policy">The security policy to use.</param>
    /// <returns>This decryptor for chaining.</returns>
    public PgpMessageDecryptor WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        ThrowIfDisposed();
        securityPolicy = policy;
        return this;
    }

    /// <summary>
    /// Sets the security policy for cryptographic validation.
    /// </summary>
    /// <param name="configure">Function to configure the security policy.</param>
    /// <returns>This decryptor for chaining.</returns>
    public PgpMessageDecryptor WithSecurityPolicy(Func<SecurityPolicyOptions, SecurityPolicyOptions> configure)
    {
        ThrowIfDisposed();
        securityPolicy = configure(SecurityPolicy.CurrentPolicy);
        return this;
    }

    /// <summary>
    /// Adds a secret key ring for decryption.
    /// </summary>
    /// <param name="keyRing">The secret key ring containing decryption keys.</param>
    /// <returns>This decryptor for chaining.</returns>
    public PgpMessageDecryptor WithSecretKeyRing(PgpSecretKeyRing keyRing)
    {
        ThrowIfDisposed();

        secretKeys.Add(keyRing.MasterKey);
        foreach (var subkey in keyRing.Subkeys)
        {
            secretKeys.Add(subkey);
        }

        return this;
    }

    /// <summary>
    /// Adds a secret key for decryption.
    /// </summary>
    /// <param name="secretKey">The secret key.</param>
    /// <returns>This decryptor for chaining.</returns>
    public PgpMessageDecryptor WithSecretKey(PgpSecretKeyPacket secretKey)
    {
        ThrowIfDisposed();
        secretKeys.Add(secretKey);
        return this;
    }

    /// <summary>
    /// Sets the passphrase for unlocking encrypted secret keys.
    /// </summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <returns>This decryptor for chaining.</returns>
    /// <remarks>
    /// <b>Security Warning:</b> String passphrases cannot be securely cleared from memory.
    /// For high-security applications, decrypt the secret key separately using
    /// <see cref="PgpSecretKeyPacket.Decrypt(string)"/> and provide the decrypted key.
    /// </remarks>
    public PgpMessageDecryptor WithPassphrase(string passphrase)
    {
        ThrowIfDisposed();
        this.passphrase = passphrase;
        return this;
    }

    /// <summary>
    /// Adds a passphrase for password-based message decryption (SKESK).
    /// </summary>
    /// <param name="passphrase">The passphrase bytes.</param>
    /// <returns>This decryptor for chaining.</returns>
    /// <remarks>
    /// Use this method to decrypt messages that were encrypted with a passphrase
    /// (symmetric-key encrypted session key packets).
    /// </remarks>
    public PgpMessageDecryptor WithMessagePassphrase(byte[] passphrase)
    {
        ThrowIfDisposed();
        if (passphrase == null || passphrase.Length == 0)
        {
            throw new ArgumentException("Passphrase cannot be null or empty.", nameof(passphrase));
        }

        messagePassphrases.Add([.. passphrase]);
        return this;
    }

    /// <summary>
    /// Adds a passphrase for password-based message decryption (SKESK).
    /// </summary>
    /// <param name="passphrase">The passphrase string (UTF-8 encoded).</param>
    /// <returns>This decryptor for chaining.</returns>
    /// <remarks>
    /// <b>Security Warning:</b> String passphrases cannot be securely cleared from memory.
    /// For high-security applications, use <see cref="WithMessagePassphrase(byte[])"/> instead.
    /// </remarks>
    public PgpMessageDecryptor WithMessagePassphrase(string passphrase)
    {
        ThrowIfDisposed();
        if (string.IsNullOrEmpty(passphrase))
        {
            throw new ArgumentException("Passphrase cannot be null or empty.", nameof(passphrase));
        }

        messagePassphrases.Add(Encoding.UTF8.GetBytes(passphrase));
        return this;
    }

    /// <summary>
    /// Adds a public key ring for verifying nested signatures inside decrypted messages.
    /// </summary>
    /// <param name="keyRing">The signer's public key ring (checked against <see cref="PgpSigningKeyPolicy"/>).</param>
    /// <returns>This decryptor for chaining.</returns>
    public PgpMessageDecryptor WithVerificationKeyRing(PgpPublicKeyRing keyRing)
    {
        ThrowIfDisposed();
        verificationKeyRings.Add(PgpPublicKeyRing.Read(keyRing.ToArray()));
        return this;
    }

    /// <summary>
    /// Adds a public key for verifying nested signatures inside decrypted messages
    /// without key-ring policy evaluation.
    /// </summary>
    /// <param name="publicKey">The signer's public key packet.</param>
    /// <returns>This decryptor for chaining.</returns>
    public PgpMessageDecryptor WithVerificationPublicKey(PgpPublicKeyPacket publicKey)
    {
        ThrowIfDisposed();
        verificationPublicKeys.Add(publicKey);
        return this;
    }

    /// <summary>
    /// Limits the bytes produced by a compressed packet during decryption.
    /// </summary>
    /// <param name="maximumSize">Maximum decompressed size in bytes.</param>
    /// <returns>This decryptor for chaining.</returns>
    public PgpMessageDecryptor WithMaxDecompressedSize(int maximumSize)
    {
        ThrowIfDisposed();
#if NET7_0_OR_GREATER
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumSize);
#else
        if (maximumSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumSize));
        }
#endif

        maxDecompressedSize = maximumSize;
        return this;
    }

    /// <summary>
    /// Decrypts an encrypted message.
    /// </summary>
    /// <param name="message">The encrypted message to decrypt.</param>
    /// <returns>The decrypted message with metadata.</returns>
    /// <exception cref="InvalidOperationException">If no secret keys have been added.</exception>
    /// <exception cref="CryptographicException">If decryption fails.</exception>
    public PgpDecryptedMessage Decrypt(PgpEncryptedMessage message)
    {
        ThrowIfDisposed();
        // Use ToArray() to create an independent copy of the data
        // This ensures complete isolation from the original message
        return Decrypt(message.ToArray());
    }

    /// <summary>
    /// Decrypts encrypted message data.
    /// </summary>
    /// <param name="data">The encrypted message bytes.</param>
    /// <returns>The decrypted message with metadata.</returns>
    public PgpDecryptedMessage Decrypt(ReadOnlySpan<byte> data)
    {
        ThrowIfDisposed();

        if (secretKeys.Count == 0 && messagePassphrases.Count == 0)
        {
            throw new InvalidOperationException("At least one secret key or message passphrase must be added before decryption.");
        }

        if (!TryDecrypt(data, out var message, out var error))
        {
            throw new CryptographicException(error);
        }

        return message;
    }

    /// <summary>
    /// Tries to decrypt encrypted message data.
    /// </summary>
    /// <param name="data">The encrypted message bytes.</param>
    /// <param name="message">The decrypted message if successful.</param>
    /// <param name="error">Error message if decryption failed.</param>
    /// <returns>True if decryption was successful.</returns>
    public bool TryDecrypt(ReadOnlySpan<byte> data, out PgpDecryptedMessage message, out string? error)
    {
        ThrowIfDisposed();
        try
        {
            return TryDecryptCore(data, out message, out error);
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException
                                   or NotSupportedException or FormatException)
        {
            message = default;
            error = ex.Message;
            return false;
        }
    }

    private bool TryDecryptCore(ReadOnlySpan<byte> data, out PgpDecryptedMessage message, out string? error)
    {
        message = default;
        error = null;
        if (secretKeys.Count == 0 && messagePassphrases.Count == 0)
        {
            error = "No secret keys or message passphrases configured.";
            return false;
        }

        using var stream = new MemoryStream(data.ToArray());
        using var reader = new PgpPacketReader(stream);
        var pkeskPackets = new List<PgpPublicKeyEncryptedSessionKeyPacket>();
        var skeskPackets = new List<PgpSymmetricKeyEncryptedSessionKeyPacket>();
        PgpSymEncryptedIntegrityProtectedDataPacket? seipdPacket = null;
        while (reader.ReadNextPacket(out var tag, out var body))
        {
            if (tag == PgpPacketTag.PublicKeyEncryptedSessionKey)
            {
                if (seipdPacket != null || !PgpPublicKeyEncryptedSessionKeyPacket.TryRead(body.Span, out var pkesk, out _))
                {
                    error = "Malformed or misplaced PKESK packet.";
                    return false;
                }

                pkeskPackets.Add(pkesk);
            }
            else if (tag == PgpPacketTag.SymmetricKeyEncryptedSessionKey)
            {
                if (skeskPackets.Count >= MaxSkeskPackets)
                {
                    error = $"Message contains too many SKESK packets (maximum {MaxSkeskPackets}).";
                    return false;
                }

                if (seipdPacket != null || !PgpSymmetricKeyEncryptedSessionKeyPacket.TryRead(body.Span, out var skesk, out _))
                {
                    error = "Malformed or misplaced SKESK packet.";
                    return false;
                }

                skeskPackets.Add(skesk);
            }
            else if (tag == PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData)
            {
                if (seipdPacket != null || !PgpSymEncryptedIntegrityProtectedDataPacket.TryRead(body.Span, out var seipd, out _))
                {
                    error = "Malformed or duplicate SEIPD packet.";
                    return false;
                }

                seipdPacket = seipd;
            }
        }

        if (pkeskPackets.Count == 0 && skeskPackets.Count == 0)
        {
            error = "No PKESK or SKESK packets found in message.";
            return false;
        }

        if (seipdPacket == null)
        {
            error = "No SEIPD packet found in message.";
            return false;
        }

        var container = seipdPacket.Value;
        int pkeskVersion = container.Version == 1 ? 3 : 6;
        int skeskVersion = container.Version == 1 ? 4 : 6;
        if (pkeskPackets.Any(packet => packet.Version != pkeskVersion) ||
            skeskPackets.Any(packet => packet.Version != skeskVersion))
        {
            error = "Session key packet versions do not match the SEIPD version.";
            return false;
        }

        // A derived or unwrapped key is only a candidate. Authenticate its entire
        // container before selecting it, including direct SKESK passphrases.
        string? lastError = null;
        foreach (var skesk in skeskPackets)
        {
            foreach (var password in messagePassphrases)
            {
                byte[]? key = null;
                try
                {
                    var candidate = skesk.DecryptSessionKeyWithAlgorithm(password, container.CipherAlgorithm, securityPolicy);
                    key = candidate.SessionKey;
                    if (TryDecryptContent(container, key, candidate.Algorithm, [], out message, out lastError))
                    {
                        return true;
                    }
                }
                catch (Exception ex) when (IsCandidateFailure(ex))
                {
                    lastError = AuthenticationFailure;
                }
                finally
                {
                    if (key != null)
                    {
                        SecureMemoryOperations.SecureClear(key);
                    }
                }
            }
        }

        foreach (var pkesk in pkeskPackets)
        {
            foreach (var secretKey in secretKeys)
            {
                if (!KeyMatches(pkesk, secretKey))
                {
                    continue;
                }

                var candidate = TryDecryptSessionKey(pkesk, secretKey, container.CipherAlgorithm, out lastError);
                if (!candidate.HasValue)
                {
                    continue;
                }

                var key = candidate.Value.SessionKey;
                try
                {
                    if (TryDecryptContent(container, key, candidate.Value.Algorithm,
                        secretKey.GetKeyId(), out message, out lastError))
                    {
                        return true;
                    }
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(key);
                }
            }
        }

        message = default;
        error = lastError != null ? $"Secret key or passphrase decryption failed: {lastError}"
            : skeskPackets.Count > 0 && messagePassphrases.Count == 0
                ? "Message requires a passphrase for decryption. Use WithMessagePassphrase()."
                : pkeskPackets.Count > 0 && secretKeys.Count == 0
                    ? "Message requires a secret key for decryption. Use WithSecretKey() or WithSecretKeyRing()."
                    : "No matching secret key or passphrase found for decryption.";
        return false;
    }

    private bool TryDecryptContent(PgpSymEncryptedIntegrityProtectedDataPacket container,
        byte[] key, SymmetricCipherAlgorithm algorithm, byte[] keyId,
        out PgpDecryptedMessage message, out string? error)
    {
        message = default;
        error = null;
        byte[]? plaintext = null;
        bool authenticated = false;
        try
        {
            securityPolicy.ValidateOpenPgpSymmetric((byte)algorithm);
            if (key.Length != GetKeySize(algorithm))
            {
                throw new CryptographicException("Session key length does not match the data algorithm.");
            }

            plaintext = container.Version == 1 ? DecryptSeipdV1(container, key, algorithm, securityPolicy)
                : DecryptSeipdV2(container, key);
            authenticated = true;
            return ParseDecryptedContent(plaintext, keyId, container.Version, maxDecompressedSize,
                verificationKeyRings, verificationPublicKeys, out message, out error);
        }
        catch (Exception ex) when (IsCandidateFailure(ex))
        {
            message = default;
            // Do not distinguish session-key or integrity failures. Errors parsing
            // already-authenticated content (such as a size limit) remain useful.
            error = authenticated ? ex.Message : AuthenticationFailure;
            return false;
        }
        finally
        {
            if (plaintext != null)
            {
                SecureMemoryOperations.SecureClear(plaintext);
            }
        }
    }

    private static bool IsCandidateFailure(Exception exception)
        => exception is CryptographicException or ArgumentException or NotSupportedException or InvalidDataException or FormatException or SecurityPolicyException;

    private static bool KeyMatches(PgpPublicKeyEncryptedSessionKeyPacket pkesk, PgpSecretKeyPacket secretKey)
    {
        // Version 3 PKESK uses 8-byte key ID
        // Version 6 PKESK uses full fingerprint
        if (pkesk.Version == 3)
        {
            byte[] keyId = secretKey.GetKeyId();
            bool anonymous = true;
            foreach (byte value in pkesk.KeyId.Span)
            {
                anonymous &= value == 0;
            }

            return anonymous || pkesk.KeyId.Span.SequenceEqual(keyId);
        }
        else if (pkesk.Version == 6)
        {
            byte[] fingerprint = secretKey.ComputeFingerprint();
            return pkesk.Fingerprint.IsEmpty || (pkesk.KeyVersion == secretKey.PublicKey.Version &&
                pkesk.Fingerprint.Span.SequenceEqual(fingerprint));
        }

        return false;
    }

    private (SymmetricCipherAlgorithm Algorithm, byte[] SessionKey)? TryDecryptSessionKey(
        PgpPublicKeyEncryptedSessionKeyPacket pkesk,
        PgpSecretKeyPacket secretKey,
        SymmetricCipherAlgorithm dataAlgorithm,
        out string? error)
    {
        error = null;

        bool ownsDecryptedKey = false;
        if (secretKey.IsEncrypted)
        {
            if (string.IsNullOrEmpty(passphrase))
            {
                error = "Secret key is encrypted but no passphrase was provided. Use WithPassphrase().";
                return null;
            }

            try
            {
                // Decrypt the secret key using S2K key derivation
                secretKey = secretKey.Decrypt(passphrase!, securityPolicy);
                ownsDecryptedKey = true;
            }
            catch (Exception ex) when (IsCandidateFailure(ex))
            {
                error = "Failed to decrypt secret key. Wrong passphrase?";
                return null;
            }
        }

        try
        {
            if (pkesk.Algorithm == PgpPublicKeyAlgorithm.RsaEncryptOrSign ||
#pragma warning disable CS0618 // Obsolete member
                pkesk.Algorithm == PgpPublicKeyAlgorithm.RsaEncryptOnly)
#pragma warning restore CS0618
            {
                return PgpKeyEncryption.DecryptSessionKeyRsa(pkesk.EncryptedSessionKey.Span, secretKey, securityPolicy, pkesk.Version == 6, dataAlgorithm);
            }
            else if (pkesk.Algorithm == PgpPublicKeyAlgorithm.X25519)
            {
                var payload = pkesk.EncryptedSessionKey.ToArray();
                var algorithm = dataAlgorithm;
                if (pkesk.Version == 3)
                {
                    if (payload.Length < 34 || payload[32] != payload.Length - 33)
                    {
                        throw new CryptographicException("Invalid X25519 v3 session key framing.");
                    }

                    algorithm = (SymmetricCipherAlgorithm)payload[33];
                    if (algorithm is not (SymmetricCipherAlgorithm.Aes128 or SymmetricCipherAlgorithm.Aes192 or SymmetricCipherAlgorithm.Aes256))
                    {
                        throw new CryptographicException("X25519 requires an AES session key.");
                    }

                    var wrapped = new byte[payload.Length - 1];
                    payload.AsSpan(0, 33).CopyTo(wrapped);
                    wrapped[32]--;
                    payload.AsSpan(34).CopyTo(wrapped.AsSpan(33));
                    payload = wrapped;
                }

                byte[] sessionKey = PgpKeyEncryption.DecryptSessionKeyX25519(payload, secretKey, securityPolicy);
                return (algorithm, sessionKey);
            }
            else if (pkesk.Algorithm == PgpPublicKeyAlgorithm.Ecdh)
            {
                if (pkesk.Version != 3)
                {
                    throw new NotSupportedException("ECDH v6 session key decryption is not implemented.");
                }

                // ECDH (RFC 6637) - session key includes algorithm byte
                return PgpKeyEncryption.DecryptSessionKeyEcdhCurve25519(pkesk.EncryptedSessionKey.Span, secretKey);
            }
            else
            {
                error = $"Unsupported public key algorithm: {pkesk.Algorithm}";
                return null;
            }
        }
        catch (Exception ex) when (IsCandidateFailure(ex))
        {
            error = AuthenticationFailure;
            return null;
        }
        finally
        {
            if (ownsDecryptedKey)
            {
                secretKey.ClearSensitiveData();
            }
        }
    }

    private static byte[] DecryptSeipdV1(
        PgpSymEncryptedIntegrityProtectedDataPacket seipd,
        byte[] sessionKey,
        SymmetricCipherAlgorithm algorithm,
        SecurityPolicyOptions securityPolicy)
    {
        int blockSize = GetBlockSize(algorithm);
        byte[] encryptedData = seipd.EncryptedData.ToArray();
        // Validate public framing before the CFB implementation indexes its prefix.
        if (encryptedData.Length < blockSize + 2 + 22)
        {
            throw new CryptographicException(AuthenticationFailure);
        }

        byte[] decrypted = PgpSymmetricCipherHelper.DecryptCfb(
            encryptedData, sessionKey, [], algorithm, securityPolicy);
        try
        {
            int mdcStart = decrypted.Length - 22;
            // Always compute the entire MDC before rejecting prefix or MDC-header
            // bytes. A separate quick-check result is a decryption oracle.
#pragma warning disable CA5350 // SHA-1 is weak, but required by OpenPGP SEIPD v1 specification
            byte[] actualMdc;
#if NETSTANDARD
            using (var sha1 = SHA1.Create())
            {
                sha1.TransformBlock(decrypted, 0, mdcStart + 2, null, 0);
                sha1.TransformFinalBlock([], 0, 0);
                actualMdc = sha1.Hash!;
            }
#else
            using (var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1))
            {
                sha1.AppendData(decrypted.AsSpan(0, mdcStart + 2));
                actualMdc = sha1.GetHashAndReset();
            }
#endif
#pragma warning restore CA5350
            bool validMdc = SecureMemoryOperations.ConstantTimeEquals(actualMdc.AsSpan(), decrypted.AsSpan(mdcStart + 2, 20));
            int framingDifference = (decrypted[mdcStart] ^ 0xD3) | (decrypted[mdcStart + 1] ^ 0x14) |
                (decrypted[blockSize - 2] ^ decrypted[blockSize]) |
                (decrypted[blockSize - 1] ^ decrypted[blockSize + 1]);
            if (!validMdc | (framingDifference != 0))
                throw new CryptographicException(AuthenticationFailure);

            byte[] plaintext = new byte[mdcStart - blockSize - 2];
            Array.Copy(decrypted, blockSize + 2, plaintext, 0, plaintext.Length);
            return plaintext;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(decrypted);
        }
    }

    private byte[] DecryptSeipdV2(PgpSymEncryptedIntegrityProtectedDataPacket seipd, byte[] sessionKey)
        => PgpSeipdAead.Decrypt(seipd, sessionKey, securityPolicy);

    private static bool ParseDecryptedContent(
        byte[] plaintext,
        byte[] decryptionKeyId,
        int seipdVersion,
        int maxDecompressedSize,
        IReadOnlyList<PgpPublicKeyRing> verificationKeyRings,
        IReadOnlyList<PgpPublicKeyPacket> verificationPublicKeys,
        out PgpDecryptedMessage message,
        out string? error)
    {
        message = default;
        error = null;

        bool wasCompressed = false;
        PgpCompressionAlgorithm compressionAlgorithm = PgpCompressionAlgorithm.Uncompressed;
        byte[] contentToParse = plaintext;
        int packetLimit = PgpPacketReader.DefaultMaxPacketSize;

        using (var outerStream = new MemoryStream(plaintext))
        using (var outerReader = new PgpPacketReader(outerStream))
        {
            while (outerReader.ReadNextPacket(out var outerTag, out var outerBody))
            {
                if (outerTag is PgpPacketTag.Marker or PgpPacketTag.Padding)
                {
                    continue;
                }

                if (outerTag == PgpPacketTag.CompressedData)
                {
                    wasCompressed = true;
                    if (!PgpCompressedDataPacket.TryRead(outerBody.Span, out var compressed, out var compError))
                    {
                        error = $"Failed to parse compressed data packet: {compError}";
                        return false;
                    }

                    compressionAlgorithm = compressed.Algorithm;
                    contentToParse = compressed.Decompress(maxDecompressedSize);
                    packetLimit = maxDecompressedSize;
                }

                break;
            }
        }

        if (!TryParseInnerPackets(contentToParse, packetLimit, out var onePassSignatures,
                out var literalPacket, out var signatures, out error))
        {
            return false;
        }

        List<PgpSignatureResult>? verificationResults = null;
        PgpSignatureResult? verifiedSignature = null;

        bool hasVerificationKeys = verificationKeyRings.Count > 0 || verificationPublicKeys.Count > 0;
        if (hasVerificationKeys && (signatures.Count > 0 || onePassSignatures.Count > 0))
        {
            verificationResults = VerifyNestedSignatures(
                literalPacket,
                onePassSignatures,
                signatures,
                verificationKeyRings,
                verificationPublicKeys);

            foreach (var result in verificationResults)
            {
                if (result.IsValid)
                {
                    verifiedSignature = result;
                    break;
                }
            }
        }

        message = PgpDecryptedMessage.FromLiteralPacket(
            literalPacket,
            decryptionKeyId,
            wasCompressed,
            compressionAlgorithm,
            seipdVersion,
            signatures,
            verificationResults,
            verifiedSignature);

        return true;
    }

    private static bool TryParseInnerPackets(
        byte[] content,
        int maxPacketSize,
        out List<PgpOnePassSignaturePacket> onePassSignatures,
        out PgpLiteralDataPacket literalPacket,
        out List<PgpSignaturePacket> signatures,
        out string? error)
    {
        onePassSignatures = [];
        literalPacket = default;
        signatures = [];
        error = null;

        bool hasLiteral = false;
        using var stream = new MemoryStream(content);
        using var reader = new PgpPacketReader(stream, maxPacketSize: maxPacketSize, leaveOpen: false);

        while (reader.ReadNextPacket(out var tag, out var body))
        {
            if (tag == PgpPacketTag.OnePassSignature)
            {
                if (hasLiteral)
                {
                    error = "Unexpected One-Pass Signature packet after Literal Data packet.";
                    return false;
                }

                if (!PgpOnePassSignaturePacket.TryRead(body.Span, out var ops, out var opsError))
                {
                    error = $"Failed to parse One-Pass Signature packet: {opsError}";
                    return false;
                }

                onePassSignatures.Add(ops);
            }
            else if (tag == PgpPacketTag.LiteralData)
            {
                if (hasLiteral)
                {
                    error = "Duplicate Literal Data packet in decrypted content.";
                    return false;
                }

                if (!PgpLiteralDataPacket.TryRead(body.Span, out var literal, out var litError))
                {
                    error = $"Failed to parse Literal Data packet: {litError}";
                    return false;
                }

                literalPacket = literal;
                hasLiteral = true;
            }
            else if (tag == PgpPacketTag.Signature)
            {
                if (!PgpSignaturePacket.TryRead(body.Span, out var sig, out var sigError))
                {
                    error = $"Failed to parse Signature packet: {sigError}";
                    return false;
                }

                signatures.Add(sig);
            }
            else if (tag == PgpPacketTag.Marker)
            {
                if (!PgpMarkerPacket.TryRead(body.Span, out _, out var markerError))
                {
                    error = markerError;
                    return false;
                }
            }
            else if (tag == PgpPacketTag.Padding)
            {
                // RFC 9580 padding packets are ignored on read.
            }
        }

        if (!hasLiteral)
        {
            error = "No literal data packet found in decrypted content.";
            return false;
        }

        return true;
    }

    private static List<PgpSignatureResult> VerifyNestedSignatures(
        PgpLiteralDataPacket literalPacket,
        IReadOnlyList<PgpOnePassSignaturePacket> onePassSignatures,
        IReadOnlyList<PgpSignaturePacket> signatures,
        IReadOnlyList<PgpPublicKeyRing> verificationKeyRings,
        IReadOnlyList<PgpPublicKeyPacket> verificationPublicKeys)
    {
        var results = new List<PgpSignatureResult>();

        if (onePassSignatures.Count > 0 && onePassSignatures.Count != signatures.Count)
        {
            results.Add(PgpSignatureResult.Invalid("One-pass signature count does not match signature count."));
            return results;
        }

        using var verifier = PgpSignatureVerifier.Create();
        foreach (var ring in verificationKeyRings)
        {
            verifier.WithPublicKeyRing(ring);
        }

        foreach (var key in verificationPublicKeys)
        {
            verifier.WithPublicKey(key);
        }

        for (int i = 0; i < signatures.Count; i++)
        {
            var signature = signatures[i];

            if (onePassSignatures.Count == 1)
            {
                var signedMessage = new PgpSignedMessage(
                    literalPacket.Data,
                    signature,
                    onePassSignatures[0],
                    literalPacket.Format,
                    literalPacket.FileName,
                    literalPacket.Date);
                results.Add(verifier.Verify(signedMessage));
            }
            else if (onePassSignatures.Count > 1)
            {
                // RFC 4880 §5.4 / RFC 9580 §5.4: OPS packets and trailing Signature packets nest in reverse order.
                int opsIndex = onePassSignatures.Count - 1 - i;
                var onePass = onePassSignatures[opsIndex];
                bool expectedNested = opsIndex == onePassSignatures.Count - 1;

                if (onePass.Version != (signature.Version == 4 ? 3 : 6) ||
                    onePass.SignatureType != signature.SignatureType ||
                    onePass.HashAlgorithm != signature.HashAlgorithm ||
                    onePass.PublicKeyAlgorithm != signature.PublicKeyAlgorithm ||
                    onePass.IsNested != expectedNested ||
                    !onePass.Salt.Span.SequenceEqual(signature.Salt.Span))
                {
                    results.Add(PgpSignatureResult.Invalid("One-pass signature metadata does not match the signature."));
                    continue;
                }

                var result = verifier.Verify(literalPacket.Data.Span, signature);
                if (result.IsValid &&
                    !onePass.KeyIdOrFingerprint.Span.SequenceEqual(
                        onePass.Version == 3 ? result.SignerKeyId : result.SignerFingerprint))
                {
                    result = PgpSignatureResult.Invalid("One-pass signer does not match the verification key.");
                }

                results.Add(result);
            }
            else
            {
                results.Add(verifier.Verify(literalPacket.Data.Span, signature));
            }
        }

        return results;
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

    private static int GetKeySize(SymmetricCipherAlgorithm algorithm)
    {
        // Suppress obsolete warnings - OpenPGP requires legacy algorithm support for interoperability
#pragma warning disable CS0618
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

    private void ThrowIfDisposed()
    {
#if NET8_0_OR_GREATER
        ObjectDisposedException.ThrowIf(disposed, this);
#else
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(PgpMessageDecryptor));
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
            // Clear any passphrase
            passphrase = null;
            secretKeys.Clear();
            verificationPublicKeys.Clear();
            verificationKeyRings.Clear();

            // Securely clear message passphrases
            foreach (var msgPassphrase in messagePassphrases)
            {
                SecureMemoryOperations.SecureClear(msgPassphrase);
            }

            messagePassphrases.Clear();
            disposed = true;
        }
    }
}
