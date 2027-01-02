using System.Buffers;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesCcm;

/// <summary>
/// Result of an AES-CCM encryption operation.
/// </summary>
public readonly struct AesCcmEncryptionResult
{
    /// <summary>The encrypted ciphertext including authentication tag.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the authentication tag in bytes.</summary>
    public readonly int TagSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding tag).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - TagSize;
}

/// <summary>
/// AES-CCM (Counter with CBC-MAC) implementation.
/// RFC 3610 compliant AEAD cipher.
/// </summary>
/// <remarks>
/// <para>
/// AES-CCM is widely used in IoT protocols including Bluetooth LE, Zigbee, Thread, and 802.15.4.
/// </para>
/// <para><b>Standard:</b> RFC 3610, NIST SP 800-38C</para>
/// <para>
/// <b>Platform support:</b> HeroCrypt implements CCM's CBC-MAC and CTR using
/// the platform AES block cipher via <c>Aes.Create()</c>, not the platform
/// <c>System.Security.Cryptography.AesCcm</c> AEAD provider. Cross-platform
/// CI executes this implementation on Windows, Linux and macOS, including
/// hosts where the platform AEAD provider is unavailable. An operational
/// AES block-cipher provider is still required.
/// </para>
/// <para>
/// <b>Nonce and tag safety:</b> Never reuse a nonce with the same key.
/// The core does not track caller-supplied nonce reuse or enforce a replay
/// policy. CCM supports tags as short as four bytes, but they offer
/// substantially less forgery resistance than the default 16-byte tag.
/// Applications must choose appropriate tag sizes and manage nonce uniqueness.
/// </para>
/// </remarks>
internal sealed class AesCcmCore
{
    internal const int MinNonceSize = 7;
    internal const int MaxNonceSize = 13;
    internal const int DefaultNonceSize = 13;
    internal const int MinTagSize = 4;
    internal const int MaxTagSize = 16;
    internal const int DefaultTagSize = 16;
    internal const int BlockSize = AesConstants.BlockSize;

    // Exact 24-byte thread-local buffer for AES-192 keys (ArrayPool rounds 24 up to 32); always zeroized in finally.
    [ThreadStatic]
    private static byte[]? threadAes192KeyBuffer;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a AesCcmCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; resolves the current policy at operation time when omitted.</param>
    public AesCcmCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-CCM (RFC 3610 / NIST SP 800-38C) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the authentication tag (must be at least <paramref name="tagSize"/> bytes).</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (7-13 bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="tagSize">Authentication tag size (4, 6, 8, 10, 12, 14, or 16 bytes). Default: 16.</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if destination buffers are too small.</returns>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize)
    {
        return TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize, EffectivePolicy);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-CCM (RFC 3610 / NIST SP 800-38C) into a caller-provided buffer.
    /// On authentication failure, <paramref name="plaintext"/> is securely cleared and <see langword="false"/> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding tag).</param>
    /// <param name="tag">Authentication tag (4, 6, 8, 10, 12, 14, or 16 bytes).</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption (7-13 bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if authentication and decryption succeeded; <see langword="false"/> if destination is too small or authentication failed.</returns>
    public bool TryDecrypt(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Stateless AES-CCM encryption into caller-provided buffers.
    /// </summary>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-CCM");
        ValidateParameters(key, nonce, tagSize, plaintext.Length);
        effectivePolicy.ValidateKeySize("AES-CCM", key.Length * 8);

        if (ciphertext.Length < plaintext.Length || tag.Length < tagSize)
        {
            return false;
        }

        EncryptUnvalidated(
            ciphertext[..plaintext.Length],
            tag[..tagSize],
            plaintext,
            key,
            nonce,
            associatedData,
            tagSize);
        return true;
    }

    /// <summary>
    /// Stateless AES-CCM decryption into a caller-provided buffer.
    /// </summary>
    internal static bool TryDecryptStatic(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-CCM");
        ValidateKeyNonceAndLength(key, nonce, ciphertext.Length);
        effectivePolicy.ValidateKeySize("AES-CCM", key.Length * 8);

        if (plaintext.Length < ciphertext.Length)
        {
            return false;
        }

        var plaintextOut = plaintext[..ciphertext.Length];
        if (tag.Length < MinTagSize || tag.Length > MaxTagSize || (tag.Length & 1) != 0)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }

        return DecryptUnvalidated(plaintextOut, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-CCM.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (7-13 bytes). Default: auto-generated 13-byte random nonce.</param>
    /// <param name="associatedData">Additional authenticated data. Default: empty.</param>
    /// <param name="tagSize">Authentication tag size (4, 6, 8, 10, 12, 14, or 16 bytes). Default: 16.</param>
    /// <param name="deterministicMode">When true with an omitted nonce, uses a zero nonce only when the security policy explicitly permits deterministic non-SIV operation; never enable this for production. Default: false.</param>
    /// <returns>Encryption result containing ciphertext, nonce, and metadata.</returns>
    public AesCcmEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-CCM");

        // The public encryption facade enforces this policy too, but the core must
        // never mint a fixed nonce when called by another internal integration.
        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "AES-CCM deterministic mode is not permitted by the current security policy.");
        }

        // Generate random nonce if not provided and not in deterministic mode
        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            if (deterministicMode)
            {
                // Deterministic mode: use zero nonce (WARNING: dangerous for production)
                nonceArray = new byte[DefaultNonceSize];
            }
            else
            {
                // Secure default: auto-generate random nonce
                nonceArray = new byte[DefaultNonceSize];
                SecureRandomNumberGenerator.Fill(nonceArray);
            }
        }
        else
        {
            nonceArray = nonce.ToArray();
        }

        ValidateParameters(key, nonceArray, tagSize, plaintext.Length);
        effectivePolicy.ValidateKeySize("AES-CCM", key.Length * 8);

        // Allocate ciphertext buffer
        var ciphertext = new byte[plaintext.Length + tagSize];

        try
        {
            EncryptUnvalidated(
                ciphertext.AsSpan(0, plaintext.Length),
                ciphertext.AsSpan(plaintext.Length, tagSize),
                plaintext,
                key,
                nonceArray,
                associatedData,
                tagSize);

            return new AesCcmEncryptionResult
            {
                Ciphertext = ciphertext,
                Nonce = nonceArray,
                TagSize = tagSize
            };
        }
        catch
        {
            // A provider failure can leave partial encrypted output in this
            // otherwise unreturned buffer. Scrub it on exceptional exits.
            // Managed/JIT/native copies are outside this best-effort guarantee.
            SecureMemoryOperations.SecureClear(ciphertext);
            throw;
        }
    }

    /// <summary>
    /// Decrypts ciphertext using AES-CCM.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext including authentication tag.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption (7-13 bytes).</param>
    /// <param name="associatedData">Additional authenticated data used during encryption. Default: empty.</param>
    /// <param name="tagSize">Authentication tag size (4, 6, 8, 10, 12, 14, or 16 bytes). Default: 16.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-CCM");

        if (ciphertext.Length < tagSize)
        {
            throw new ArgumentException($"Ciphertext must be at least {tagSize} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        var plaintextLength = ciphertext.Length - tagSize;
        ValidateParameters(key, nonce, tagSize, plaintextLength);
        effectivePolicy.ValidateKeySize("AES-CCM", key.Length * 8);

        // Allocate plaintext buffer
        var plaintext = new byte[plaintextLength];

        if (!DecryptUnvalidated(
            plaintext,
            ciphertext[..plaintextLength],
            ciphertext.Slice(plaintextLength, tagSize),
            key,
            nonce,
            associatedData))
        {
            throw new CryptographicException("AES-CCM decryption failed: authentication tag mismatch.");
        }

        return plaintext;
    }

    private static void EncryptUnvalidated(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        int tagSize)
    {
#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            EncryptHardware(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize);
            return;
        }
#endif
        var keyBuffer = RentExactKeyBuffer(key, out var rentedFromPool);
        var blockScratch = ArrayPool<byte>.Shared.Rent(SingleBlockCipher.AesScratchSize);

        try
        {
            using var aes = SingleBlockCipher.CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(keyBuffer, SingleBlockCipher.ZeroIv16);
            Array.Clear(blockScratch, 0, SingleBlockCipher.AesScratchSize);

            // Compute authentication tag using CBC-MAC
            Span<byte> fullTag = stackalloc byte[BlockSize];
            try
            {
                ComputeTag(fullTag, plaintext, associatedData, nonce, encryptor, tagSize, blockScratch);

                // Encrypt plaintext using CTR mode and encrypt tag
                EncryptCtr(ciphertext, tag, plaintext, fullTag[..tagSize], nonce, encryptor, blockScratch);
            }
            finally
            {
                // Best-effort cleanup, including provider/transform failure paths.
                SecureMemoryOperations.SecureClear(fullTag);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, SingleBlockCipher.AesScratchSize));
            ArrayPool<byte>.Shared.Return(blockScratch);
            ReturnExactKeyBuffer(keyBuffer, rentedFromPool);
        }
    }

    private static bool DecryptUnvalidated(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> receivedTag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            return DecryptHardware(plaintext, ciphertext, receivedTag, key, nonce, associatedData);
        }
#endif
        var tagSize = receivedTag.Length;
        var keyBuffer = RentExactKeyBuffer(key, out var rentedFromPool);
        var blockScratch = ArrayPool<byte>.Shared.Rent(SingleBlockCipher.AesScratchSize);
        var succeeded = false;

        try
        {
            using var aes = SingleBlockCipher.CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(keyBuffer, SingleBlockCipher.ZeroIv16);
            Array.Clear(blockScratch, 0, SingleBlockCipher.AesScratchSize);

            // Clear both temporary tags even if a crypto provider throws while
            // processing attacker-controlled ciphertext or authentication data.
            Span<byte> decryptedTag = stackalloc byte[tagSize];
            Span<byte> expectedTag = stackalloc byte[BlockSize];
            try
            {
                DecryptCtr(plaintext, decryptedTag, ciphertext, receivedTag, nonce, encryptor, blockScratch);
                ComputeTag(expectedTag, plaintext, associatedData, nonce, encryptor, tagSize, blockScratch);

                // Verify the entire authentication tag in constant time.
                succeeded = SecureMemoryOperations.ConstantTimeEquals(
                    decryptedTag, expectedTag[..tagSize]);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(expectedTag);
                SecureMemoryOperations.SecureClear(decryptedTag);
            }

            return succeeded;
        }
        finally
        {
            // Best-effort scrub of the managed plaintext buffer after an
            // authentication failure or provider exception; JIT, GC or native
            // copies cannot be guaranteed to be cleared.
            if (!succeeded)
            {
                SecureMemoryOperations.SecureClear(plaintext);
            }
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, SingleBlockCipher.AesScratchSize));
            ArrayPool<byte>.Shared.Return(blockScratch);
            ReturnExactKeyBuffer(keyBuffer, rentedFromPool);
        }
    }

    /// <summary>
    /// Computes the CBC-MAC authentication tag
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ComputeTag(
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> nonce,
        ICryptoTransform aes,
        int tagSize,
        byte[] blockScratch)
    {
        var L = 15 - nonce.Length; // L parameter (counter size)
        var M = tagSize; // M parameter (tag size)

        // B_0 = flags | nonce | plaintext_length
        Span<byte> block = stackalloc byte[BlockSize];
        block.Clear();

        // Flags byte: Reserved(1) | Adata(1) | M'(3) | L'(3)
        // M' = (M - 2) / 2
        // L' = L - 1
        var flags = (byte)((associatedData.Length > 0 ? 0x40 : 0x00) | (((M - 2) / 2) << 3) | (L - 1));
        block[0] = flags;

        // Nonce
        nonce.CopyTo(block.Slice(1, nonce.Length));

        // Plaintext length (big-endian, L bytes)
        WriteLength(block.Slice(BlockSize - L, L), plaintext.Length);

        // Initialize CBC-MAC with B_0
        Span<byte> mac = stackalloc byte[BlockSize];
        // Contains a potentially sensitive prefix of associated data. Keep it
        // in the cleanup scope even when the AES provider throws.
        Span<byte> aadBlock = stackalloc byte[BlockSize];
        try
        {
            SingleBlockCipher.EncryptSingleBlock16(aes, block, mac, blockScratch);

            // Process associated data if present
            if (associatedData.Length > 0)
            {
                // Encode AAD length
                // CBC-MAC authenticates a complete block: the unused AAD prefix tail
                // must be explicit zero padding, never unspecified stackalloc data.
                aadBlock.Clear();
                int aadOffset;

                if (associatedData.Length < 0xFF00)
                {
                    // Short form: 2 bytes
                    aadBlock[0] = (byte)(associatedData.Length >> 8);
                    aadBlock[1] = (byte)associatedData.Length;
                    aadOffset = 2;
                }
                else
                {
                    // Long form: 6 bytes (0xFFFE followed by 4-byte length)
                    aadBlock[0] = 0xFF;
                    aadBlock[1] = 0xFE;
                    aadBlock[2] = (byte)(associatedData.Length >> 24);
                    aadBlock[3] = (byte)(associatedData.Length >> 16);
                    aadBlock[4] = (byte)(associatedData.Length >> 8);
                    aadBlock[5] = (byte)associatedData.Length;
                    aadOffset = 6;
                }

                // Copy AAD data and process blocks
                var aadRemaining = associatedData;
                var firstBlockSpace = BlockSize - aadOffset;

                if (aadRemaining.Length <= firstBlockSpace)
                {
                    // AAD fits in first block
                    aadRemaining.CopyTo(aadBlock[aadOffset..]);
                    XorBlock(mac, aadBlock);
                    SingleBlockCipher.EncryptSingleBlock16(aes, mac, mac, blockScratch);
                }
                else
                {
                    // First block
                    aadRemaining[..firstBlockSpace].CopyTo(aadBlock[aadOffset..]);
                    XorBlock(mac, aadBlock);
                    SingleBlockCipher.EncryptSingleBlock16(aes, mac, mac, blockScratch);
                    aadRemaining = aadRemaining[firstBlockSpace..];

                    // Remaining AAD blocks
                    while (aadRemaining.Length > 0)
                    {
                        aadBlock.Clear();
                        var copyLen = Math.Min(BlockSize, aadRemaining.Length);
                        aadRemaining[..copyLen].CopyTo(aadBlock);
                        XorBlock(mac, aadBlock);
                        SingleBlockCipher.EncryptSingleBlock16(aes, mac, mac, blockScratch);
                        aadRemaining = aadRemaining[copyLen..];
                    }
                }
            }

            // Process plaintext blocks
            var remaining = plaintext;
            while (remaining.Length > 0)
            {
                block.Clear();
                var copyLen = Math.Min(BlockSize, remaining.Length);
                remaining[..copyLen].CopyTo(block);
                XorBlock(mac, block);
                SingleBlockCipher.EncryptSingleBlock16(aes, mac, mac, blockScratch);
                remaining = remaining[copyLen..];
            }

            // Final MAC is the tag
            mac.CopyTo(tag);
        }
        finally
        {
            // CBC-MAC state and working buffers may contain authentication intermediates.
            // Caller clears blockScratch after all operations using this stateful encryptor complete.
            SecureMemoryOperations.SecureClear(mac);
            SecureMemoryOperations.SecureClear(block);
            SecureMemoryOperations.SecureClear(aadBlock);
        }
    }

    /// <summary>
    /// Encrypts plaintext and tag using CTR mode
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptCtr(
        Span<byte> ciphertext,
        Span<byte> encryptedTag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> nonce,
        ICryptoTransform aes,
        byte[] blockScratch)
    {
        var L = 15 - nonce.Length;

        // A_i = flags | nonce | counter
        Span<byte> counter = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];

        // Flags for CTR mode: L' = L - 1
        var flags = (byte)(L - 1);

        try
        {
            // Encrypt tag with A_0 (counter = 0)
            counter.Clear();
            counter[0] = flags;
            nonce.CopyTo(counter.Slice(1, nonce.Length));
            // Counter bytes already 0
            SingleBlockCipher.EncryptSingleBlock16(aes, counter, keystream, blockScratch);

            for (var i = 0; i < tag.Length; i++)
            {
                encryptedTag[i] = (byte)(tag[i] ^ keystream[i]);
            }

            // Encrypt plaintext with A_1, A_2, ...
            var remaining = plaintext;
            var outputOffset = 0;
            var ctrValue = 1;

            while (remaining.Length > 0)
            {
                // Build counter block
                counter.Clear();
                counter[0] = flags;
                nonce.CopyTo(counter.Slice(1, nonce.Length));
                WriteLength(counter.Slice(BlockSize - L, L), ctrValue);

                // Generate keystream
                SingleBlockCipher.EncryptSingleBlock16(aes, counter, keystream, blockScratch);

                // XOR with plaintext
                var blockSize = Math.Min(BlockSize, remaining.Length);
                for (var i = 0; i < blockSize; i++)
                {
                    ciphertext[outputOffset + i] = (byte)(remaining[i] ^ keystream[i]);
                }

                remaining = remaining[blockSize..];
                outputOffset += blockSize;
                ctrValue++;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(counter);
            SecureMemoryOperations.SecureClear(keystream);
        }
    }

    /// <summary>
    /// Decrypts ciphertext and tag using CTR mode
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void DecryptCtr(
        Span<byte> plaintext,
        Span<byte> decryptedTag,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> encryptedTag,
        ReadOnlySpan<byte> nonce,
        ICryptoTransform aes,
        byte[] blockScratch)
    {
        var L = 15 - nonce.Length;

        // A_i = flags | nonce | counter
        Span<byte> counter = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];

        // Flags for CTR mode: L' = L - 1
        var flags = (byte)(L - 1);

        try
        {
            // Decrypt tag with A_0 (counter = 0)
            counter.Clear();
            counter[0] = flags;
            nonce.CopyTo(counter.Slice(1, nonce.Length));
            SingleBlockCipher.EncryptSingleBlock16(aes, counter, keystream, blockScratch);

            for (var i = 0; i < encryptedTag.Length; i++)
            {
                decryptedTag[i] = (byte)(encryptedTag[i] ^ keystream[i]);
            }

            // Decrypt ciphertext with A_1, A_2, ... (same as encryption)
            var remaining = ciphertext;
            var outputOffset = 0;
            var ctrValue = 1;

            while (remaining.Length > 0)
            {
                // Build counter block
                counter.Clear();
                counter[0] = flags;
                nonce.CopyTo(counter.Slice(1, nonce.Length));
                WriteLength(counter.Slice(BlockSize - L, L), ctrValue);

                // Generate keystream
                SingleBlockCipher.EncryptSingleBlock16(aes, counter, keystream, blockScratch);

                // XOR with ciphertext
                var blockSize = Math.Min(BlockSize, remaining.Length);
                for (var i = 0; i < blockSize; i++)
                {
                    plaintext[outputOffset + i] = (byte)(remaining[i] ^ keystream[i]);
                }

                remaining = remaining[blockSize..];
                outputOffset += blockSize;
                ctrValue++;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(counter);
            SecureMemoryOperations.SecureClear(keystream);
        }
    }

    /// <summary>
    /// Writes a length value in big-endian format
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteLength(Span<byte> buffer, long value)
    {
        for (var i = buffer.Length - 1; i >= 0; i--)
        {
            buffer[i] = (byte)value;
            value >>= 8;
        }
    }

    /// <summary>
    /// XORs a block into the MAC
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBlock(Span<byte> mac, ReadOnlySpan<byte> block)
    {
        for (var i = 0; i < BlockSize; i++)
        {
            mac[i] ^= block[i];
        }
    }

    private static byte[] RentExactKeyBuffer(ReadOnlySpan<byte> key, out bool rentedFromPool)
    {
        if (key.Length == AesConstants.Aes192KeySize)
        {
            rentedFromPool = false;
            var buf = threadAes192KeyBuffer ??= new byte[AesConstants.Aes192KeySize];
            key.CopyTo(buf);
            return buf;
        }

        var rented = ArrayPool<byte>.Shared.Rent(key.Length);
        if (rented.Length == key.Length)
        {
            rentedFromPool = true;
            key.CopyTo(rented);
            return rented;
        }

        ArrayPool<byte>.Shared.Return(rented);
        rentedFromPool = false;
        return key.ToArray();
    }

    private static void ReturnExactKeyBuffer(byte[] keyBuffer, bool rentedFromPool)
    {
        SecureMemoryOperations.SecureClear(keyBuffer);
        if (rentedFromPool)
        {
            ArrayPool<byte>.Shared.Return(keyBuffer);
        }
    }

#if NET8_0_OR_GREATER
    private static void EncryptHardware(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        int tagSize)
    {
        var aes = new HardwareAes(key);
        Span<byte> fullTag = stackalloc byte[BlockSize];
        try
        {
            ComputeTagHardware(ref aes, fullTag, plaintext, associatedData, nonce, tagSize);
            ApplyCtrHardware(ref aes, ciphertext, tag, plaintext, fullTag[..tagSize], nonce);
        }
        finally
        {
            aes.Dispose();
            SecureMemoryOperations.SecureClear(fullTag);
        }
    }

    private static bool DecryptHardware(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> receivedTag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var tagSize = receivedTag.Length;
        var aes = new HardwareAes(key);
        Span<byte> decryptedTag = stackalloc byte[tagSize];
        Span<byte> expectedTag = stackalloc byte[BlockSize];
        var succeeded = false;
        try
        {
            ApplyCtrHardware(ref aes, plaintext, decryptedTag, ciphertext, receivedTag, nonce);
            ComputeTagHardware(ref aes, expectedTag, plaintext, associatedData, nonce, tagSize);
            succeeded = SecureMemoryOperations.ConstantTimeEquals(decryptedTag, expectedTag[..tagSize]);
            return succeeded;
        }
        finally
        {
            aes.Dispose();
            if (!succeeded)
            {
                SecureMemoryOperations.SecureClear(plaintext);
            }

            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(decryptedTag);
        }
    }

    private static void ComputeTagHardware(
        ref HardwareAes aes,
        scoped Span<byte> tag,
        scoped ReadOnlySpan<byte> plaintext,
        scoped ReadOnlySpan<byte> associatedData,
        scoped ReadOnlySpan<byte> nonce,
        int tagSize)
    {
        var L = 15 - nonce.Length;
        Span<byte> block = stackalloc byte[BlockSize];
        Span<byte> aadBlock = stackalloc byte[BlockSize];
        try
        {
            block.Clear();
            block[0] = (byte)((associatedData.Length > 0 ? 0x40 : 0x00) | (((tagSize - 2) / 2) << 3) | (L - 1));
            nonce.CopyTo(block.Slice(1, nonce.Length));
            WriteLength(block.Slice(BlockSize - L, L), plaintext.Length);

            var mac = aes.EncryptBlock(Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(block)));

            if (associatedData.Length > 0)
            {
                aadBlock.Clear();
                int aadOffset;
                if (associatedData.Length < 0xFF00)
                {
                    aadBlock[0] = (byte)(associatedData.Length >> 8);
                    aadBlock[1] = (byte)associatedData.Length;
                    aadOffset = 2;
                }
                else
                {
                    aadBlock[0] = 0xFF;
                    aadBlock[1] = 0xFE;
                    aadBlock[2] = (byte)(associatedData.Length >> 24);
                    aadBlock[3] = (byte)(associatedData.Length >> 16);
                    aadBlock[4] = (byte)(associatedData.Length >> 8);
                    aadBlock[5] = (byte)associatedData.Length;
                    aadOffset = 6;
                }

                var aadRemaining = associatedData;
                var firstBlockSpace = BlockSize - aadOffset;
                if (aadRemaining.Length <= firstBlockSpace)
                {
                    aadRemaining.CopyTo(aadBlock[aadOffset..]);
                    mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(aadBlock)));
                }
                else
                {
                    aadRemaining[..firstBlockSpace].CopyTo(aadBlock[aadOffset..]);
                    mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(aadBlock)));
                    aadRemaining = aadRemaining[firstBlockSpace..];

                    ref var aadRef = ref MemoryMarshal.GetReference(aadRemaining);
                    var offset = 0;
                    while (offset + BlockSize <= aadRemaining.Length)
                    {
                        mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref aadRef, offset)));
                        offset += BlockSize;
                    }

                    var rem = aadRemaining.Length - offset;
                    if (rem > 0)
                    {
                        aadBlock.Clear();
                        aadRemaining.Slice(offset, rem).CopyTo(aadBlock);
                        mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(aadBlock)));
                    }
                }
            }

            ref var ptRef = ref MemoryMarshal.GetReference(plaintext);
            var ptOffset = 0;
            while (ptOffset + BlockSize <= plaintext.Length)
            {
                mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref ptRef, ptOffset)));
                ptOffset += BlockSize;
            }

            var ptRem = plaintext.Length - ptOffset;
            if (ptRem > 0)
            {
                block.Clear();
                plaintext.Slice(ptOffset, ptRem).CopyTo(block);
                mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(block)));
            }

            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(tag), mac);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(block);
            SecureMemoryOperations.SecureClear(aadBlock);
        }
    }

    private static void ApplyCtrHardware(
        ref HardwareAes aes,
        scoped Span<byte> destination,
        scoped Span<byte> outTag,
        scoped ReadOnlySpan<byte> source,
        scoped ReadOnlySpan<byte> inTag,
        scoped ReadOnlySpan<byte> nonce)
    {
        var L = 15 - nonce.Length;
        Span<byte> counter = stackalloc byte[BlockSize];
        Span<byte> ksBytes = stackalloc byte[BlockSize];
        try
        {
            counter.Clear();
            counter[0] = (byte)(L - 1);
            nonce.CopyTo(counter.Slice(1, nonce.Length));

            var a0 = aes.EncryptBlock(Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(counter)));
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(ksBytes), a0);
            for (var i = 0; i < inTag.Length; i++)
            {
                outTag[i] = (byte)(inTag[i] ^ ksBytes[i]);
            }

            var offset = 0;
            var ctr = 1u;
            ref var srcRef = ref MemoryMarshal.GetReference(source);
            ref var dstRef = ref MemoryMarshal.GetReference(destination);

            while (offset + (BlockSize * 4) <= source.Length)
            {
                WriteLength(counter.Slice(BlockSize - L, L), ctr);
                var b0 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(counter));
                WriteLength(counter.Slice(BlockSize - L, L), ctr + 1u);
                var b1 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(counter));
                WriteLength(counter.Slice(BlockSize - L, L), ctr + 2u);
                var b2 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(counter));
                WriteLength(counter.Slice(BlockSize - L, L), ctr + 3u);
                var b3 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(counter));

                aes.EncryptBlocks4(ref b0, ref b1, ref b2, ref b3);

                Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ b0);
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 16), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 16)) ^ b1);
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 32), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 32)) ^ b2);
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 48), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 48)) ^ b3);

                offset += BlockSize * 4;
                ctr += 4u;
            }

            while (offset + BlockSize <= source.Length)
            {
                WriteLength(counter.Slice(BlockSize - L, L), ctr);
                var ks = aes.EncryptBlock(Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(counter)));
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ ks);
                offset += BlockSize;
                ctr++;
            }

            var rem = source.Length - offset;
            if (rem > 0)
            {
                WriteLength(counter.Slice(BlockSize - L, L), ctr);
                var ks = aes.EncryptBlock(Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(counter)));
                Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(ksBytes), ks);
                for (var i = 0; i < rem; i++)
                {
                    destination[offset + i] = (byte)(source[offset + i] ^ ksBytes[i]);
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(counter);
            SecureMemoryOperations.SecureClear(ksBytes);
        }
    }
#endif

    /// <summary>
    /// Validates AES-CCM key, nonce, tag size, and payload length parameters.
    /// </summary>
    private static void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int tagSize, int plaintextLength)
    {
        ValidateKeyNonceAndLength(key, nonce, plaintextLength);

        if (tagSize < MinTagSize || tagSize > MaxTagSize || tagSize % 2 != 0)
        {
            throw new ArgumentException($"Tag size must be an even number between {MinTagSize} and {MaxTagSize} bytes, but was {tagSize} bytes", nameof(tagSize));
        }
    }

    /// <summary>
    /// Validates AES-CCM key, nonce, and payload length parameters.
    /// </summary>
    private static void ValidateKeyNonceAndLength(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int payloadLength)
    {
        if (!AesConstants.IsValidKeySize(key.Length))
        {
            throw new ArgumentException($"Key must be 16, 24, or 32 bytes (AES-128/192/256), but was {key.Length} bytes", nameof(key));
        }

        if (nonce.Length is < MinNonceSize or > MaxNonceSize)
        {
            throw new ArgumentException($"Nonce must be {MinNonceSize}-{MaxNonceSize} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }

        var maxPlaintextLength = GetMaxPlaintextLength(nonce.Length);
        if (payloadLength > maxPlaintextLength)
        {
            throw new ArgumentException($"Plaintext length {payloadLength} exceeds maximum {maxPlaintextLength} bytes for nonce size {nonce.Length}", nameof(payloadLength));
        }
    }

    /// <summary>
    /// Gets the maximum plaintext length for a given nonce size.
    /// </summary>
    /// <param name="nonceSize">Nonce size in bytes (7-13).</param>
    /// <returns>Maximum plaintext length in bytes.</returns>
    private static long GetMaxPlaintextLength(int nonceSize)
    {
        var L = 15 - nonceSize;
        // A seven-byte nonce gives L=8. Shifting a signed long by 64
        // wraps the shift count to zero; all int-sized spans fit in that case.
        return L == 8 ? int.MaxValue : (1L << (L * 8)) - 1;
    }
}
