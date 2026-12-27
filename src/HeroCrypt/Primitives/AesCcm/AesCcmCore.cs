using System.Runtime.CompilerServices;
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
    private readonly SecurityPolicyOptions policy;
    private static readonly int[] SupportedKeySizes = AesConstants.StandardKeySizes;
    private const int MIN_NONCE_SIZE = 7;
    private const int MAX_NONCE_SIZE = 13;
    private const int DEFAULT_NONCE_SIZE = 13;
    private const int MIN_TAG_SIZE = 4;
    private const int MAX_TAG_SIZE = 16;
    private const int DEFAULT_TAG_SIZE = 16;
    private const int BLOCK_SIZE = AesConstants.BlockSize;

    /// <summary>
    /// Initializes a AesCcmCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; uses the current policy when omitted.</param>
    public AesCcmCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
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
        int tagSize = DEFAULT_TAG_SIZE,
        bool deterministicMode = false)
    {
        // The public encryption facade enforces this policy too, but the core must
        // never mint a fixed nonce when called by another internal integration.
        if (deterministicMode && !policy.AllowDeterministicNonSiv)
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
                nonceArray = new byte[DEFAULT_NONCE_SIZE];
            }
            else
            {
                // Secure default: auto-generate random nonce
                nonceArray = new byte[DEFAULT_NONCE_SIZE];
                SecureRandomNumberGenerator.Fill(nonceArray);
            }
        }
        else
        {
            nonceArray = nonce.ToArray();
        }

        ValidateParameters(key, nonceArray, tagSize, plaintext.Length);

        // Allocate ciphertext buffer
        var ciphertext = new byte[plaintext.Length + tagSize];

        // Create key array and reusable block buffers once and clear them in finally block (avoid memory leaks and redundant allocations)
        var keyArray = key.ToArray();
        var inputBuffer = new byte[BLOCK_SIZE];
        var outputBuffer = new byte[BLOCK_SIZE];

        try
        {
            using var aes = Aes.Create();
            aes.Key = keyArray;
            // CCM uses AES on individual CBC-MAC and CTR blocks, never as message-level ECB.
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;

            using var encryptor = aes.CreateEncryptor();

            // Split output: ciphertext | tag
            var ciphertextOnly = ciphertext.AsSpan(0, plaintext.Length);
            var tag = ciphertext.AsSpan(plaintext.Length, tagSize);

            // Compute authentication tag using CBC-MAC
            Span<byte> fullTag = stackalloc byte[BLOCK_SIZE];
            try
            {
                ComputeTag(fullTag, plaintext, associatedData, nonceArray, encryptor, tagSize, inputBuffer, outputBuffer);

                // Encrypt plaintext using CTR mode and encrypt tag
                EncryptCtr(ciphertextOnly, tag, plaintext, fullTag[..tagSize], nonceArray, encryptor, inputBuffer, outputBuffer);
            }
            finally
            {
                // Best-effort cleanup, including provider/transform failure paths.
                SecureMemoryOperations.SecureClear(fullTag);
            }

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
        finally
        {
            SecureMemoryOperations.SecureClear(inputBuffer);
            SecureMemoryOperations.SecureClear(outputBuffer);
            SecureMemoryOperations.SecureClear(keyArray);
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
        int tagSize = DEFAULT_TAG_SIZE)
    {
        if (ciphertext.Length < tagSize)
        {
            throw new ArgumentException($"Ciphertext must be at least {tagSize} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        var plaintextLength = ciphertext.Length - tagSize;
        ValidateParameters(key, nonce, tagSize, plaintextLength);

        // Allocate plaintext buffer
        var plaintext = new byte[plaintextLength];

        // Create key array and reusable block buffers once and clear them in finally block (avoid memory leaks and redundant allocations)
        var keyArray = key.ToArray();
        var inputBuffer = new byte[BLOCK_SIZE];
        var outputBuffer = new byte[BLOCK_SIZE];
        var plaintextReturned = false;

        try
        {
            using var aes = Aes.Create();
            aes.Key = keyArray;
            // CCM uses AES on individual CBC-MAC and CTR blocks, never as message-level ECB.
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;

            using var encryptor = aes.CreateEncryptor();

            // Split input: ciphertext | tag
            var ciphertextOnly = ciphertext[..plaintextLength];
            var receivedTag = ciphertext.Slice(plaintextLength, tagSize);

            // Clear both temporary tags even if a crypto provider throws while
            // processing attacker-controlled ciphertext or authentication data.
            Span<byte> decryptedTag = stackalloc byte[tagSize];
            Span<byte> expectedTag = stackalloc byte[BLOCK_SIZE];
            var tagMatch = false;
            try
            {
                DecryptCtr(plaintext, decryptedTag, ciphertextOnly, receivedTag, nonce, encryptor, inputBuffer, outputBuffer);
                ComputeTag(expectedTag, plaintext, associatedData, nonce, encryptor, tagSize, inputBuffer, outputBuffer);

                // Verify the entire authentication tag in constant time.
                tagMatch = SecureMemoryOperations.ConstantTimeEquals(
                    decryptedTag, expectedTag[..tagSize]);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(expectedTag);
                SecureMemoryOperations.SecureClear(decryptedTag);
            }

            if (!tagMatch)
                throw new CryptographicException("AES-CCM decryption failed: authentication tag mismatch.");

            plaintextReturned = true;
            return plaintext;
        }
        finally
        {
            // Best-effort scrub of the managed plaintext buffer after an
            // authentication/provider exception; JIT, GC or native copies
            // cannot be guaranteed to be cleared.
            if (!plaintextReturned)
                SecureMemoryOperations.SecureClear(plaintext);
            SecureMemoryOperations.SecureClear(inputBuffer);
            SecureMemoryOperations.SecureClear(outputBuffer);
            SecureMemoryOperations.SecureClear(keyArray);
        }
    }

    /// <summary>
    /// Computes the CBC-MAC authentication tag
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ComputeTag(
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> nonce,
        ICryptoTransform aes,
        int tagSize,
        byte[] blockArray,
        byte[] macArray)
    {
        var L = 15 - nonce.Length; // L parameter (counter size)
        var M = tagSize; // M parameter (tag size)

        // B_0 = flags | nonce | plaintext_length
        Span<byte> block = stackalloc byte[BLOCK_SIZE];
        block.Clear();

        // Flags byte: Reserved(1) | Adata(1) | M'(3) | L'(3)
        // M' = (M - 2) / 2
        // L' = L - 1
        var flags = (byte)((associatedData.Length > 0 ? 0x40 : 0x00) | (((M - 2) / 2) << 3) | (L - 1));
        block[0] = flags;

        // Nonce
        nonce.CopyTo(block.Slice(1, nonce.Length));

        // Plaintext length (big-endian, L bytes)
        WriteLength(block.Slice(BLOCK_SIZE - L, L), plaintext.Length);

        // Initialize CBC-MAC with B_0
        Span<byte> mac = stackalloc byte[BLOCK_SIZE];
        // Contains a potentially sensitive prefix of associated data. Keep it
        // in the cleanup scope even when the AES provider throws.
        Span<byte> aadBlock = stackalloc byte[BLOCK_SIZE];
        try
        {
            block.CopyTo(blockArray);
            aes.TransformBlock(blockArray, 0, BLOCK_SIZE, macArray, 0);
            macArray.CopyTo(mac);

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
                var firstBlockSpace = BLOCK_SIZE - aadOffset;

                if (aadRemaining.Length <= firstBlockSpace)
                {
                    // AAD fits in first block
                    aadRemaining.CopyTo(aadBlock[aadOffset..]);
                    XorBlock(mac, aadBlock);
                    mac.CopyTo(macArray);
                    aes.TransformBlock(macArray, 0, BLOCK_SIZE, macArray, 0);
                    macArray.CopyTo(mac);
                }
                else
                {
                    // First block
                    aadRemaining[..firstBlockSpace].CopyTo(aadBlock[aadOffset..]);
                    XorBlock(mac, aadBlock);
                    mac.CopyTo(macArray);
                    aes.TransformBlock(macArray, 0, BLOCK_SIZE, macArray, 0);
                    macArray.CopyTo(mac);
                    aadRemaining = aadRemaining[firstBlockSpace..];

                    // Remaining AAD blocks
                    while (aadRemaining.Length > 0)
                    {
                        aadBlock.Clear();
                        var copyLen = Math.Min(BLOCK_SIZE, aadRemaining.Length);
                        aadRemaining[..copyLen].CopyTo(aadBlock);
                        XorBlock(mac, aadBlock);
                        mac.CopyTo(macArray);
                        aes.TransformBlock(macArray, 0, BLOCK_SIZE, macArray, 0);
                        macArray.CopyTo(mac);
                        aadRemaining = aadRemaining[copyLen..];
                    }
                }
            }

            // Process plaintext blocks
            var remaining = plaintext;
            while (remaining.Length > 0)
            {
                block.Clear();
                var copyLen = Math.Min(BLOCK_SIZE, remaining.Length);
                remaining[..copyLen].CopyTo(block);
                XorBlock(mac, block);
                mac.CopyTo(macArray);
                aes.TransformBlock(macArray, 0, BLOCK_SIZE, macArray, 0);
                macArray.CopyTo(mac);
                remaining = remaining[copyLen..];
            }

            // Final MAC is the tag
            mac.CopyTo(tag);
        }
        finally
        {
            // CBC-MAC state and working arrays may contain authentication intermediates.
            SecureMemoryOperations.SecureClear(mac);
            SecureMemoryOperations.SecureClear(block);
            SecureMemoryOperations.SecureClear(aadBlock);
            SecureMemoryOperations.SecureClear(macArray);
            SecureMemoryOperations.SecureClear(blockArray);
        }
    }

    /// <summary>
    /// Encrypts plaintext and tag using CTR mode
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void EncryptCtr(
        Span<byte> ciphertext,
        Span<byte> encryptedTag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> nonce,
        ICryptoTransform aes,
        byte[] counterArray,
        byte[] keystreamArray)
    {
        var L = 15 - nonce.Length;

        // A_i = flags | nonce | counter
        Span<byte> counter = stackalloc byte[BLOCK_SIZE];
        Span<byte> keystream = stackalloc byte[BLOCK_SIZE];

        // Flags for CTR mode: L' = L - 1
        var flags = (byte)(L - 1);

        try
        {

            // Encrypt tag with A_0 (counter = 0)
            counter.Clear();
            counter[0] = flags;
            nonce.CopyTo(counter.Slice(1, nonce.Length));
            // Counter bytes already 0
            counter.CopyTo(counterArray);
            aes.TransformBlock(counterArray, 0, BLOCK_SIZE, keystreamArray, 0);
            keystreamArray.CopyTo(keystream);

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
                WriteLength(counter.Slice(BLOCK_SIZE - L, L), ctrValue);

                // Generate keystream
                counter.CopyTo(counterArray);
                aes.TransformBlock(counterArray, 0, BLOCK_SIZE, keystreamArray, 0);
                keystreamArray.CopyTo(keystream);

                // XOR with plaintext
                var blockSize = Math.Min(BLOCK_SIZE, remaining.Length);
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
            SecureMemoryOperations.SecureClear(keystreamArray);
            SecureMemoryOperations.SecureClear(counterArray);
        }
    }

    /// <summary>
    /// Decrypts ciphertext and tag using CTR mode
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void DecryptCtr(
        Span<byte> plaintext,
        Span<byte> decryptedTag,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> encryptedTag,
        ReadOnlySpan<byte> nonce,
        ICryptoTransform aes,
        byte[] counterArray,
        byte[] keystreamArray)
    {
        var L = 15 - nonce.Length;

        // A_i = flags | nonce | counter
        Span<byte> counter = stackalloc byte[BLOCK_SIZE];
        Span<byte> keystream = stackalloc byte[BLOCK_SIZE];

        // Flags for CTR mode: L' = L - 1
        var flags = (byte)(L - 1);

        try
        {

            // Decrypt tag with A_0 (counter = 0)
            counter.Clear();
            counter[0] = flags;
            nonce.CopyTo(counter.Slice(1, nonce.Length));
            counter.CopyTo(counterArray);
            aes.TransformBlock(counterArray, 0, BLOCK_SIZE, keystreamArray, 0);
            keystreamArray.CopyTo(keystream);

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
                WriteLength(counter.Slice(BLOCK_SIZE - L, L), ctrValue);

                // Generate keystream
                counter.CopyTo(counterArray);
                aes.TransformBlock(counterArray, 0, BLOCK_SIZE, keystreamArray, 0);
                keystreamArray.CopyTo(keystream);

                // XOR with ciphertext
                var blockSize = Math.Min(BLOCK_SIZE, remaining.Length);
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
            SecureMemoryOperations.SecureClear(keystreamArray);
            SecureMemoryOperations.SecureClear(counterArray);
        }
    }

    /// <summary>
    /// Writes a length value in big-endian format
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteLength(Span<byte> buffer, long value)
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
    private void XorBlock(Span<byte> mac, ReadOnlySpan<byte> block)
    {
        for (var i = 0; i < BLOCK_SIZE; i++)
        {
            mac[i] ^= block[i];
        }
    }

    /// <summary>
    /// Validates AES-CCM parameters
    /// </summary>
    private void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int tagSize, int plaintextLength)
    {
        if (!SupportedKeySizes.Contains(key.Length))
        {
            throw new ArgumentException($"Key must be 16, 24, or 32 bytes (AES-128/192/256), but was {key.Length} bytes", nameof(key));
        }

        if (nonce.Length is < MIN_NONCE_SIZE or > MAX_NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {MIN_NONCE_SIZE}-{MAX_NONCE_SIZE} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }

        if (tagSize < MIN_TAG_SIZE || tagSize > MAX_TAG_SIZE || tagSize % 2 != 0)
        {
            throw new ArgumentException($"Tag size must be an even number between {MIN_TAG_SIZE} and {MAX_TAG_SIZE} bytes, but was {tagSize} bytes", nameof(tagSize));
        }

        var maxPlaintextLength = GetMaxPlaintextLength(nonce.Length);
        if (plaintextLength > maxPlaintextLength)
        {
            throw new ArgumentException($"Plaintext length {plaintextLength} exceeds maximum {maxPlaintextLength} bytes for nonce size {nonce.Length}", nameof(plaintextLength));
        }
    }

    /// <summary>
    /// Gets the maximum plaintext length for a given nonce size.
    /// </summary>
    /// <param name="nonceSize">Nonce size in bytes (7-13).</param>
    /// <returns>Maximum plaintext length in bytes.</returns>
    private long GetMaxPlaintextLength(int nonceSize)
    {
        var L = 15 - nonceSize;
        // A seven-byte nonce gives L=8. Shifting a signed long by 64
        // wraps the shift count to zero; all int-sized spans fit in that case.
        return L == 8 ? int.MaxValue : (1L << (L * 8)) - 1;
    }
}
