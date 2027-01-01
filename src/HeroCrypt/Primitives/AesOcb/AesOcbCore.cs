using System.Buffers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesOcb;

/// <summary>
/// Result of an AES-OCB encryption operation.
/// </summary>
public readonly struct AesOcbEncryptionResult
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
/// AES-OCB (Offset Codebook Mode) implementation.
/// RFC 7253 compliant Authenticated Encryption with Associated Data (AEAD).
/// Provides high-performance authenticated encryption with parallelizable encryption.
/// </summary>
/// <remarks>
/// NOTE: OCB is patented. While patents are royalty-free for open-source software,
/// commercial use may require licensing. See RFC 7253 Section 1.5 for details.
/// </remarks>
internal sealed class AesOcbCore
{
    internal const int BlockSize = AesConstants.BlockSize;
    internal const int MinNonceSize = 1;
    internal const int MaxNonceSize = 15;
    internal const int DefaultNonceSize = 12;
    internal const int TagSize = 16;

    // Exact 24-byte thread-local buffer for AES-192 keys (ArrayPool rounds 24 up to 32); always zeroized in finally.
    [ThreadStatic]
    private static byte[]? threadAes192KeyBuffer;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a AesOcbCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; resolves the current policy at operation time when omitted.</param>
    public AesOcbCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-OCB (RFC 7253) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (1-15 bytes, 12 recommended).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if destination buffers are too small.</returns>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-OCB (RFC 7253) into a caller-provided buffer.
    /// On authentication failure, <paramref name="plaintext"/> is securely cleared and <see langword="false"/> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding tag).</param>
    /// <param name="tag">16-byte authentication tag.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption (1-15 bytes).</param>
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
    /// Stateless AES-OCB encryption into caller-provided buffers.
    /// </summary>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-OCB");
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-OCB", key.Length * 8);

        if (ciphertext.Length < plaintext.Length || tag.Length < TagSize)
        {
            return false;
        }

        EncryptUnvalidated(ciphertext[..plaintext.Length], tag[..TagSize], plaintext, key, nonce, associatedData);
        return true;
    }

    /// <summary>
    /// Stateless AES-OCB decryption into a caller-provided buffer.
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
        effectivePolicy.ValidateSymmetric("AES-OCB");
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-OCB", key.Length * 8);

        if (plaintext.Length < ciphertext.Length)
        {
            return false;
        }

        var plaintextOut = plaintext[..ciphertext.Length];
        if (tag.Length != TagSize)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }

        return DecryptUnvalidated(plaintextOut, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-OCB.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (1-15 bytes, 12 recommended). Default: auto-generated 12-byte random nonce.</param>
    /// <param name="associatedData">Additional authenticated data. Default: empty.</param>
    /// <param name="deterministicMode">When true and nonce is empty, uses zero nonce (dangerous - only for testing). Default: false.</param>
    /// <returns>Encryption result containing ciphertext, nonce, and metadata.</returns>
    public AesOcbEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-OCB");

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "AES-OCB deterministic mode is not permitted by the current security policy.");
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

        ValidateParameters(key, nonceArray);
        effectivePolicy.ValidateKeySize("AES-OCB", key.Length * 8);

        var ciphertext = new byte[plaintext.Length + TagSize];
        EncryptUnvalidated(
            ciphertext.AsSpan(0, plaintext.Length),
            ciphertext.AsSpan(plaintext.Length, TagSize),
            plaintext,
            key,
            nonceArray,
            associatedData);

        return new AesOcbEncryptionResult
        {
            Ciphertext = ciphertext,
            Nonce = nonceArray,
            TagSize = TagSize
        };
    }

    /// <summary>
    /// Decrypts ciphertext using AES-OCB.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext including authentication tag.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption (1-15 bytes).</param>
    /// <param name="associatedData">Additional authenticated data used during encryption. Default: empty.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-OCB");

        if (ciphertext.Length < TagSize)
        {
            throw new ArgumentException($"Ciphertext must be at least {TagSize} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-OCB", key.Length * 8);

        var plaintextLength = ciphertext.Length - TagSize;
        var plaintext = new byte[plaintextLength];

        if (!DecryptUnvalidated(
            plaintext,
            ciphertext[..plaintextLength],
            ciphertext.Slice(plaintextLength, TagSize),
            key,
            nonce,
            associatedData))
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException("AES-OCB decryption failed: authentication tag mismatch.");
        }

        return plaintext;
    }

    /// <summary>
    /// Core encryption implementation into detached ciphertext and tag spans.
    /// </summary>
    private static void EncryptUnvalidated(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var keyBuffer = RentExactKeyBuffer(key, out var rentedFromPool);
        var blockScratch = ArrayPool<byte>.Shared.Rent(SingleBlockCipher.AesScratchSize);

        // Generate OCB state
        Span<byte> l_star = stackalloc byte[BlockSize];
        Span<byte> l_dollar = stackalloc byte[BlockSize];
        Span<byte> offset = stackalloc byte[BlockSize];
        Span<byte> checksum = stackalloc byte[BlockSize];
        Span<byte> l_i = stackalloc byte[BlockSize];
        Span<byte> tempBlock = stackalloc byte[BlockSize];
        Span<byte> offsetXor = stackalloc byte[BlockSize];
        // RFC 7253 Checksum_0 is the all-zero block, not uninitialized stack data.
        checksum.Clear();

        try
        {
            using var aes = SingleBlockCipher.CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(keyBuffer, SingleBlockCipher.ZeroIv16);
            Array.Clear(blockScratch, 0, SingleBlockCipher.AesScratchSize);

            // Initialize L_* = ENCIPHER(K, zeros(128))
            Span<byte> zeros = stackalloc byte[BlockSize];
            zeros.Clear();
            EncryptBlock(encryptor, l_star, zeros, blockScratch);

            // Compute L_$ = double(L_*)
            Double(l_dollar, l_star);

            // Initialize offset from nonce
            InitializeOffset(encryptor, offset, nonce, blockScratch);

            // Process plaintext blocks
            var fullBlocks = plaintext.Length / BlockSize;

            for (var i = 0; i < fullBlocks; i++)
            {
                var plaintextBlock = plaintext.Slice(i * BlockSize, BlockSize);
                var ciphertextBlock = ciphertext.Slice(i * BlockSize, BlockSize);

                // Offset = Offset xor L_i
                GetL(l_i, l_dollar, i + 1);
                XorBlock(offset, offset, l_i);

                // Checksum = Checksum xor Plaintext_i
                XorBlock(checksum, checksum, plaintextBlock);

                // C_i = Offset xor ENCIPHER(K, Plaintext_i xor Offset)
                XorBlock(tempBlock, plaintextBlock, offset);
                EncryptBlock(encryptor, offsetXor, tempBlock, blockScratch);
                XorBlock(ciphertextBlock, offsetXor, offset);
            }

            // Process final partial block if any
            var remaining = plaintext.Length - (fullBlocks * BlockSize);
            if (remaining > 0)
            {
                var plaintextFinal = plaintext.Slice(fullBlocks * BlockSize, remaining);
                var ciphertextFinal = ciphertext.Slice(fullBlocks * BlockSize, remaining);

                // Offset = Offset xor L_*
                XorBlock(offset, offset, l_star);

                // Pad = ENCIPHER(K, Offset)
                Span<byte> pad = stackalloc byte[BlockSize];
                try
                {
                    EncryptBlock(encryptor, pad, offset, blockScratch);

                    // C_* = Plaintext_* xor Pad[1..bitlen(Plaintext_*)]
                    // Read plaintext byte before writing ciphertext to support in-place operation.
                    for (var i = 0; i < remaining; i++)
                    {
                        var plainByte = plaintextFinal[i];
                        ciphertextFinal[i] = (byte)(plainByte ^ pad[i]);
                        checksum[i] ^= plainByte;
                    }
                    checksum[remaining] ^= 0x80; // Padding
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(pad);
                }
            }

            // Compute authentication tag
            ComputeTag(encryptor, tag, offset, checksum, l_star, l_dollar, associatedData, blockScratch);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(l_star);
            SecureMemoryOperations.SecureClear(l_dollar);
            SecureMemoryOperations.SecureClear(offset);
            SecureMemoryOperations.SecureClear(checksum);
            SecureMemoryOperations.SecureClear(l_i);
            SecureMemoryOperations.SecureClear(tempBlock);
            SecureMemoryOperations.SecureClear(offsetXor);
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, SingleBlockCipher.AesScratchSize));
            ArrayPool<byte>.Shared.Return(blockScratch);
            ReturnExactKeyBuffer(keyBuffer, rentedFromPool);
        }
    }

    /// <summary>
    /// Core decryption implementation from detached ciphertext and tag spans.
    /// </summary>
    private static bool DecryptUnvalidated(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> receivedTag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var plaintextLength = ciphertext.Length;
        var fullBlocks = plaintextLength / BlockSize;

        var keyBuffer = RentExactKeyBuffer(key, out var rentedFromPool);
        var encryptScratch = ArrayPool<byte>.Shared.Rent(SingleBlockCipher.AesScratchSize);
        var decryptScratch = fullBlocks > 0 ? ArrayPool<byte>.Shared.Rent(SingleBlockCipher.AesScratchSize) : null;

        // Generate OCB state
        Span<byte> l_star = stackalloc byte[BlockSize];
        Span<byte> l_dollar = stackalloc byte[BlockSize];
        Span<byte> offset = stackalloc byte[BlockSize];
        Span<byte> checksum = stackalloc byte[BlockSize];
        Span<byte> l_i = stackalloc byte[BlockSize];
        Span<byte> tempBlock = stackalloc byte[BlockSize];
        Span<byte> offsetXor = stackalloc byte[BlockSize];
        Span<byte> expectedTag = stackalloc byte[TagSize];
        // RFC 7253 Checksum_0 is the all-zero block, not uninitialized stack data.
        checksum.Clear();

        var succeeded = false;
        try
        {
            using var aes = SingleBlockCipher.CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(keyBuffer, SingleBlockCipher.ZeroIv16);
            Array.Clear(encryptScratch, 0, SingleBlockCipher.AesScratchSize);

            // Initialize L_* = ENCIPHER(K, zeros(128))
            Span<byte> zeros = stackalloc byte[BlockSize];
            zeros.Clear();
            EncryptBlock(encryptor, l_star, zeros, encryptScratch);

            // Compute L_$ = double(L_*)
            Double(l_dollar, l_star);

            // Initialize offset from nonce
            InitializeOffset(encryptor, offset, nonce, encryptScratch);

            // Process full ciphertext blocks (only instantiate decryptor when needed)
            if (fullBlocks > 0)
            {
                using var decryptor = aes.CreateDecryptor(keyBuffer, SingleBlockCipher.ZeroIv16);
                Array.Clear(decryptScratch!, 0, SingleBlockCipher.AesScratchSize);

                for (var i = 0; i < fullBlocks; i++)
                {
                    var ciphertextBlock = ciphertext.Slice(i * BlockSize, BlockSize);
                    var plaintextBlock = plaintext.Slice(i * BlockSize, BlockSize);

                    // Offset = Offset xor L_i
                    GetL(l_i, l_dollar, i + 1);
                    XorBlock(offset, offset, l_i);

                    // P_i = Offset xor DECIPHER(K, C_i xor Offset)
                    XorBlock(tempBlock, ciphertextBlock, offset);
                    DecryptBlock(decryptor, offsetXor, tempBlock, decryptScratch!);
                    XorBlock(plaintextBlock, offsetXor, offset);

                    // Checksum = Checksum xor Plaintext_i
                    XorBlock(checksum, checksum, plaintextBlock);
                }
            }

            // Process final partial block if any
            var remaining = plaintextLength - (fullBlocks * BlockSize);
            if (remaining > 0)
            {
                var ciphertextFinal = ciphertext.Slice(fullBlocks * BlockSize, remaining);
                var plaintextFinal = plaintext.Slice(fullBlocks * BlockSize, remaining);

                // Offset = Offset xor L_*
                XorBlock(offset, offset, l_star);

                // Pad = ENCIPHER(K, Offset)
                Span<byte> pad = stackalloc byte[BlockSize];
                try
                {
                    EncryptBlock(encryptor, pad, offset, encryptScratch);

                    // P_* = C_* xor Pad[1..bitlen(C_*)]
                    for (var i = 0; i < remaining; i++)
                    {
                        var plainByte = (byte)(ciphertextFinal[i] ^ pad[i]);
                        plaintextFinal[i] = plainByte;
                        checksum[i] ^= plainByte;
                    }
                    checksum[remaining] ^= 0x80; // Padding
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(pad);
                }
            }

            // Verify authentication tag
            ComputeTag(encryptor, expectedTag, offset, checksum, l_star, l_dollar, associatedData, encryptScratch);

            succeeded = SecureMemoryOperations.ConstantTimeEquals(expectedTag, receivedTag);
            return succeeded;
        }
        finally
        {
            if (!succeeded)
            {
                // Clear plaintext on authentication failure or exceptional exit
                SecureMemoryOperations.SecureClear(plaintext);
            }

            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(l_star);
            SecureMemoryOperations.SecureClear(l_dollar);
            SecureMemoryOperations.SecureClear(offset);
            SecureMemoryOperations.SecureClear(checksum);
            SecureMemoryOperations.SecureClear(l_i);
            SecureMemoryOperations.SecureClear(tempBlock);
            SecureMemoryOperations.SecureClear(offsetXor);
            SecureMemoryOperations.SecureClear(encryptScratch.AsSpan(0, SingleBlockCipher.AesScratchSize));
            ArrayPool<byte>.Shared.Return(encryptScratch);
            if (decryptScratch is not null)
            {
                SecureMemoryOperations.SecureClear(decryptScratch.AsSpan(0, SingleBlockCipher.AesScratchSize));
                ArrayPool<byte>.Shared.Return(decryptScratch);
            }
            ReturnExactKeyBuffer(keyBuffer, rentedFromPool);
        }
    }

    /// <summary>
    /// Initializes the offset from nonce per RFC 7253
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void InitializeOffset(ICryptoTransform encryptor, Span<byte> offset, ReadOnlySpan<byte> nonce, byte[] blockScratch)
    {
        // Nonce = num2str(TAGLEN mod 128, 7) || zeros(120 - bitlen(N)) || 1 || N
        Span<byte> nonceBlock = stackalloc byte[BlockSize];
        Span<byte> ktop = stackalloc byte[BlockSize];
        Span<byte> stretch = stackalloc byte[24];
        nonceBlock.Clear();

        try
        {
            // First byte: TAGLEN mod 128 (in bits) = 128 mod 128 = 0, shifted
            var tagBits = (TagSize * 8) % 128;
            nonceBlock[0] = (byte)((tagBits << 1) | 0); // High bit reserved

            // Last bytes: nonce
            var nonceStart = BlockSize - nonce.Length;
            nonceBlock[nonceStart - 1] |= 0x01; // Set separator bit
            nonce.CopyTo(nonceBlock[nonceStart..]);

            // bottom = str2num(Nonce) mod 64
            var bottom = nonceBlock[BlockSize - 1] & 0x3F;

            // Nonce with bottom bits cleared
            nonceBlock[BlockSize - 1] &= 0xC0;

            // Ktop = ENCIPHER(K, Nonce with bottom bits cleared)
            EncryptBlock(encryptor, ktop, nonceBlock, blockScratch);

            // Stretch = Ktop || (Ktop[1..64] xor Ktop[9..72])
            ktop.CopyTo(stretch[..BlockSize]);
            for (var i = 0; i < 8; i++)
            {
                stretch[BlockSize + i] = (byte)(ktop[i] ^ ktop[i + 1]);
            }

            // Offset = Stretch[1 + bottom .. 128 + bottom]
            var bitOffset = bottom;
            var byteOffset = bitOffset / 8;
            var bitShift = bitOffset % 8;

            for (var i = 0; i < BlockSize; i++)
            {
                offset[i] = (byte)((stretch[byteOffset + i] << bitShift) | (stretch[byteOffset + i + 1] >> (8 - bitShift)));
            }

            // RFC 7253 Offset_0 is exactly the selected Stretch bits; L_$ is
            // applied only when computing the authentication tag, not here.
        }
        finally
        {
            SecureMemoryOperations.SecureClear(nonceBlock);
            SecureMemoryOperations.SecureClear(ktop);
            SecureMemoryOperations.SecureClear(stretch);
        }
    }

    /// <summary>
    /// Computes the authentication tag per RFC 7253
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ComputeTag(ICryptoTransform encryptor, Span<byte> tag, ReadOnlySpan<byte> offset,
        ReadOnlySpan<byte> checksum, ReadOnlySpan<byte> l_star, ReadOnlySpan<byte> l_dollar, ReadOnlySpan<byte> associatedData, byte[] blockScratch)
    {
        Span<byte> auth = stackalloc byte[BlockSize];
        Span<byte> temp = stackalloc byte[BlockSize];
        try
        {
            // Process associated data
            ProcessAssociatedData(encryptor, auth, associatedData, l_star, l_dollar, blockScratch);

            // Tag = ENCIPHER(K, Checksum xor Offset xor L_$) xor Auth
            XorBlock(temp, checksum, offset);
            XorBlock(temp, temp, l_dollar);

            EncryptBlock(encryptor, tag, temp, blockScratch);
            XorBlock(tag, tag, auth);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(auth);
            SecureMemoryOperations.SecureClear(temp);
        }
    }

    /// <summary>
    /// Process associated data for authentication
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ProcessAssociatedData(ICryptoTransform encryptor, Span<byte> auth, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> l_star, ReadOnlySpan<byte> l_dollar, byte[] blockScratch)
    {
        if (associatedData.IsEmpty)
        {
            auth.Clear();
            return;
        }

        Span<byte> offset = stackalloc byte[BlockSize];
        Span<byte> sum = stackalloc byte[BlockSize];
        Span<byte> tempBlock = stackalloc byte[BlockSize];
        Span<byte> l_i = stackalloc byte[BlockSize];
        Span<byte> encrypted = stackalloc byte[BlockSize];
        // RFC 7253 HASH: Offset_0 = Sum_0 = zeros(128).
        offset.Clear();
        sum.Clear();

        try
        {
            var fullBlocks = associatedData.Length / BlockSize;

            for (var i = 0; i < fullBlocks; i++)
            {
                var adBlock = associatedData.Slice(i * BlockSize, BlockSize);

                // Offset = Offset xor L_i
                GetL(l_i, l_dollar, i + 1);
                XorBlock(offset, offset, l_i);

                // Sum = Sum xor ENCIPHER(K, A_i xor Offset)
                XorBlock(tempBlock, adBlock, offset);
                EncryptBlock(encryptor, encrypted, tempBlock, blockScratch);
                XorBlock(sum, sum, encrypted);
            }

            // Process final partial block if any
            var remaining = associatedData.Length - (fullBlocks * BlockSize);
            if (remaining > 0)
            {
                var adFinal = associatedData.Slice(fullBlocks * BlockSize, remaining);

                // Offset = Offset xor L_*
                XorBlock(offset, offset, l_star);

                // CipherInput = (A_* || 1 || zeros(127 - bitlen(A_*))) xor Offset
                tempBlock.Clear();
                adFinal.CopyTo(tempBlock);
                tempBlock[remaining] = 0x80; // Padding
                XorBlock(tempBlock, tempBlock, offset);

                EncryptBlock(encryptor, encrypted, tempBlock, blockScratch);
                XorBlock(sum, sum, encrypted);
            }

            sum.CopyTo(auth);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(offset);
            SecureMemoryOperations.SecureClear(sum);
            SecureMemoryOperations.SecureClear(tempBlock);
            SecureMemoryOperations.SecureClear(l_i);
            SecureMemoryOperations.SecureClear(encrypted);
        }
    }

    /// <summary>
    /// Gets L_i value per RFC 7253
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GetL(Span<byte> l_i, ReadOnlySpan<byte> l_dollar, int i)
    {
        // ntz(i) = number of trailing zeros in binary representation of i
        var ntz = 0;
        var temp = i;
        while ((temp & 1) == 0)
        {
            ntz++;
            temp >>= 1;
        }

        // RFC 7253: L_0 = double(L_$), then L_ntz(i) = double^ntz(i)(L_0).
        // Using L_* here produces a mutually compatible but non-RFC wire format.
        Double(l_i, l_dollar);

        for (var j = 0; j < ntz; j++)
        {
            Double(l_i, l_i);
        }
    }

    /// <summary>
    /// Doubles a block in GF(2^128) per RFC 7253 in constant time.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Double(Span<byte> output, ReadOnlySpan<byte> input)
    {
        var msb = (byte)(input[0] >> 7);
        var carry = 0;
        for (var i = BlockSize - 1; i >= 0; i--)
        {
            var newCarry = (input[i] & 0x80) >> 7;
            output[i] = (byte)((input[i] << 1) | carry);
            carry = newCarry;
        }

        // Constant-time XOR with 0x87 (reduction polynomial for GF(2^128)) when original MSB was 1
        output[BlockSize - 1] ^= (byte)(0x87 & (0 - msb));
    }

    /// <summary>
    /// XORs two blocks
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBlock(Span<byte> output, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        for (var i = 0; i < BlockSize; i++)
        {
            output[i] = (byte)(a[i] ^ b[i]);
        }
    }

    /// <summary>
    /// Encrypts a single 16-byte block using the stateful single-block CBC cipher helper.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptBlock(ICryptoTransform encryptor, Span<byte> output, ReadOnlySpan<byte> input, byte[] blockScratch)
    {
        SingleBlockCipher.EncryptSingleBlock16(encryptor, input, output, blockScratch);
    }

    /// <summary>
    /// Decrypts a single 16-byte block using the stateful single-block CBC cipher helper.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void DecryptBlock(ICryptoTransform decryptor, Span<byte> output, ReadOnlySpan<byte> input, byte[] blockScratch)
    {
        SingleBlockCipher.DecryptSingleBlock16(decryptor, input, output, blockScratch);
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

    /// <summary>
    /// Validates key and nonce parameters.
    /// </summary>
    private static void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (!AesConstants.IsValidKeySize(key.Length))
        {
            throw new ArgumentException($"Key must be 16, 24, or 32 bytes, but was {key.Length} bytes", nameof(key));
        }
        if (nonce.Length is < MinNonceSize or > MaxNonceSize)
        {
            throw new ArgumentException($"Nonce must be between {MinNonceSize} and {MaxNonceSize} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }
    }
}
