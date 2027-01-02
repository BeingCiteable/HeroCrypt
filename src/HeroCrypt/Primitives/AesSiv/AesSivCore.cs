using System.Buffers;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesSiv;

/// <summary>
/// Result of an AES-SIV encryption operation.
/// </summary>
public readonly struct AesSivEncryptionResult
{
    /// <summary>The encrypted ciphertext including the 16-byte SIV (synthetic IV) at the beginning.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the SIV (Synthetic IV) in bytes.</summary>
    public readonly int SivSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding SIV).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - SivSize;
}

/// <summary>
/// AES-SIV (Synthetic IV) implementation.
/// RFC 5297 compliant nonce-misuse resistant AEAD.
/// Provides deterministic authenticated encryption.
/// </summary>
internal sealed class AesSivCore
{
    internal const int BlockSize = AesConstants.BlockSize;
    internal const int SivSize = 16;
    internal const int DefaultNonceSize = 16;

    // Exact 24-byte thread-local buffer for AES-192 subkeys (ArrayPool rounds 24 up to 32); always zeroized in finally.
    [ThreadStatic]
    private static byte[]? threadAes192KeyBuffer;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a AesSivCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; resolves the current policy at operation time when omitted.</param>
    public AesSivCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-SIV (RFC 5297) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext excluding SIV (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte Synthetic IV (SIV), acting as the authentication tag and CTR IV.</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">Doubled AES-SIV key (32, 48, or 64 bytes for AES-SIV-128/192/256).</param>
    /// <param name="nonce">Optional nonce of any length (authenticated in S2V after <paramref name="associatedData"/>; omit or pass empty for deterministic RFC 5297 mode).</param>
    /// <param name="associatedData">Optional single additional authenticated data (AAD) component.</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if destination buffers are too small.</returns>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-SIV (RFC 5297) into a caller-provided buffer.
    /// On authentication failure, <paramref name="plaintext"/> is securely cleared and <see langword="false"/> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding the 16-byte SIV).</param>
    /// <param name="tag">The 16-byte Synthetic IV (SIV) produced during encryption.</param>
    /// <param name="key">Doubled AES-SIV key (32, 48, or 64 bytes for AES-SIV-128/192/256).</param>
    /// <param name="nonce">Optional nonce used during encryption (empty for deterministic RFC 5297 mode).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns><see langword="true"/> if authentication and decryption succeeded; <see langword="false"/> if destination is too small or authentication failed.</returns>
    public bool TryDecrypt(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Stateless AES-SIV encryption into caller-provided buffers.
    /// </summary>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-SIV");
        ValidateKeySize(key);
        effectivePolicy.ValidateKeySize("AES-SIV", key.Length * 4);

        if (ciphertext.Length < plaintext.Length || tag.Length < SivSize)
        {
            return false;
        }

        EncryptUnvalidated(ciphertext[..plaintext.Length], tag[..SivSize], plaintext, key, nonce, associatedData);
        return true;
    }

    /// <summary>
    /// Stateless AES-SIV decryption into a caller-provided buffer.
    /// </summary>
    internal static bool TryDecryptStatic(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-SIV");
        ValidateKeySize(key);
        effectivePolicy.ValidateKeySize("AES-SIV", key.Length * 4);

        if (plaintext.Length < ciphertext.Length)
        {
            return false;
        }

        var plaintextOut = plaintext[..ciphertext.Length];
        if (tag.Length != SivSize)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }

        return DecryptUnvalidated(plaintextOut, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-SIV.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES-SIV key (32, 48, or 64 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (can be empty for deterministic encryption). Default: auto-generated 16-byte random nonce.</param>
    /// <param name="associatedData">Additional authenticated data. Default: empty.</param>
    /// <param name="deterministicMode">When true, uses empty nonce for RFC 5297 deterministic mode. Default: false (auto-generates nonce).</param>
    /// <returns>Encryption result containing ciphertext, nonce, and metadata.</returns>
    public AesSivEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-SIV");
        ValidateKeySize(key);
        effectivePolicy.ValidateKeySize("AES-SIV", key.Length * 4);

        // Generate random nonce if not provided and not in deterministic mode
        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            if (deterministicMode)
            {
                // RFC 5297 deterministic mode: no nonce
                nonceArray = [];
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

        var ciphertext = new byte[SivSize + plaintext.Length];
        EncryptUnvalidated(
            ciphertext.AsSpan(SivSize, plaintext.Length),
            ciphertext.AsSpan(0, SivSize),
            plaintext,
            key,
            nonceArray,
            associatedData);

        return new AesSivEncryptionResult
        {
            Ciphertext = ciphertext,
            Nonce = nonceArray,
            SivSize = SivSize
        };
    }

    /// <summary>
    /// Decrypts ciphertext using AES-SIV.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext including SIV.</param>
    /// <param name="key">AES-SIV key (32, 48, or 64 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption. Use empty for deterministic mode.</param>
    /// <param name="associatedData">Additional authenticated data used during encryption. Default: empty.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-SIV");

        if (ciphertext.Length < SivSize)
        {
            throw new ArgumentException($"Ciphertext must be at least {SivSize} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        ValidateKeySize(key);
        effectivePolicy.ValidateKeySize("AES-SIV", key.Length * 4);

        var plaintextLength = ciphertext.Length - SivSize;
        var plaintext = new byte[plaintextLength];

        if (!DecryptUnvalidated(
            plaintext,
            ciphertext[SivSize..],
            ciphertext[..SivSize],
            key,
            nonce,
            associatedData))
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException("AES-SIV decryption failed: authentication tag mismatch.");
        }

        return plaintext;
    }

    /// <summary>
    /// Core encryption implementation into detached ciphertext and SIV (tag) spans.
    /// </summary>
    private static void EncryptUnvalidated(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            EncryptHardware(ciphertext, tag, plaintext, key, nonce, associatedData);
            return;
        }
#endif
        // Split key into K1 (MAC key) and K2 (CTR key)
        var keyLength = key.Length / 2;
        var k1 = key[..keyLength];
        var k2 = key.Slice(keyLength, keyLength);

        var keyBuffer = RentExactSubkeyBuffer(keyLength, out var rentedFromPool);
        var blockScratch = ArrayPool<byte>.Shared.Rent(SingleBlockCipher.AesScratchSize);
        Span<byte> siv = stackalloc byte[SivSize];

        try
        {
            using var aes = SingleBlockCipher.CreateSingleBlockAes();

            // Compute SIV = S2V(K1, AD, nonce, plaintext)
            k1.CopyTo(keyBuffer);
            S2V(siv, aes, keyBuffer, blockScratch, associatedData, plaintext, nonce);

            // Store SIV into tag destination
            siv.CopyTo(tag);

            // Encrypt plaintext using CTR mode with SIV as IV
            if (!plaintext.IsEmpty)
            {
                k2.CopyTo(keyBuffer);
                ApplyCtr(ciphertext, plaintext, aes, keyBuffer, blockScratch, siv);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(siv);
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, SingleBlockCipher.AesScratchSize));
            ArrayPool<byte>.Shared.Return(blockScratch);
            ReturnExactSubkeyBuffer(keyBuffer, rentedFromPool);
        }
    }

    /// <summary>
    /// Core decryption implementation from detached ciphertext and SIV (tag) spans.
    /// </summary>
    private static bool DecryptUnvalidated(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> receivedSiv,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            return DecryptHardware(plaintext, ciphertext, receivedSiv, key, nonce, associatedData);
        }
#endif
        // Split key into K1 (MAC key) and K2 (CTR key)
        var keyLength = key.Length / 2;
        var k1 = key[..keyLength];
        var k2 = key.Slice(keyLength, keyLength);

        var keyBuffer = RentExactSubkeyBuffer(keyLength, out var rentedFromPool);
        var blockScratch = ArrayPool<byte>.Shared.Rent(SingleBlockCipher.AesScratchSize);
        Span<byte> expectedSiv = stackalloc byte[SivSize];
        var succeeded = false;

        try
        {
            using var aes = SingleBlockCipher.CreateSingleBlockAes();

            // Decrypt ciphertext using CTR mode
            if (!ciphertext.IsEmpty)
            {
                k2.CopyTo(keyBuffer);
                ApplyCtr(plaintext, ciphertext, aes, keyBuffer, blockScratch, receivedSiv);
            }

            // Compute expected SIV = S2V(K1, AD, nonce, plaintext)
            k1.CopyTo(keyBuffer);
            S2V(expectedSiv, aes, keyBuffer, blockScratch, associatedData, plaintext, nonce);

            // Verify SIV in constant time
            succeeded = SecureMemoryOperations.ConstantTimeEquals(receivedSiv, expectedSiv);
            return succeeded;
        }
        finally
        {
            if (!succeeded)
            {
                // Clear plaintext on authentication failure or exceptional exit
                SecureMemoryOperations.SecureClear(plaintext);
            }

            SecureMemoryOperations.SecureClear(expectedSiv);
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, SingleBlockCipher.AesScratchSize));
            ArrayPool<byte>.Shared.Return(blockScratch);
            ReturnExactSubkeyBuffer(keyBuffer, rentedFromPool);
        }
    }

    /// <summary>
    /// S2V function (RFC 5297 Section 2.4).
    /// Creates synthetic IV from multiple input strings using AES-CMAC without copying plaintext.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void S2V(
        Span<byte> output,
        Aes aes,
        byte[] keyBuffer,
        byte[] blockScratch,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> nonce)
    {
        Span<byte> cmacK1 = stackalloc byte[BlockSize];
        Span<byte> cmacK2 = stackalloc byte[BlockSize];
        Span<byte> d = stackalloc byte[BlockSize];
        Span<byte> zero = stackalloc byte[BlockSize];
        Span<byte> cmac = stackalloc byte[BlockSize];
        Span<byte> t = stackalloc byte[BlockSize];
        zero.Clear();

        try
        {
            using var encryptor = aes.CreateEncryptor(keyBuffer, SingleBlockCipher.ZeroIv16);
            Array.Clear(blockScratch, 0, SingleBlockCipher.AesScratchSize);

            GenerateCmacSubkeys(cmacK1, cmacK2, encryptor, blockScratch);

            // D = AES-CMAC(K, <zero>)
            ComputeCmac(d, zero, cmacK1, cmacK2, encryptor, blockScratch);

            // Process associated data if present
            if (associatedData.Length > 0)
            {
                ComputeCmac(cmac, associatedData, cmacK1, cmacK2, encryptor, blockScratch);
                Dbl(d);
                XorBlock(d, cmac);
            }

            // Process nonce if present
            if (nonce.Length > 0)
            {
                ComputeCmac(cmac, nonce, cmacK1, cmacK2, encryptor, blockScratch);
                Dbl(d);
                XorBlock(d, cmac);
            }

            // Process plaintext (final input)
            if (plaintext.Length >= BlockSize)
            {
                // Stream T = plaintext xorend D directly through CMAC without allocating or copying plaintext.
                ComputeCmacXorEnd(output, plaintext, d, cmacK1, cmacK2, encryptor, blockScratch);
            }
            else
            {
                // T = dbl(D) XOR pad(plaintext)
                Dbl(d);

                // Pad plaintext: plaintext || 10000000...
                t.Clear();
                plaintext.CopyTo(t);
                if (plaintext.Length < BlockSize)
                {
                    t[plaintext.Length] = 0x80;
                }

                XorBlock(t, d);
                ComputeCmac(output, t, cmacK1, cmacK2, encryptor, blockScratch);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(cmacK1);
            SecureMemoryOperations.SecureClear(cmacK2);
            SecureMemoryOperations.SecureClear(cmac);
            SecureMemoryOperations.SecureClear(d);
            SecureMemoryOperations.SecureClear(t);
            SecureMemoryOperations.SecureClear(zero);
        }
    }

    /// <summary>
    /// Computes AES-CMAC over <c>plaintext xorend d</c> (for <c>plaintext.Length &gt;= 16</c>) in a single streaming pass.
    /// </summary>
    private static void ComputeCmacXorEnd(
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> d,
        ReadOnlySpan<byte> k1,
        ReadOnlySpan<byte> k2,
        ICryptoTransform encryptor,
        byte[] blockScratch)
    {
        Span<byte> mac = stackalloc byte[BlockSize];
        Span<byte> block = stackalloc byte[BlockSize];
        mac.Clear();

        try
        {
            var fullBlocks = plaintext.Length / BlockSize;
            var remainder = plaintext.Length - (fullBlocks * BlockSize);

            if (remainder == 0)
            {
                for (var i = 0; i < fullBlocks - 1; i++)
                {
                    XorBlock(mac, plaintext.Slice(i * BlockSize, BlockSize));
                    SingleBlockCipher.EncryptSingleBlock16(encryptor, mac, mac, blockScratch);
                }

                plaintext.Slice((fullBlocks - 1) * BlockSize, BlockSize).CopyTo(block);
                XorBlock(block, d);
                XorBlock(block, k1);
                XorBlock(mac, block);
                SingleBlockCipher.EncryptSingleBlock16(encryptor, mac, tag, blockScratch);
            }
            else
            {
                for (var i = 0; i < fullBlocks - 1; i++)
                {
                    XorBlock(mac, plaintext.Slice(i * BlockSize, BlockSize));
                    SingleBlockCipher.EncryptSingleBlock16(encryptor, mac, mac, blockScratch);
                }

                // Penultimate block overlaps the first (BlockSize - remainder) bytes of d
                var tailInPenultimate = BlockSize - remainder;
                plaintext.Slice((fullBlocks - 1) * BlockSize, BlockSize).CopyTo(block);
                for (var j = 0; j < tailInPenultimate; j++)
                {
                    block[remainder + j] ^= d[j];
                }
                XorBlock(mac, block);
                SingleBlockCipher.EncryptSingleBlock16(encryptor, mac, mac, blockScratch);

                // Final partial block overlaps the remaining bytes of d and receives 0x80 padding + K2
                block.Clear();
                plaintext.Slice(fullBlocks * BlockSize, remainder).CopyTo(block);
                for (var j = 0; j < remainder; j++)
                {
                    block[j] ^= d[tailInPenultimate + j];
                }
                block[remainder] = 0x80;
                XorBlock(block, k2);
                XorBlock(mac, block);
                SingleBlockCipher.EncryptSingleBlock16(encryptor, mac, tag, blockScratch);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(mac);
            SecureMemoryOperations.SecureClear(block);
        }
    }

    /// <summary>
    /// Generates CMAC subkeys K1 and K2 (RFC 4493 Section 2.3) using a reusable encryptor and scratch buffer.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GenerateCmacSubkeys(
        Span<byte> k1,
        Span<byte> k2,
        ICryptoTransform encryptor,
        byte[] blockScratch)
    {
        Span<byte> zeros = stackalloc byte[BlockSize];
        zeros.Clear();
        SingleBlockCipher.EncryptSingleBlock16(encryptor, zeros, k1, blockScratch);

        Dbl(k1);
        k1.CopyTo(k2);
        Dbl(k2);
    }

    /// <summary>
    /// Computes AES-CMAC (RFC 4493) using an already-initialized encryptor and subkeys.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ComputeCmac(
        Span<byte> tag,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> k1,
        ReadOnlySpan<byte> k2,
        ICryptoTransform encryptor,
        byte[] blockScratch)
    {
        var n = (data.Length + BlockSize - 1) / BlockSize;
        if (n == 0)
        {
            n = 1;
        }

        var lastBlockComplete = data.Length > 0 && data.Length % BlockSize == 0;

        Span<byte> mac = stackalloc byte[BlockSize];
        Span<byte> block = stackalloc byte[BlockSize];
        mac.Clear();

        try
        {
            for (var i = 0; i < n - 1; i++)
            {
                XorBlock(mac, data.Slice(i * BlockSize, BlockSize));
                SingleBlockCipher.EncryptSingleBlock16(encryptor, mac, mac, blockScratch);
            }

            block.Clear();
            var lastBlockStart = (n - 1) * BlockSize;
            var lastBlockLength = data.Length - lastBlockStart;
            if (lastBlockLength > 0)
            {
                data.Slice(lastBlockStart, lastBlockLength).CopyTo(block);
            }

            if (lastBlockComplete)
            {
                XorBlock(block, k1);
            }
            else
            {
                if (lastBlockLength < BlockSize)
                {
                    block[lastBlockLength] = 0x80;
                }
                XorBlock(block, k2);
            }

            XorBlock(mac, block);
            SingleBlockCipher.EncryptSingleBlock16(encryptor, mac, tag, blockScratch);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(mac);
            SecureMemoryOperations.SecureClear(block);
        }
    }

    /// <summary>
    /// Encrypts or decrypts payload using AES-CTR mode with RFC 5297 SIV counter masking.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ApplyCtr(
        Span<byte> destination,
        ReadOnlySpan<byte> source,
        Aes aes,
        byte[] keyBuffer,
        byte[] blockScratch,
        ReadOnlySpan<byte> iv)
    {
        Span<byte> counter = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];

        try
        {
            using var encryptor = aes.CreateEncryptor(keyBuffer, SingleBlockCipher.ZeroIv16);
            Array.Clear(blockScratch, 0, SingleBlockCipher.AesScratchSize);

            // Clear bit 63 and bit 31 of IV for CTR mode (RFC 5297 Section 2.6)
            iv.CopyTo(counter);
            counter[8] &= 0x7F;  // Clear bit 63
            counter[12] &= 0x7F; // Clear bit 31

            var remaining = source;
            var outputOffset = 0;

            while (remaining.Length > 0)
            {
                // Generate keystream block
                SingleBlockCipher.EncryptSingleBlock16(encryptor, counter, keystream, blockScratch);

                // XOR with source
                var blockSize = Math.Min(BlockSize, remaining.Length);
                for (var i = 0; i < blockSize; i++)
                {
                    destination[outputOffset + i] = (byte)(remaining[i] ^ keystream[i]);
                }

                // Increment counter (big-endian)
                IncrementCounter(counter);

                remaining = remaining[blockSize..];
                outputOffset += blockSize;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(counter);
            SecureMemoryOperations.SecureClear(keystream);
        }
    }

    /// <summary>
    /// Doubles a value in GF(2^128) (dbl operation from RFC 5297) in constant time.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Dbl(Span<byte> value)
    {
        var msb = (byte)(value[0] >> 7);
        byte overflow = 0;

        for (var i = BlockSize - 1; i >= 0; i--)
        {
            var newOverflow = (byte)((value[i] & 0x80) >> 7);
            value[i] = (byte)((value[i] << 1) | overflow);
            overflow = newOverflow;
        }

        // Constant-time XOR with R_128 (0x87) when original MSB was 1
        value[BlockSize - 1] ^= (byte)(0x87 & (0 - msb));
    }

    /// <summary>
    /// XORs two blocks
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBlock(Span<byte> a, ReadOnlySpan<byte> b)
    {
        for (var i = 0; i < BlockSize; i++)
        {
            a[i] ^= b[i];
        }
    }

    /// <summary>
    /// Increments counter in big-endian format
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void IncrementCounter(Span<byte> counter)
    {
        for (var i = BlockSize - 1; i >= 0; i--)
        {
            if (++counter[i] != 0)
            {
                break;
            }
        }
    }

    private static byte[] RentExactSubkeyBuffer(int subkeyLength, out bool rentedFromPool)
    {
        if (subkeyLength == AesConstants.Aes192KeySize)
        {
            rentedFromPool = false;
            return threadAes192KeyBuffer ??= new byte[AesConstants.Aes192KeySize];
        }

        var rented = ArrayPool<byte>.Shared.Rent(subkeyLength);
        if (rented.Length == subkeyLength)
        {
            rentedFromPool = true;
            return rented;
        }

        ArrayPool<byte>.Shared.Return(rented);
        rentedFromPool = false;
        return new byte[subkeyLength];
    }

    private static void ReturnExactSubkeyBuffer(byte[] keyBuffer, bool rentedFromPool)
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
        ReadOnlySpan<byte> associatedData)
    {
        var keyLength = key.Length / 2;
        var k1Aes = new HardwareAes(key[..keyLength]);
        Vector128<byte> sivVec;
        try
        {
            sivVec = S2VHardware(ref k1Aes, associatedData, plaintext, nonce);
        }
        finally
        {
            k1Aes.Dispose();
        }
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(tag), sivVec);

        if (!plaintext.IsEmpty)
        {
            var k2Aes = new HardwareAes(key.Slice(keyLength, keyLength));
            try
            {
                ApplyCtrHardware(ref k2Aes, ciphertext, plaintext, sivVec);
            }
            finally
            {
                k2Aes.Dispose();
            }
        }
    }

    private static bool DecryptHardware(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> receivedSiv,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var keyLength = key.Length / 2;
        var succeeded = false;
        Span<byte> expectedSiv = stackalloc byte[SivSize];
        try
        {
            if (!ciphertext.IsEmpty)
            {
                var k2Aes = new HardwareAes(key.Slice(keyLength, keyLength));
                try
                {
                    var sivVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(receivedSiv));
                    ApplyCtrHardware(ref k2Aes, plaintext, ciphertext, sivVec);
                }
                finally
                {
                    k2Aes.Dispose();
                }
            }

            var k1Aes = new HardwareAes(key[..keyLength]);
            Vector128<byte> computed;
            try
            {
                computed = S2VHardware(ref k1Aes, associatedData, plaintext, nonce);
            }
            finally
            {
                k1Aes.Dispose();
            }
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(expectedSiv), computed);

            succeeded = SecureMemoryOperations.ConstantTimeEquals(receivedSiv, expectedSiv);
            return succeeded;
        }
        finally
        {
            if (!succeeded)
            {
                SecureMemoryOperations.SecureClear(plaintext);
            }

            SecureMemoryOperations.SecureClear(expectedSiv);
        }
    }

    private static Vector128<byte> S2VHardware(
        ref HardwareAes aes,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> nonce)
    {
        var lVec = aes.EncryptBlock(Vector128<byte>.Zero);
        var cmacK1 = DoubleVec(lVec);
        var cmacK2 = DoubleVec(cmacK1);

        var d = ComputeCmacHardware(ref aes, [], cmacK1, cmacK2, zeroBlock: true);

        if (associatedData.Length > 0)
        {
            d = DoubleVec(d) ^ ComputeCmacHardware(ref aes, associatedData, cmacK1, cmacK2, zeroBlock: false);
        }

        if (nonce.Length > 0)
        {
            d = DoubleVec(d) ^ ComputeCmacHardware(ref aes, nonce, cmacK1, cmacK2, zeroBlock: false);
        }

        if (plaintext.Length >= BlockSize)
        {
            return ComputeCmacXorEndHardware(ref aes, plaintext, d, cmacK1, cmacK2);
        }

        Span<byte> t = stackalloc byte[BlockSize];
        t.Clear();
        plaintext.CopyTo(t);
        t[plaintext.Length] = 0x80;
        var tVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(t)) ^ DoubleVec(d);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(t), tVec);
        var result = ComputeCmacHardware(ref aes, t, cmacK1, cmacK2, zeroBlock: false);
        SecureMemoryOperations.SecureClear(t);
        return result;
    }

    private static Vector128<byte> ComputeCmacHardware(
        ref HardwareAes aes,
        scoped ReadOnlySpan<byte> data,
        Vector128<byte> k1Vec,
        Vector128<byte> k2Vec,
        bool zeroBlock)
    {
        if (zeroBlock)
        {
            return aes.EncryptBlock(k1Vec);
        }

        var n = (data.Length + BlockSize - 1) / BlockSize;
        if (n == 0)
        {
            n = 1;
        }

        var lastBlockComplete = data.Length > 0 && data.Length % BlockSize == 0;
        var mac = Vector128<byte>.Zero;
        ref var dataRef = ref MemoryMarshal.GetReference(data);

        for (var i = 0; i < n - 1; i++)
        {
            mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dataRef, i * BlockSize)));
        }

        var lastStart = (n - 1) * BlockSize;
        var lastLen = data.Length - lastStart;
        if (lastBlockComplete)
        {
            var lastVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dataRef, lastStart));
            return aes.EncryptBlock(mac ^ lastVec ^ k1Vec);
        }

        Span<byte> lastBlock = stackalloc byte[BlockSize];
        lastBlock.Clear();
        if (lastLen > 0)
        {
            data.Slice(lastStart, lastLen).CopyTo(lastBlock);
        }

        if (lastLen < BlockSize)
        {
            lastBlock[lastLen] = 0x80;
        }

        var tailVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(lastBlock));
        SecureMemoryOperations.SecureClear(lastBlock);
        return aes.EncryptBlock(mac ^ tailVec ^ k2Vec);
    }

    private static Vector128<byte> ComputeCmacXorEndHardware(
        ref HardwareAes aes,
        ReadOnlySpan<byte> plaintext,
        Vector128<byte> dVec,
        Vector128<byte> k1Vec,
        Vector128<byte> k2Vec)
    {
        var mac = Vector128<byte>.Zero;
        var fullBlocks = plaintext.Length / BlockSize;
        var remainder = plaintext.Length - (fullBlocks * BlockSize);
        ref var ptRef = ref MemoryMarshal.GetReference(plaintext);

        for (var i = 0; i < fullBlocks - 1; i++)
        {
            mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref ptRef, i * BlockSize)));
        }

        if (remainder == 0)
        {
            var last = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref ptRef, (fullBlocks - 1) * BlockSize));
            return aes.EncryptBlock(mac ^ last ^ dVec ^ k1Vec);
        }

        Span<byte> dBytes = stackalloc byte[BlockSize];
        Span<byte> block = stackalloc byte[BlockSize];
        try
        {
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(dBytes), dVec);
            var tailInPenultimate = BlockSize - remainder;
            plaintext.Slice((fullBlocks - 1) * BlockSize, BlockSize).CopyTo(block);
            for (var j = 0; j < tailInPenultimate; j++)
            {
                block[remainder + j] ^= dBytes[j];
            }

            mac = aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(block)));

            block.Clear();
            plaintext.Slice(fullBlocks * BlockSize, remainder).CopyTo(block);
            for (var j = 0; j < remainder; j++)
            {
                block[j] ^= dBytes[tailInPenultimate + j];
            }
            block[remainder] = 0x80;
            return aes.EncryptBlock(mac ^ Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(block)) ^ k2Vec);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(dBytes);
            SecureMemoryOperations.SecureClear(block);
        }
    }

    private static void ApplyCtrHardware(
        ref HardwareAes aes,
        Span<byte> destination,
        ReadOnlySpan<byte> source,
        Vector128<byte> ivVec)
    {
        // RFC 5297 Section 2.6: clear bit 63 (byte 8) and bit 31 (byte 12)
        var counterVec = ivVec
            .WithElement(8, (byte)(ivVec.GetElement(8) & 0x7F))
            .WithElement(12, (byte)(ivVec.GetElement(12) & 0x7F));

        var counterHi = counterVec.AsUInt64().GetElement(0);
        var counterLo = BinaryPrimitives.ReverseEndianness(counterVec.AsUInt64().GetElement(1));
        var offset = 0;
        ref var srcRef = ref MemoryMarshal.GetReference(source);
        ref var dstRef = ref MemoryMarshal.GetReference(destination);

        while (offset + (BlockSize * 4) <= source.Length)
        {
            var b0 = Vector128.Create(counterHi, BinaryPrimitives.ReverseEndianness(counterLo)).AsByte();
            var b1 = Vector128.Create(counterHi, BinaryPrimitives.ReverseEndianness(unchecked(counterLo + 1UL))).AsByte();
            var b2 = Vector128.Create(counterHi, BinaryPrimitives.ReverseEndianness(unchecked(counterLo + 2UL))).AsByte();
            var b3 = Vector128.Create(counterHi, BinaryPrimitives.ReverseEndianness(unchecked(counterLo + 3UL))).AsByte();
            var prevLo = counterLo;
            counterLo = unchecked(counterLo + 4UL);
            if (counterLo < prevLo)
            {
                b1 = IncrementCounterVecSlow(b0, 1);
                b2 = IncrementCounterVecSlow(b0, 2);
                b3 = IncrementCounterVecSlow(b0, 3);
                counterHi = b3.AsUInt64().GetElement(0);
                counterLo = unchecked(BinaryPrimitives.ReverseEndianness(b3.AsUInt64().GetElement(1)) + 1UL);
                if (counterLo == 0)
                {
                    counterHi = BinaryPrimitives.ReverseEndianness(unchecked(BinaryPrimitives.ReverseEndianness(counterHi) + 1UL));
                }
            }

            aes.EncryptBlocks4(ref b0, ref b1, ref b2, ref b3);

            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ b0);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 16), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 16)) ^ b1);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 32), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 32)) ^ b2);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 48), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 48)) ^ b3);
            offset += BlockSize * 4;
        }

        while (offset + BlockSize <= source.Length)
        {
            var ks = aes.EncryptBlock(Vector128.Create(counterHi, BinaryPrimitives.ReverseEndianness(counterLo)).AsByte());
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ ks);
            offset += BlockSize;
            counterLo = unchecked(counterLo + 1UL);
            if (counterLo == 0)
            {
                counterHi = BinaryPrimitives.ReverseEndianness(unchecked(BinaryPrimitives.ReverseEndianness(counterHi) + 1UL));
            }
        }

        var rem = source.Length - offset;
        if (rem > 0)
        {
            Span<byte> ksBytes = stackalloc byte[BlockSize];
            var ks = aes.EncryptBlock(Vector128.Create(counterHi, BinaryPrimitives.ReverseEndianness(counterLo)).AsByte());
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(ksBytes), ks);
            for (var i = 0; i < rem; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ ksBytes[i]);
            }

            SecureMemoryOperations.SecureClear(ksBytes);
        }
    }

    private static Vector128<byte> IncrementCounterVecSlow(Vector128<byte> start, int delta)
    {
        Span<byte> buf = stackalloc byte[BlockSize];
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(buf), start);
        for (var i = 0; i < delta; i++)
        {
            IncrementCounter(buf);
        }

        return Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(buf));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> DoubleVec(Vector128<byte> input)
    {
        var msb = (uint)(input.GetElement(0) >> 7);
        var hi = BinaryPrimitives.ReverseEndianness(input.AsUInt64().GetElement(0));
        var lo = BinaryPrimitives.ReverseEndianness(input.AsUInt64().GetElement(1));
        var hiOut = (hi << 1) | (lo >> 63);
        var loOut = (lo << 1) ^ (0x87UL & (0UL - msb));
        return Vector128.Create(
            BinaryPrimitives.ReverseEndianness(hiOut),
            BinaryPrimitives.ReverseEndianness(loOut)).AsByte();
    }
#endif

    /// <summary>
    /// Validates AES-SIV key size.
    /// </summary>
    private static void ValidateKeySize(ReadOnlySpan<byte> key)
    {
        if (AesConstants.IsValidSivKeySize(key.Length))
            return;

        throw new ArgumentException($"Key must be 32, 48, or 64 bytes (AES-SIV-128/192/256), but was {key.Length} bytes", nameof(key));
    }
}
