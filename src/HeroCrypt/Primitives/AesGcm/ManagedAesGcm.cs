#if NETSTANDARD
using System.Buffers;
#endif
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesGcm;

/// <summary>
/// Pure-managed, constant-time NIST SP 800-38D AES-GCM implementation for platforms
/// without BCL <c>System.Security.Cryptography.AesGcm</c> (such as .NET Standard 2.0/2.1).
/// </summary>
/// <remarks>
/// <para>
/// Implements GHASH over GF(2^128) using constant-time bitwise carryless multiplication
/// with zero secret-dependent table lookups or branches, and 32-bit big-endian GCTR counter
/// mode using single-block zero-IV CBC encryption (never ECB mode).
/// </para>
/// <para>
/// On decryption, the authentication tag is recomputed over the AAD and ciphertext and
/// verified in constant time via <see cref="SecureMemoryOperations.ConstantTimeEquals(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
/// before any plaintext bytes are computed or written.
/// </para>
/// </remarks>
internal static class ManagedAesGcm
{
    internal const int BlockSize = 16;
    internal const int StandardNonceSize = 12;
    internal const int MinTagSize = 12;
    internal const int MaxTagSize = 16;

    // Reduction polynomial for GF(2^128): x^128 + x^7 + x^2 + x + 1
    // Reflected representation R = 11100001 || 0^120 => high 64-bit word = 0xE100_0000_0000_0000.
    private const ulong GHashReduceHi = 0xE100_0000_0000_0000UL;

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> and computes an authentication tag per NIST SP 800-38D Section 7.1.
    /// </summary>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Non-empty initialization vector (12 bytes recommended; arbitrary non-empty lengths supported per SP 800-38D Section 5.2.1.1).</param>
    /// <param name="plaintext">Input plaintext bytes.</param>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be exactly <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for authentication tag (12 to 16 bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    public static void Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKeyAndNonce(key, nonce);
        ValidateTagLength(tag.Length);

        if (ciphertext.Length != plaintext.Length)
        {
            throw new ArgumentException(
                $"Ciphertext buffer length ({ciphertext.Length}) must equal plaintext length ({plaintext.Length}).",
                nameof(ciphertext));
        }

        var keyArray = key.ToArray();
        Span<byte> hBlock = stackalloc byte[BlockSize];
        Span<byte> j0 = stackalloc byte[BlockSize];
        Span<byte> tagMask = stackalloc byte[BlockSize];
        Span<byte> counterBlock = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];
        Span<byte> ghashBlock = stackalloc byte[BlockSize];
#if NETSTANDARD
        var workBuffer = ArrayPool<byte>.Shared.Rent(BlockSize);
        var prevCiphertext = ArrayPool<byte>.Shared.Rent(BlockSize);
#endif

        try
        {
#if NETSTANDARD
            Array.Clear(prevCiphertext, 0, BlockSize);
            using var aes = CreateSingleBlockAes(keyArray);
            using var encryptor = aes.CreateEncryptor();

            // H = CIPH_K(0^128)
            hBlock.Clear();
            EncryptBlock(encryptor, hBlock, hBlock, workBuffer, prevCiphertext);
#else
            using var aes = CreateAes(keyArray);

            // H = CIPH_K(0^128)
            hBlock.Clear();
            EncryptBlock(aes, hBlock, hBlock);
#endif

            var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
            var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));

            // J0 = IV || 0^31 || 1 (if len(IV) == 96) else GHASH_H(IV || 0^(s+64) || [len(IV)]_64)
            ComputeJ0(nonce, hHi, hLo, j0);

            // S0 = CIPH_K(J0)
#if NETSTANDARD
            EncryptBlock(encryptor, j0, tagMask, workBuffer, prevCiphertext);
#else
            EncryptBlock(aes, j0, tagMask);
#endif

            // C = GCTR_K(inc_32(J0), P)
            if (!plaintext.IsEmpty)
            {
                j0.CopyTo(counterBlock);
                IncrementCounter32(counterBlock);
#if NETSTANDARD
                ApplyGctr(encryptor, plaintext, ciphertext, counterBlock, keystream, workBuffer, prevCiphertext);
#else
                ApplyGctr(aes, plaintext, ciphertext, counterBlock, keystream);
#endif
            }

            // S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
            ComputeGHash(hHi, hLo, associatedData, ciphertext, ghashBlock);

            // T = MSB_t(S XOR CIPH_K(J0))
            for (var i = 0; i < tag.Length; i++)
            {
                tag[i] = (byte)(ghashBlock[i] ^ tagMask[i]);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            SecureMemoryOperations.SecureClear(hBlock);
            SecureMemoryOperations.SecureClear(j0);
            SecureMemoryOperations.SecureClear(tagMask);
            SecureMemoryOperations.SecureClear(counterBlock);
            SecureMemoryOperations.SecureClear(keystream);
            SecureMemoryOperations.SecureClear(ghashBlock);
#if NETSTANDARD
            SecureMemoryOperations.SecureClear(workBuffer.AsSpan(0, BlockSize));
            SecureMemoryOperations.SecureClear(prevCiphertext.AsSpan(0, BlockSize));
            ArrayPool<byte>.Shared.Return(workBuffer);
            ArrayPool<byte>.Shared.Return(prevCiphertext);
#endif
        }
    }

    /// <summary>
    /// Authenticates and decrypts <paramref name="ciphertext"/> per NIST SP 800-38D Section 7.2.
    /// Verifies the authentication tag in constant time before writing any plaintext bytes.
    /// On authentication failure, <paramref name="plaintext"/> is cleared and <see langword="false"/> is returned.
    /// </summary>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Non-empty initialization vector used during encryption.</param>
    /// <param name="ciphertext">Input ciphertext bytes (excluding authentication tag).</param>
    /// <param name="tag">Authentication tag (12 to 16 bytes).</param>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be exactly <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if authentication succeeded and plaintext was written; otherwise <see langword="false"/>.</returns>
    public static bool TryDecrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateKeyAndNonce(key, nonce);

        if (plaintext.Length != ciphertext.Length)
        {
            throw new ArgumentException(
                $"Plaintext buffer length ({plaintext.Length}) must equal ciphertext length ({ciphertext.Length}).",
                nameof(plaintext));
        }

        if (tag.Length is < MinTagSize or > MaxTagSize)
        {
            SecureMemoryOperations.SecureClear(plaintext);
            return false;
        }

        var keyArray = key.ToArray();
        Span<byte> hBlock = stackalloc byte[BlockSize];
        Span<byte> j0 = stackalloc byte[BlockSize];
        Span<byte> tagMask = stackalloc byte[BlockSize];
        Span<byte> ghashBlock = stackalloc byte[BlockSize];
        Span<byte> expectedTag = stackalloc byte[MaxTagSize];
        Span<byte> counterBlock = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];
#if NETSTANDARD
        var workBuffer = ArrayPool<byte>.Shared.Rent(BlockSize);
        var prevCiphertext = ArrayPool<byte>.Shared.Rent(BlockSize);
#endif

        try
        {
#if NETSTANDARD
            Array.Clear(prevCiphertext, 0, BlockSize);
            using var aes = CreateSingleBlockAes(keyArray);
            using var encryptor = aes.CreateEncryptor();

            // H = CIPH_K(0^128)
            hBlock.Clear();
            EncryptBlock(encryptor, hBlock, hBlock, workBuffer, prevCiphertext);
#else
            using var aes = CreateAes(keyArray);

            // H = CIPH_K(0^128)
            hBlock.Clear();
            EncryptBlock(aes, hBlock, hBlock);
#endif

            var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
            var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));

            // J0
            ComputeJ0(nonce, hHi, hLo, j0);

            // S0 = CIPH_K(J0)
#if NETSTANDARD
            EncryptBlock(encryptor, j0, tagMask, workBuffer, prevCiphertext);
#else
            EncryptBlock(aes, j0, tagMask);
#endif

            // Authenticate BEFORE computing or writing any plaintext
            ComputeGHash(hHi, hLo, associatedData, ciphertext, ghashBlock);

            for (var i = 0; i < tag.Length; i++)
            {
                expectedTag[i] = (byte)(ghashBlock[i] ^ tagMask[i]);
            }

            if (!SecureMemoryOperations.ConstantTimeEquals(tag, expectedTag.Slice(0, tag.Length)))
            {
                SecureMemoryOperations.SecureClear(plaintext);
                return false;
            }

            // Authentication succeeded: P = GCTR_K(inc_32(J0), C)
            if (!ciphertext.IsEmpty)
            {
                j0.CopyTo(counterBlock);
                IncrementCounter32(counterBlock);
#if NETSTANDARD
                ApplyGctr(encryptor, ciphertext, plaintext, counterBlock, keystream, workBuffer, prevCiphertext);
#else
                ApplyGctr(aes, ciphertext, plaintext, counterBlock, keystream);
#endif
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            SecureMemoryOperations.SecureClear(hBlock);
            SecureMemoryOperations.SecureClear(j0);
            SecureMemoryOperations.SecureClear(tagMask);
            SecureMemoryOperations.SecureClear(ghashBlock);
            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(counterBlock);
            SecureMemoryOperations.SecureClear(keystream);
#if NETSTANDARD
            SecureMemoryOperations.SecureClear(workBuffer.AsSpan(0, BlockSize));
            SecureMemoryOperations.SecureClear(prevCiphertext.AsSpan(0, BlockSize));
            ArrayPool<byte>.Shared.Return(workBuffer);
            ArrayPool<byte>.Shared.Return(prevCiphertext);
#endif
        }
    }

    private static void ComputeJ0(ReadOnlySpan<byte> nonce, ulong hHi, ulong hLo, Span<byte> j0)
    {
        if (nonce.Length == StandardNonceSize)
        {
            nonce.CopyTo(j0.Slice(0, StandardNonceSize));
            j0[12] = 0;
            j0[13] = 0;
            j0[14] = 0;
            j0[15] = 1;
            return;
        }

        // SP 800-38D Section 7.1: J0 = GHASH_H(IV || 0^(s + 64) || [len(IV)]_64)
        ulong yHi = 0;
        ulong yLo = 0;
        GHashUpdate(ref yHi, ref yLo, hHi, hLo, nonce);
        yLo ^= (ulong)nonce.Length * 8UL;
        GHashMultiply(ref yHi, ref yLo, hHi, hLo);

        BinaryPrimitives.WriteUInt64BigEndian(j0.Slice(0, 8), yHi);
        BinaryPrimitives.WriteUInt64BigEndian(j0.Slice(8, 8), yLo);
    }

    private static void ComputeGHash(
        ulong hHi,
        ulong hLo,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext,
        Span<byte> output)
    {
        ulong yHi = 0;
        ulong yLo = 0;

        GHashUpdate(ref yHi, ref yLo, hHi, hLo, associatedData);
        GHashUpdate(ref yHi, ref yLo, hHi, hLo, ciphertext);

        // Final length block: [len(A)]_64 || [len(C)]_64 (big-endian bit lengths)
        yHi ^= (ulong)associatedData.Length * 8UL;
        yLo ^= (ulong)ciphertext.Length * 8UL;
        GHashMultiply(ref yHi, ref yLo, hHi, hLo);

        BinaryPrimitives.WriteUInt64BigEndian(output.Slice(0, 8), yHi);
        BinaryPrimitives.WriteUInt64BigEndian(output.Slice(8, 8), yLo);
    }

    private static void GHashUpdate(
        ref ulong yHi,
        ref ulong yLo,
        ulong hHi,
        ulong hLo,
        ReadOnlySpan<byte> data)
    {
        var offset = 0;
        var fullEnd = data.Length - (data.Length % BlockSize);

        while (offset < fullEnd)
        {
            yHi ^= BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset, 8));
            yLo ^= BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset + 8, 8));
            GHashMultiply(ref yHi, ref yLo, hHi, hLo);
            offset += BlockSize;
        }

        var remaining = data.Length - offset;
        if (remaining > 0)
        {
            Span<byte> padded = stackalloc byte[BlockSize];
            padded.Clear();
            data.Slice(offset, remaining).CopyTo(padded);

            yHi ^= BinaryPrimitives.ReadUInt64BigEndian(padded.Slice(0, 8));
            yLo ^= BinaryPrimitives.ReadUInt64BigEndian(padded.Slice(8, 8));
            GHashMultiply(ref yHi, ref yLo, hHi, hLo);

            SecureMemoryOperations.SecureClear(padded);
        }
    }

    /// <summary>
    /// Constant-time GF(2^128) multiplication per NIST SP 800-38D Section 6.3 Algorithm 1.
    /// Zero secret-dependent branches and zero lookup tables.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GHashMultiply(ref ulong xHi, ref ulong xLo, ulong hHi, ulong hLo)
    {
        ulong zHi = 0;
        ulong zLo = 0;
        var vHi = hHi;
        var vLo = hLo;

        // Process bits X_0..X_63 (MSB to LSB of xHi)
        var x = xHi;
        for (var i = 0; i < 64; i++)
        {
            var mask = 0UL - (x >> 63);
            zHi ^= vHi & mask;
            zLo ^= vLo & mask;

            var lsbMask = 0UL - (vLo & 1UL);
            vLo = (vLo >> 1) | (vHi << 63);
            vHi = (vHi >> 1) ^ (GHashReduceHi & lsbMask);

            x <<= 1;
        }

        // Process bits X_64..X_127 (MSB to LSB of xLo)
        x = xLo;
        for (var i = 0; i < 64; i++)
        {
            var mask = 0UL - (x >> 63);
            zHi ^= vHi & mask;
            zLo ^= vLo & mask;

            var lsbMask = 0UL - (vLo & 1UL);
            vLo = (vLo >> 1) | (vHi << 63);
            vHi = (vHi >> 1) ^ (GHashReduceHi & lsbMask);

            x <<= 1;
        }

        xHi = zHi;
        xLo = zLo;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void IncrementCounter32(Span<byte> counterBlock)
    {
        var ctr = BinaryPrimitives.ReadUInt32BigEndian(counterBlock.Slice(12, 4));
        ctr = unchecked(ctr + 1u);
        BinaryPrimitives.WriteUInt32BigEndian(counterBlock.Slice(12, 4), ctr);
    }

#if NETSTANDARD
    private static void ApplyGctr(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        Span<byte> counterBlock,
        Span<byte> keystream,
        byte[] workBuffer,
        byte[] prevCiphertext)
    {
        var offset = 0;
        while (offset < source.Length)
        {
            EncryptBlock(encryptor, counterBlock, keystream, workBuffer, prevCiphertext);

            var blockLen = Math.Min(BlockSize, source.Length - offset);
            for (var i = 0; i < blockLen; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ keystream[i]);
            }

            offset += blockLen;
            IncrementCounter32(counterBlock);
        }
    }

    /// <summary>
    /// Creates an AES instance configured for single-block CBC with a zero IV (never uses ECB mode).
    /// </summary>
    private static Aes CreateSingleBlockAes(byte[] key)
    {
        var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.IV = new byte[BlockSize];
        return aes;
    }

    /// <summary>
    /// Encrypts a single 16-byte block using stateful CBC with zero IV by XORing out the prior ciphertext block.
    /// Avoids ECB mode across all target frameworks.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptBlock(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        byte[] workBuffer,
        byte[] prevCiphertext)
    {
        for (var i = 0; i < BlockSize; i++)
        {
            workBuffer[i] = (byte)(input[i] ^ prevCiphertext[i]);
        }

        encryptor.TransformBlock(workBuffer, 0, BlockSize, prevCiphertext, 0);
        prevCiphertext.AsSpan(0, BlockSize).CopyTo(output);
    }
#else
    private static void ApplyGctr(
        Aes aes,
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        Span<byte> counterBlock,
        Span<byte> keystream)
    {
        var offset = 0;
        while (offset < source.Length)
        {
            EncryptBlock(aes, counterBlock, keystream);

            var blockLen = Math.Min(BlockSize, source.Length - offset);
            for (var i = 0; i < blockLen; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ keystream[i]);
            }

            offset += blockLen;
            IncrementCounter32(counterBlock);
        }
    }

    private static Aes CreateAes(byte[] key)
    {
        var aes = Aes.Create();
        aes.Key = key;
        return aes;
    }

    /// <summary>
    /// Encrypts a single 16-byte block using single-block zero-IV CBC with no padding (never uses ECB mode).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptBlock(Aes aes, ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> zeroIv = stackalloc byte[BlockSize];
        zeroIv.Clear();
        aes.EncryptCbc(input, zeroIv, output, PaddingMode.None);
    }
#endif

    private static void ValidateKeyAndNonce(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException(
                $"Key must be 16, 24, or 32 bytes (AES-128/192/256), but was {key.Length} bytes.",
                nameof(key));
        }

        if (nonce.IsEmpty)
        {
            throw new ArgumentException("Nonce cannot be empty.", nameof(nonce));
        }
    }

    private static void ValidateTagLength(int tagLength)
    {
        if (tagLength is < MinTagSize or > MaxTagSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tagLength),
                tagLength,
                $"AES-GCM tag length must be between {MinTagSize} and {MaxTagSize} bytes.");
        }
    }
}
