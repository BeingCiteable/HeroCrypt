using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using X86Pclmulqdq = System.Runtime.Intrinsics.X86.Pclmulqdq;
#endif
using System.Security.Cryptography;
#if NET8_0_OR_GREATER
using HeroCrypt.Primitives.Common;
#endif
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesGcm;

/// <summary>
/// Pure-managed, constant-time NIST SP 800-38D AES-GCM implementation for platforms
/// without BCL <c>System.Security.Cryptography.AesGcm</c> (such as .NET Standard 2.0/2.1).
/// </summary>
/// <remarks>
/// <para>
/// Implements GHASH over GF(2^128) using hardware carryless multiplication (x64 PCLMULQDQ /
/// arm64 PMULL) on .NET 8+ when supported, with a constant-time branchless bitwise GF(2^128)
/// fallback on .NET Standard 2.0/2.1 and CPUs without carryless-multiply instructions.
/// Zero secret-dependent table lookups or branches are used on any path.
/// </para>
/// <para>
/// Uses 32-bit big-endian GCTR counter mode via a single reused zero-IV CBC transform
/// (never electronic codebook mode) with pooled scratch buffers cleared in <c>finally</c>.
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

    // Shared immutable zero IV for single-block zero-IV CBC transform initialization.
    private static readonly byte[] ZeroIv = new byte[BlockSize];

    /// <summary>
    /// Gets a value indicating whether hardware carryless-multiply GHASH acceleration
    /// (x64 PCLMULQDQ or arm64 PMULL) is supported on the current CPU and runtime.
    /// </summary>
    internal static bool IsHardwareGHashSupported =>
#if NET8_0_OR_GREATER
        X86Pclmulqdq.IsSupported || ArmAes.IsSupported;
#else
        false;
#endif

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

#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            EncryptHardware(key, nonce, plaintext, ciphertext, tag, associatedData);
            return;
        }
#endif

        var keyArray = RentOrAllocateKey(key, out var keyIsPooled);
        Span<byte> hBlock = stackalloc byte[BlockSize];
        Span<byte> j0 = stackalloc byte[BlockSize];
        Span<byte> tagMask = stackalloc byte[BlockSize];
        Span<byte> counterBlock = stackalloc byte[BlockSize];
        Span<byte> ghashBlock = stackalloc byte[BlockSize];
        var workBuffer = ArrayPool<byte>.Shared.Rent(BlockSize);
        var prevCiphertext = ArrayPool<byte>.Shared.Rent(BlockSize);

        try
        {
            Array.Clear(prevCiphertext, 0, BlockSize);
            using var aes = CreateSingleBlockAes(keyArray);
            using var encryptor = aes.CreateEncryptor();

            // H = CIPH_K(0^128)
            hBlock.Clear();
            EncryptBlock(encryptor, hBlock, hBlock, workBuffer, prevCiphertext);

            var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
            var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));

            // J0 = IV || 0^31 || 1 (if len(IV) == 96) else GHASH_H(IV || 0^(s+64) || [len(IV)]_64)
            ComputeJ0(nonce, hHi, hLo, j0);

            // S0 = CIPH_K(J0)
            EncryptBlock(encryptor, j0, tagMask, workBuffer, prevCiphertext);

            // C = GCTR_K(inc_32(J0), P)
            if (!plaintext.IsEmpty)
            {
                j0.CopyTo(counterBlock);
                IncrementCounter32(counterBlock);
                ApplyGctr(encryptor, plaintext, ciphertext, counterBlock, workBuffer, prevCiphertext);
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
            if (keyIsPooled)
            {
                ArrayPool<byte>.Shared.Return(keyArray);
            }

            SecureMemoryOperations.SecureClear(hBlock);
            SecureMemoryOperations.SecureClear(j0);
            SecureMemoryOperations.SecureClear(tagMask);
            SecureMemoryOperations.SecureClear(counterBlock);
            SecureMemoryOperations.SecureClear(ghashBlock);
            SecureMemoryOperations.SecureClear(workBuffer.AsSpan(0, BlockSize));
            SecureMemoryOperations.SecureClear(prevCiphertext.AsSpan(0, BlockSize));
            ArrayPool<byte>.Shared.Return(workBuffer);
            ArrayPool<byte>.Shared.Return(prevCiphertext);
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

#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            return TryDecryptHardware(key, nonce, ciphertext, tag, plaintext, associatedData);
        }
#endif

        var keyArray = RentOrAllocateKey(key, out var keyIsPooled);
        Span<byte> hBlock = stackalloc byte[BlockSize];
        Span<byte> j0 = stackalloc byte[BlockSize];
        Span<byte> tagMask = stackalloc byte[BlockSize];
        Span<byte> ghashBlock = stackalloc byte[BlockSize];
        Span<byte> expectedTag = stackalloc byte[MaxTagSize];
        Span<byte> counterBlock = stackalloc byte[BlockSize];
        var workBuffer = ArrayPool<byte>.Shared.Rent(BlockSize);
        var prevCiphertext = ArrayPool<byte>.Shared.Rent(BlockSize);

        try
        {
            Array.Clear(prevCiphertext, 0, BlockSize);
            using var aes = CreateSingleBlockAes(keyArray);
            using var encryptor = aes.CreateEncryptor();

            // H = CIPH_K(0^128)
            hBlock.Clear();
            EncryptBlock(encryptor, hBlock, hBlock, workBuffer, prevCiphertext);

            var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
            var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));

            // J0
            ComputeJ0(nonce, hHi, hLo, j0);

            // S0 = CIPH_K(J0)
            EncryptBlock(encryptor, j0, tagMask, workBuffer, prevCiphertext);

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
                ApplyGctr(encryptor, ciphertext, plaintext, counterBlock, workBuffer, prevCiphertext);
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
            if (keyIsPooled)
            {
                ArrayPool<byte>.Shared.Return(keyArray);
            }

            SecureMemoryOperations.SecureClear(hBlock);
            SecureMemoryOperations.SecureClear(j0);
            SecureMemoryOperations.SecureClear(tagMask);
            SecureMemoryOperations.SecureClear(ghashBlock);
            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(counterBlock);
            SecureMemoryOperations.SecureClear(workBuffer.AsSpan(0, BlockSize));
            SecureMemoryOperations.SecureClear(prevCiphertext.AsSpan(0, BlockSize));
            ArrayPool<byte>.Shared.Return(workBuffer);
            ArrayPool<byte>.Shared.Return(prevCiphertext);
        }
    }

#if NET8_0_OR_GREATER
    private static void EncryptHardware(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> associatedData)
    {
        var aes = new HardwareAes(key);
        Span<byte> hBlock = stackalloc byte[BlockSize];
        Span<byte> j0 = stackalloc byte[BlockSize];
        Span<byte> tagMask = stackalloc byte[BlockSize];
        Span<byte> ghashBlock = stackalloc byte[BlockSize];
        try
        {
            var hVec = aes.EncryptBlock(Vector128<byte>.Zero);
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(hBlock), hVec);
            var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
            var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));

            ComputeJ0(nonce, hHi, hLo, j0);

            var j0Vec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(j0));
            var maskVec = aes.EncryptBlock(j0Vec);
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(tagMask), maskVec);

            if (!plaintext.IsEmpty)
            {
                ApplyGctrHardware(ref aes, j0Vec, plaintext, ciphertext);
            }

            ComputeGHash(hHi, hLo, associatedData, ciphertext, ghashBlock);

            for (var i = 0; i < tag.Length; i++)
            {
                tag[i] = (byte)(ghashBlock[i] ^ tagMask[i]);
            }
        }
        finally
        {
            aes.Dispose();
            SecureMemoryOperations.SecureClear(hBlock);
            SecureMemoryOperations.SecureClear(j0);
            SecureMemoryOperations.SecureClear(tagMask);
            SecureMemoryOperations.SecureClear(ghashBlock);
        }
    }

    private static bool TryDecryptHardware(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        var aes = new HardwareAes(key);
        Span<byte> hBlock = stackalloc byte[BlockSize];
        Span<byte> j0 = stackalloc byte[BlockSize];
        Span<byte> tagMask = stackalloc byte[BlockSize];
        Span<byte> ghashBlock = stackalloc byte[BlockSize];
        Span<byte> expectedTag = stackalloc byte[MaxTagSize];
        try
        {
            var hVec = aes.EncryptBlock(Vector128<byte>.Zero);
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(hBlock), hVec);
            var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
            var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));

            ComputeJ0(nonce, hHi, hLo, j0);

            var j0Vec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(j0));
            var maskVec = aes.EncryptBlock(j0Vec);
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(tagMask), maskVec);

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

            if (!ciphertext.IsEmpty)
            {
                ApplyGctrHardware(ref aes, j0Vec, ciphertext, plaintext);
            }

            return true;
        }
        finally
        {
            aes.Dispose();
            SecureMemoryOperations.SecureClear(hBlock);
            SecureMemoryOperations.SecureClear(j0);
            SecureMemoryOperations.SecureClear(tagMask);
            SecureMemoryOperations.SecureClear(ghashBlock);
            SecureMemoryOperations.SecureClear(expectedTag);
        }
    }

    private static void ApplyGctrHardware(
        ref HardwareAes aes,
        Vector128<byte> j0Vec,
        ReadOnlySpan<byte> source,
        Span<byte> destination)
    {
        var ctrU32 = j0Vec.AsUInt32();
        var counter = unchecked(BinaryPrimitives.ReverseEndianness(ctrU32.GetElement(3)) + 1u);
        var offset = 0;
        ref var srcRef = ref MemoryMarshal.GetReference(source);
        ref var dstRef = ref MemoryMarshal.GetReference(destination);

        while (offset + (BlockSize * 4) <= source.Length)
        {
            var b0 = ctrU32.WithElement(3, BinaryPrimitives.ReverseEndianness(counter)).AsByte();
            var b1 = ctrU32.WithElement(3, BinaryPrimitives.ReverseEndianness(unchecked(counter + 1u))).AsByte();
            var b2 = ctrU32.WithElement(3, BinaryPrimitives.ReverseEndianness(unchecked(counter + 2u))).AsByte();
            var b3 = ctrU32.WithElement(3, BinaryPrimitives.ReverseEndianness(unchecked(counter + 3u))).AsByte();
            aes.EncryptBlocks4(ref b0, ref b1, ref b2, ref b3);

            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ b0);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 16), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 16)) ^ b1);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 32), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 32)) ^ b2);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 48), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 48)) ^ b3);

            offset += BlockSize * 4;
            counter = unchecked(counter + 4u);
        }

        while (offset + BlockSize <= source.Length)
        {
            var ks = aes.EncryptBlock(ctrU32.WithElement(3, BinaryPrimitives.ReverseEndianness(counter)).AsByte());
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ ks);
            offset += BlockSize;
            counter = unchecked(counter + 1u);
        }

        var rem = source.Length - offset;
        if (rem > 0)
        {
            Span<byte> ksBytes = stackalloc byte[BlockSize];
            var ks = aes.EncryptBlock(ctrU32.WithElement(3, BinaryPrimitives.ReverseEndianness(counter)).AsByte());
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(ksBytes), ks);
            for (var i = 0; i < rem; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ ksBytes[i]);
            }

            SecureMemoryOperations.SecureClear(ksBytes);
        }
    }
#endif

    /// <summary>
    /// Computes GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64) using the active implementation
    /// (hardware CLMUL when supported on .NET 8+, otherwise constant-time bitwise scalar fallback).
    /// Exposed internally for parity verification against <see cref="ComputeGHashScalar(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})"/>.
    /// </summary>
    internal static void ComputeGHash(
        ReadOnlySpan<byte> hBlock,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext,
        Span<byte> output)
    {
        var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
        var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));
        ComputeGHash(hHi, hLo, associatedData, ciphertext, output);
    }

    /// <summary>
    /// Computes GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64) unconditionally using the
    /// constant-time scalar bitwise GF(2^128) multiplier. Exposed internally for hardware-vs-scalar parity testing.
    /// </summary>
    internal static void ComputeGHashScalar(
        ReadOnlySpan<byte> hBlock,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext,
        Span<byte> output)
    {
        var hHi = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(0, 8));
        var hLo = BinaryPrimitives.ReadUInt64BigEndian(hBlock.Slice(8, 8));

        ulong yHi = 0;
        ulong yLo = 0;

        GHashUpdateScalar(ref yHi, ref yLo, hHi, hLo, associatedData);
        GHashUpdateScalar(ref yHi, ref yLo, hHi, hLo, ciphertext);

        yHi ^= (ulong)associatedData.Length * 8UL;
        yLo ^= (ulong)ciphertext.Length * 8UL;
        GHashMultiplyScalar(ref yHi, ref yLo, hHi, hLo);

        BinaryPrimitives.WriteUInt64BigEndian(output.Slice(0, 8), yHi);
        BinaryPrimitives.WriteUInt64BigEndian(output.Slice(8, 8), yLo);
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
#if NET8_0_OR_GREATER
        if (X86Pclmulqdq.IsSupported)
        {
            GHashUpdatePclmul(ref yHi, ref yLo, hHi, hLo, data);
            return;
        }

        if (ArmAes.IsSupported)
        {
            GHashUpdateArmPmull(ref yHi, ref yLo, hHi, hLo, data);
            return;
        }
#endif
        GHashUpdateScalar(ref yHi, ref yLo, hHi, hLo, data);
    }

    private static void GHashUpdateScalar(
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
            GHashMultiplyScalar(ref yHi, ref yLo, hHi, hLo);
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
            GHashMultiplyScalar(ref yHi, ref yLo, hHi, hLo);

            SecureMemoryOperations.SecureClear(padded);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GHashMultiply(ref ulong xHi, ref ulong xLo, ulong hHi, ulong hLo)
    {
#if NET8_0_OR_GREATER
        if (X86Pclmulqdq.IsSupported)
        {
            var hVec = Vector128.Create(hLo, hHi);
            var hMid = Vector128.CreateScalar(hLo ^ hHi);
            GHashMultiplyPclmul(ref xHi, ref xLo, hVec, hMid);
            return;
        }

        if (ArmAes.IsSupported)
        {
            GHashMultiplyArmPmull(ref xHi, ref xLo, hHi, hLo);
            return;
        }
#endif
        GHashMultiplyScalar(ref xHi, ref xLo, hHi, hLo);
    }

#if NET8_0_OR_GREATER
    private static void GHashUpdatePclmul(
        ref ulong yHi,
        ref ulong yLo,
        ulong hHi,
        ulong hLo,
        ReadOnlySpan<byte> data)
    {
        var h1Vec = Vector128.Create(hLo, hHi);
        var h1Mid = Vector128.CreateScalar(hLo ^ hHi);
        var offset = 0;

        if (data.Length >= BlockSize * 4)
        {
            ulong h2Hi = hHi, h2Lo = hLo;
            GHashMultiplyPclmul(ref h2Hi, ref h2Lo, h1Vec, h1Mid);
            var h2Vec = Vector128.Create(h2Lo, h2Hi);
            var h2Mid = Vector128.CreateScalar(h2Lo ^ h2Hi);

            ulong h3Hi = h2Hi, h3Lo = h2Lo;
            GHashMultiplyPclmul(ref h3Hi, ref h3Lo, h1Vec, h1Mid);
            var h3Vec = Vector128.Create(h3Lo, h3Hi);
            var h3Mid = Vector128.CreateScalar(h3Lo ^ h3Hi);

            ulong h4Hi = h3Hi, h4Lo = h3Lo;
            GHashMultiplyPclmul(ref h4Hi, ref h4Lo, h1Vec, h1Mid);
            var h4Vec = Vector128.Create(h4Lo, h4Hi);
            var h4Mid = Vector128.CreateScalar(h4Lo ^ h4Hi);

            ref var dataRef = ref MemoryMarshal.GetReference(data);
            var full4End = data.Length - (data.Length % (BlockSize * 4));
            while (offset < full4End)
            {
                var x0Hi = yHi ^ ReadUInt64BigEndianFast(ref dataRef, (nuint)offset);
                var x0Lo = yLo ^ ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 8));
                var b1Hi = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 16));
                var b1Lo = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 24));
                var b2Hi = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 32));
                var b2Lo = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 40));
                var b3Hi = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 48));
                var b3Lo = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 56));

                var x0 = Vector128.Create(x0Lo, x0Hi);
                var b1 = Vector128.Create(b1Lo, b1Hi);
                var b2 = Vector128.Create(b2Lo, b2Hi);
                var b3 = Vector128.Create(b3Lo, b3Hi);

                var sum0 = X86Pclmulqdq.CarrylessMultiply(x0, h4Vec, 0x00)
                    ^ X86Pclmulqdq.CarrylessMultiply(b1, h3Vec, 0x00)
                    ^ X86Pclmulqdq.CarrylessMultiply(b2, h2Vec, 0x00)
                    ^ X86Pclmulqdq.CarrylessMultiply(b3, h1Vec, 0x00);

                var sum1 = X86Pclmulqdq.CarrylessMultiply(x0, h4Vec, 0x11)
                    ^ X86Pclmulqdq.CarrylessMultiply(b1, h3Vec, 0x11)
                    ^ X86Pclmulqdq.CarrylessMultiply(b2, h2Vec, 0x11)
                    ^ X86Pclmulqdq.CarrylessMultiply(b3, h1Vec, 0x11);

                var sumM = X86Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(x0Lo ^ x0Hi), h4Mid, 0x00)
                    ^ X86Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(b1Lo ^ b1Hi), h3Mid, 0x00)
                    ^ X86Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(b2Lo ^ b2Hi), h2Mid, 0x00)
                    ^ X86Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(b3Lo ^ b3Hi), h1Mid, 0x00);

                ReduceReflectedProduct(sum0, sum1, sumM ^ sum0 ^ sum1, out yHi, out yLo);
                offset += BlockSize * 4;
            }
        }

        var fullEnd = data.Length - (data.Length % BlockSize);
        while (offset < fullEnd)
        {
            yHi ^= BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset, 8));
            yLo ^= BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset + 8, 8));
            GHashMultiplyPclmul(ref yHi, ref yLo, h1Vec, h1Mid);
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
            GHashMultiplyPclmul(ref yHi, ref yLo, h1Vec, h1Mid);

            SecureMemoryOperations.SecureClear(padded);
        }
    }

    private static void GHashUpdateArmPmull(
        ref ulong yHi,
        ref ulong yLo,
        ulong hHi,
        ulong hLo,
        ReadOnlySpan<byte> data)
    {
        var offset = 0;

        if (data.Length >= BlockSize * 4)
        {
            ulong h2Hi = hHi, h2Lo = hLo;
            GHashMultiplyArmPmull(ref h2Hi, ref h2Lo, hHi, hLo);
            ulong h3Hi = h2Hi, h3Lo = h2Lo;
            GHashMultiplyArmPmull(ref h3Hi, ref h3Lo, hHi, hLo);
            ulong h4Hi = h3Hi, h4Lo = h3Lo;
            GHashMultiplyArmPmull(ref h4Hi, ref h4Lo, hHi, hLo);

            var h1LoV = Vector64.Create(hLo);
            var h1HiV = Vector64.Create(hHi);
            var h1MidV = Vector64.Create(hLo ^ hHi);
            var h2LoV = Vector64.Create(h2Lo);
            var h2HiV = Vector64.Create(h2Hi);
            var h2MidV = Vector64.Create(h2Lo ^ h2Hi);
            var h3LoV = Vector64.Create(h3Lo);
            var h3HiV = Vector64.Create(h3Hi);
            var h3MidV = Vector64.Create(h3Lo ^ h3Hi);
            var h4LoV = Vector64.Create(h4Lo);
            var h4HiV = Vector64.Create(h4Hi);
            var h4MidV = Vector64.Create(h4Lo ^ h4Hi);

            ref var dataRef = ref MemoryMarshal.GetReference(data);
            var full4End = data.Length - (data.Length % (BlockSize * 4));
            while (offset < full4End)
            {
                var x0Hi = yHi ^ ReadUInt64BigEndianFast(ref dataRef, (nuint)offset);
                var x0Lo = yLo ^ ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 8));
                var b1Hi = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 16));
                var b1Lo = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 24));
                var b2Hi = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 32));
                var b2Lo = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 40));
                var b3Hi = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 48));
                var b3Lo = ReadUInt64BigEndianFast(ref dataRef, (nuint)(offset + 56));

                var sum0 = ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(x0Lo), h4LoV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b1Lo), h3LoV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b2Lo), h2LoV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b3Lo), h1LoV);

                var sum1 = ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(x0Hi), h4HiV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b1Hi), h3HiV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b2Hi), h2HiV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b3Hi), h1HiV);

                var sumM = ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(x0Lo ^ x0Hi), h4MidV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b1Lo ^ b1Hi), h3MidV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b2Lo ^ b2Hi), h2MidV)
                    ^ ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(b3Lo ^ b3Hi), h1MidV);

                ReduceReflectedProduct(sum0, sum1, sumM ^ sum0 ^ sum1, out yHi, out yLo);
                offset += BlockSize * 4;
            }
        }

        var fullEnd = data.Length - (data.Length % BlockSize);
        while (offset < fullEnd)
        {
            yHi ^= BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset, 8));
            yLo ^= BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset + 8, 8));
            GHashMultiplyArmPmull(ref yHi, ref yLo, hHi, hLo);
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
            GHashMultiplyArmPmull(ref yHi, ref yLo, hHi, hLo);

            SecureMemoryOperations.SecureClear(padded);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt64BigEndianFast(ref byte source, nuint offset)
    {
        var value = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref source, offset));
        return BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(value) : value;
    }

    /// <summary>
    /// Hardware carryless-multiply GF(2^128) multiplication using x64 PCLMULQDQ
    /// with Karatsuba decomposition and constant-time reflected polynomial reduction.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GHashMultiplyPclmul(
        ref ulong xHi,
        ref ulong xLo,
        Vector128<ulong> hVec,
        Vector128<ulong> hMid)
    {
        var xVec = Vector128.Create(xLo, xHi);
        var t0 = X86Pclmulqdq.CarrylessMultiply(xVec, hVec, 0x00);
        var t1 = X86Pclmulqdq.CarrylessMultiply(xVec, hVec, 0x11);
        var t2 = X86Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(xLo ^ xHi), hMid, 0x00) ^ t0 ^ t1;

        ReduceReflectedProduct(t0, t1, t2, out xHi, out xLo);
    }

    /// <summary>
    /// Hardware carryless-multiply GF(2^128) multiplication using arm64 PMULL
    /// with Karatsuba decomposition and constant-time reflected polynomial reduction.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GHashMultiplyArmPmull(ref ulong xHi, ref ulong xLo, ulong hHi, ulong hLo)
    {
        var t0 = ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(xLo), Vector64.Create(hLo));
        var t1 = ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(xHi), Vector64.Create(hHi));
        var t2 = ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(xLo ^ xHi), Vector64.Create(hLo ^ hHi)) ^ t0 ^ t1;

        ReduceReflectedProduct(t0, t1, t2, out xHi, out xLo);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReduceReflectedProduct(
        Vector128<ulong> t0,
        Vector128<ulong> t1,
        Vector128<ulong> t2,
        out ulong resHi,
        out ulong resLo)
    {
        var p0 = t0.GetElement(0);
        var p1 = t0.GetElement(1) ^ t2.GetElement(0);
        var p2 = t1.GetElement(0) ^ t2.GetElement(1);
        var p3 = t1.GetElement(1);

        // Shift 256-bit carryless product left by 1 bit to compensate for bit-reflection degree 254 -> 255
        var hi1 = (p3 << 1) | (p2 >> 63);
        var hi0 = (p2 << 1) | (p1 >> 63);
        var lo1 = (p1 << 1) | (p0 >> 63);
        var lo0 = p0 << 1;

        // Constant-time two-step reduction modulo reflected x^128 + x^7 + x^2 + x + 1
        lo1 ^= (lo0 << 63) ^ (lo0 << 62) ^ (lo0 << 57);
        resHi = hi1 ^ lo1 ^ (lo1 >> 1) ^ (lo1 >> 2) ^ (lo1 >> 7);
        resLo = hi0 ^ lo0 ^ (lo0 >> 1) ^ (lo0 >> 2) ^ (lo0 >> 7) ^ (lo1 << 63) ^ (lo1 << 62) ^ (lo1 << 57);
    }
#endif

    /// <summary>
    /// Constant-time GF(2^128) multiplication per NIST SP 800-38D Section 6.3 Algorithm 1.
    /// Zero secret-dependent branches and zero lookup tables.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void GHashMultiplyScalar(ref ulong xHi, ref ulong xLo, ulong hHi, ulong hLo)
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

    private static byte[] RentOrAllocateKey(ReadOnlySpan<byte> key, out bool isPooled)
    {
        var rented = ArrayPool<byte>.Shared.Rent(key.Length);
        if (rented.Length == key.Length)
        {
            key.CopyTo(rented);
            isPooled = true;
            return rented;
        }

        ArrayPool<byte>.Shared.Return(rented);
        isPooled = false;
        return key.ToArray();
    }

    private static void ApplyGctr(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> source,
        Span<byte> destination,
        Span<byte> counterBlock,
        byte[] workBuffer,
        byte[] prevCiphertext)
    {
        var offset = 0;
        var fullEnd = source.Length - (source.Length % BlockSize);

        while (offset < fullEnd)
        {
            XorBlock16(counterBlock, prevCiphertext, workBuffer);
            encryptor.TransformBlock(workBuffer, 0, BlockSize, prevCiphertext, 0);
            XorBlock16(source.Slice(offset, BlockSize), prevCiphertext, destination.Slice(offset, BlockSize));
            offset += BlockSize;
            IncrementCounter32(counterBlock);
        }

        var remaining = source.Length - offset;
        if (remaining > 0)
        {
            XorBlock16(counterBlock, prevCiphertext, workBuffer);
            encryptor.TransformBlock(workBuffer, 0, BlockSize, prevCiphertext, 0);
            for (var i = 0; i < remaining; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ prevCiphertext[i]);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBlock16(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
    {
#if NET8_0_OR_GREATER
        if (Vector128.IsHardwareAccelerated)
        {
            var a = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(left));
            var b = Vector128.LoadUnsafe(ref MemoryMarshal.GetReference(right));
            (a ^ b).StoreUnsafe(ref MemoryMarshal.GetReference(destination));
            return;
        }
#endif
        for (var i = 0; i < BlockSize; i++)
        {
            destination[i] = (byte)(left[i] ^ right[i]);
        }
    }

    /// <summary>
    /// Creates an AES instance configured for single-block CBC with a zero IV (never uses electronic codebook mode).
    /// </summary>
    private static Aes CreateSingleBlockAes(byte[] key)
    {
        var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.IV = ZeroIv;
        return aes;
    }

    /// <summary>
    /// Encrypts a single 16-byte block using stateful CBC with zero IV by XORing out the prior ciphertext block.
    /// Avoids electronic codebook mode across all target frameworks.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptBlock(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        byte[] workBuffer,
        byte[] prevCiphertext)
    {
        XorBlock16(input, prevCiphertext, workBuffer);
        encryptor.TransformBlock(workBuffer, 0, BlockSize, prevCiphertext, 0);
        prevCiphertext.AsSpan(0, BlockSize).CopyTo(output);
    }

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
