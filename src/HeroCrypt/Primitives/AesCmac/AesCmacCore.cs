using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesCmac;

/// <summary>
/// AES-CMAC (Cipher-based Message Authentication Code) implementation
/// RFC 4493 compliant
/// Required component for AES-SIV (RFC 5297)
/// </summary>
internal sealed class AesCmacCore
{
    /// <summary>
    /// AES block size in bytes
    /// </summary>
    private const int BLOCK_SIZE = AesConstants.BlockSize;

    /// <summary>
    /// Supported key sizes in bytes
    /// </summary>
    public static readonly int[] SupportedKeySizes = AesConstants.StandardKeySizes;

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="AesCmacCore"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public AesCmacCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Computes AES-CMAC tag for given data
    /// </summary>
    /// <param name="tag">Output tag buffer (16 bytes)</param>
    /// <param name="data">Input data</param>
    /// <param name="key">AES key (16, 24, or 32 bytes)</param>
    public void ComputeTag(Span<byte> tag, ReadOnlySpan<byte> data, ReadOnlySpan<byte> key)
    {
        if (tag.Length < BLOCK_SIZE)
        {
            throw new ArgumentException($"Tag must be at least {BLOCK_SIZE} bytes", nameof(tag));
        }

        if (!SupportedKeySizes.Contains(key.Length))
        {
            throw new ArgumentException($"Key must be 16, 24, or 32 bytes (AES-128/192/256)", nameof(key));
        }

#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            ComputeTagHardware(tag, data, key);
            return;
        }
#endif

        // Create key array and stateful single-block scratch buffer once and clear them at end
        var keyArray = key.ToArray();
        var blockScratch = new byte[SingleBlockCipher.AesScratchSize];
        Span<byte> k1 = stackalloc byte[BLOCK_SIZE];
        Span<byte> k2 = stackalloc byte[BLOCK_SIZE];

        try
        {
            using var aes = SingleBlockCipher.CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(keyArray, SingleBlockCipher.ZeroIv16);

            // Generate subkeys K1 and K2
            GenerateSubkeys(k1, k2, encryptor, blockScratch);

            // Compute CMAC
            ComputeCmac(tag, data, k1, k2, encryptor, blockScratch);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(k1);
            SecureMemoryOperations.SecureClear(k2);
            SecureMemoryOperations.SecureClear(blockScratch);
            SecureMemoryOperations.SecureClear(keyArray);
        }
    }

    /// <summary>
    /// Generates subkeys K1 and K2 for CMAC (RFC 4493 Section 2.3)
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GenerateSubkeys(Span<byte> k1, Span<byte> k2, ICryptoTransform aes, byte[] blockScratch)
    {
        // Step 1: L := AES-128(K, 0^128)
        Span<byte> l = stackalloc byte[BLOCK_SIZE];
        Span<byte> zeros = stackalloc byte[BLOCK_SIZE];
        zeros.Clear();

        try
        {
            SingleBlockCipher.EncryptSingleBlock16(aes, zeros, l, blockScratch);

            // Step 2: K1 := L << 1 (if MSB(L) = 0) or (L << 1) XOR Rb (if MSB(L) = 1)
            LeftShiftOneBit(k1, l);
            if ((l[0] & 0x80) != 0) // MSB is 1
            {
                k1[BLOCK_SIZE - 1] ^= 0x87; // Rb constant for 128-bit block
            }

            // Step 3: K2 := K1 << 1 (if MSB(K1) = 0) or (K1 << 1) XOR Rb (if MSB(K1) = 1)
            LeftShiftOneBit(k2, k1);
            if ((k1[0] & 0x80) != 0) // MSB is 1
            {
                k2[BLOCK_SIZE - 1] ^= 0x87; // Rb constant for 128-bit block
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(l);
        }
    }

    /// <summary>
    /// Computes CMAC using the CBC-MAC algorithm with subkeys
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ComputeCmac(Span<byte> tag, ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> k1, ReadOnlySpan<byte> k2, ICryptoTransform aes, byte[] blockScratch)
    {
        var n = (data.Length + BLOCK_SIZE - 1) / BLOCK_SIZE; // Number of blocks (ceiling division)

        if (n == 0)
        {
            n = 1; // Handle empty message
        }

        var lastBlockComplete = (data.Length > 0) && (data.Length % BLOCK_SIZE == 0);

        // Initialize MAC to zero
        Span<byte> mac = stackalloc byte[BLOCK_SIZE];
        mac.Clear();

        Span<byte> block = stackalloc byte[BLOCK_SIZE];

        try
        {
            // Process all blocks except the last
            for (var i = 0; i < n - 1; i++)
            {
                var blockStart = i * BLOCK_SIZE;
                data.Slice(blockStart, BLOCK_SIZE).CopyTo(block);

                // XOR with previous MAC
                XorBlock(mac, block);

                // Encrypt
                SingleBlockCipher.EncryptSingleBlock16(aes, mac, mac, blockScratch);
            }

            // Process last block
            block.Clear();
            var lastBlockStart = (n - 1) * BLOCK_SIZE;
            var lastBlockLength = data.Length - lastBlockStart;

            if (lastBlockLength > 0)
            {
                data.Slice(lastBlockStart, lastBlockLength).CopyTo(block);
            }

            if (lastBlockComplete)
            {
                // Last block is complete: M_last := M_n XOR K1
                XorBlock(block, k1);
            }
            else
            {
                // Last block is incomplete: M_last := padding(M_n) XOR K2
                // Padding: append single '1' bit followed by zeros
                if (lastBlockLength < BLOCK_SIZE)
                {
                    block[lastBlockLength] = 0x80; // Padding: 10000000
                }
                XorBlock(block, k2);
            }

            // Final XOR and encryption
            XorBlock(mac, block);
            SingleBlockCipher.EncryptSingleBlock16(aes, mac, mac, blockScratch);

            // Output tag
            mac.CopyTo(tag);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(mac);
            SecureMemoryOperations.SecureClear(block);
        }
    }

    /// <summary>
    /// Left shift by one bit (big-endian)
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void LeftShiftOneBit(Span<byte> output, ReadOnlySpan<byte> input)
    {
        byte overflow = 0;

        for (var i = BLOCK_SIZE - 1; i >= 0; i--)
        {
            output[i] = (byte)((input[i] << 1) | overflow);
            overflow = (byte)((input[i] & 0x80) >> 7);
        }
    }

    /// <summary>
    /// XORs two blocks
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBlock(Span<byte> a, ReadOnlySpan<byte> b)
    {
        for (var i = 0; i < BLOCK_SIZE; i++)
        {
            a[i] ^= b[i];
        }
    }

#if NET8_0_OR_GREATER
    private static void ComputeTagHardware(Span<byte> tag, ReadOnlySpan<byte> data, ReadOnlySpan<byte> key)
    {
        using var aes = new HardwareAes(key);
        var lVec = aes.EncryptBlock(Vector128<byte>.Zero);
        var k1Vec = DoubleVec(lVec);
        var k2Vec = DoubleVec(k1Vec);

        var n = (data.Length + BLOCK_SIZE - 1) / BLOCK_SIZE;
        if (n == 0)
        {
            n = 1;
        }

        var lastBlockComplete = data.Length > 0 && data.Length % BLOCK_SIZE == 0;
        var mac = Vector128<byte>.Zero;
        ref var dataRef = ref MemoryMarshal.GetReference(data);

        for (var i = 0; i < n - 1; i++)
        {
            var blockVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dataRef, i * BLOCK_SIZE));
            mac = aes.EncryptBlock(mac ^ blockVec);
        }

        Span<byte> lastBlock = stackalloc byte[BLOCK_SIZE];
        lastBlock.Clear();
        var lastStart = (n - 1) * BLOCK_SIZE;
        var lastLen = data.Length - lastStart;
        if (lastLen > 0)
        {
            data.Slice(lastStart, lastLen).CopyTo(lastBlock);
        }

        var lastVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(lastBlock));
        if (lastBlockComplete)
        {
            lastVec ^= k1Vec;
        }
        else
        {
            if (lastLen < BLOCK_SIZE)
            {
                lastBlock[lastLen] = 0x80;
                lastVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(lastBlock));
            }
            lastVec ^= k2Vec;
        }

        var result = aes.EncryptBlock(mac ^ lastVec);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(tag), result);
        SecureMemoryOperations.SecureClear(lastBlock);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> DoubleVec(Vector128<byte> input)
    {
        var msb = (uint)(input.GetElement(0) >> 7);
        var hi = System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(input.AsUInt64().GetElement(0));
        var lo = System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(input.AsUInt64().GetElement(1));
        var hiOut = (hi << 1) | (lo >> 63);
        var loOut = (lo << 1) ^ (0x87UL & (0UL - msb));
        return Vector128.Create(
            System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(hiOut),
            System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(loOut)).AsByte();
    }
#endif

    /// <summary>
    /// Verifies a CMAC tag in constant time
    /// </summary>
    /// <param name="tag">Expected tag</param>
    /// <param name="data">Data that was authenticated</param>
    /// <param name="key">AES key</param>
    /// <returns>True if tag is valid</returns>
    public bool VerifyTag(ReadOnlySpan<byte> tag, ReadOnlySpan<byte> data, ReadOnlySpan<byte> key)
    {
        if (tag.Length != BLOCK_SIZE)
        {
            throw new ArgumentException($"Tag must be {BLOCK_SIZE} bytes", nameof(tag));
        }

        Span<byte> computedTag = stackalloc byte[BLOCK_SIZE];
        ComputeTag(computedTag, data, key);

        var result = SecureMemoryOperations.ConstantTimeEquals(tag, computedTag);

        // Clear computed tag
        SecureMemoryOperations.SecureClear(computedTag);

        return result;
    }
}
