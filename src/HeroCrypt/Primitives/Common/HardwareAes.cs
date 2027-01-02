#if NET8_0_OR_GREATER
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using HeroCrypt.Security;
using SysBitOperations = System.Numerics.BitOperations;
using X86Aes = System.Runtime.Intrinsics.X86.Aes;

namespace HeroCrypt.Primitives.Common;

/// <summary>
/// Zero-allocation, stack-only hardware-accelerated AES-128/192/256 block cipher
/// backed by x86/x64 AES-NI or ARMv8 Cryptography Extensions.
/// </summary>
/// <remarks>
/// All round keys live inline on the stack inside a fixed 15-vector buffer and are
/// securely cleared by <see cref="Dispose"/>. Uses constant-time hardware <c>SubWord</c>
/// during key expansion (zero S-box lookup tables) and supports 4-way interleaved
/// <see cref="EncryptBlocks4"/> / <see cref="DecryptBlocks4"/> to saturate the AES pipeline.
/// </remarks>
internal ref struct HardwareAes
{
    private const int MaxRoundKeys = 15;

    private static ReadOnlySpan<uint> Rcon =>
    [
        0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1Bu, 0x36u
    ];

    [InlineArray(MaxRoundKeys)]
    private struct RoundKeyBuffer
    {
        private Vector128<byte> element0;
    }

    private RoundKeyBuffer encKeys;
    private RoundKeyBuffer decKeys;
    private readonly int rounds;
    private readonly bool hasDecKeys;

    /// <summary>
    /// Gets a value indicating whether hardware AES instructions (x86 AES-NI or ARMv8 AES)
    /// are supported on the current CPU and runtime.
    /// </summary>
    public static bool IsSupported => X86Aes.IsSupported || ArmAes.IsSupported;

    /// <summary>
    /// Expands a 16-, 24-, or 32-byte AES key into stack-local hardware round keys.
    /// </summary>
    /// <param name="key">The raw AES key (16, 24, or 32 bytes).</param>
    /// <param name="prepareDecrypt">When <see langword="true"/>, also computes Equivalent Inverse Cipher decryption round keys.</param>
    public HardwareAes(ReadOnlySpan<byte> key, bool prepareDecrypt = false)
    {
        encKeys = default;
        decKeys = default;
        hasDecKeys = prepareDecrypt;

        int nk;
        switch (key.Length)
        {
            case AesConstants.Aes128KeySize:
                nk = 4;
                rounds = 10;
                break;
            case AesConstants.Aes192KeySize:
                nk = 6;
                rounds = 12;
                break;
            case AesConstants.Aes256KeySize:
                nk = 8;
                rounds = 14;
                break;
            default:
                throw new ArgumentException($"AES key must be 16, 24, or 32 bytes, but was {key.Length} bytes.", nameof(key));
        }

        var totalWords = (rounds + 1) * 4;
        Span<uint> words = stackalloc uint[60];
        try
        {
            for (var i = 0; i < nk; i++)
            {
                words[i] = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref MemoryMarshal.GetReference(key), i * 4));
            }

            var rconIdx = 0;
            for (var i = nk; i < totalWords; i++)
            {
                var temp = words[i - 1];
                if (i % nk == 0)
                {
                    temp = SubWord(SysBitOperations.RotateRight(temp, 8)) ^ Rcon[rconIdx++];
                }
                else if (nk == 8 && (i % nk) == 4)
                {
                    temp = SubWord(temp);
                }

                words[i] = words[i - nk] ^ temp;
            }

            for (var r = 0; r <= rounds; r++)
            {
                var off = r * 4;
                encKeys[r] = Vector128.Create(words[off], words[off + 1], words[off + 2], words[off + 3]).AsByte();
            }

            if (prepareDecrypt)
            {
                decKeys[0] = encKeys[rounds];
                if (X86Aes.IsSupported)
                {
                    for (var r = 1; r < rounds; r++)
                    {
                        decKeys[r] = X86Aes.InverseMixColumns(encKeys[rounds - r]);
                    }
                }
                else
                {
                    for (var r = 1; r < rounds; r++)
                    {
                        decKeys[r] = ArmAes.InverseMixColumns(encKeys[rounds - r]);
                    }
                }

                decKeys[rounds] = encKeys[0];
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(words));
        }
    }

    /// <summary>
    /// Encrypts a single 16-byte AES block.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly Vector128<byte> EncryptBlock(Vector128<byte> block)
    {
        var r = rounds;
        if (X86Aes.IsSupported)
        {
            var s = block ^ encKeys[0];
            for (var i = 1; i < r; i++)
            {
                s = X86Aes.Encrypt(s, encKeys[i]);
            }

            return X86Aes.EncryptLast(s, encKeys[r]);
        }
        else
        {
            var s = block;
            for (var i = 0; i < r - 1; i++)
            {
                s = ArmAes.MixColumns(ArmAes.Encrypt(s, encKeys[i]));
            }

            return ArmAes.Encrypt(s, encKeys[r - 1]) ^ encKeys[r];
        }
    }

    /// <summary>
    /// Decrypts a single 16-byte AES block. Requires <c>prepareDecrypt: true</c> in the constructor.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly Vector128<byte> DecryptBlock(Vector128<byte> block)
    {
        var r = rounds;
        if (X86Aes.IsSupported)
        {
            var s = block ^ decKeys[0];
            for (var i = 1; i < r; i++)
            {
                s = X86Aes.Decrypt(s, decKeys[i]);
            }

            return X86Aes.DecryptLast(s, decKeys[r]);
        }
        else
        {
            var s = block;
            for (var i = 0; i < r - 1; i++)
            {
                s = ArmAes.InverseMixColumns(ArmAes.Decrypt(s, decKeys[i]));
            }

            return ArmAes.Decrypt(s, decKeys[r - 1]) ^ decKeys[r];
        }
    }

    /// <summary>
    /// Encrypts four 16-byte AES blocks in parallel using interleaved hardware instructions.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void EncryptBlocks4(
        ref Vector128<byte> b0,
        ref Vector128<byte> b1,
        ref Vector128<byte> b2,
        ref Vector128<byte> b3)
    {
        var r = rounds;
        if (X86Aes.IsSupported)
        {
            var k0 = encKeys[0];
            b0 ^= k0;
            b1 ^= k0;
            b2 ^= k0;
            b3 ^= k0;

            for (var i = 1; i < r; i++)
            {
                var ki = encKeys[i];
                b0 = X86Aes.Encrypt(b0, ki);
                b1 = X86Aes.Encrypt(b1, ki);
                b2 = X86Aes.Encrypt(b2, ki);
                b3 = X86Aes.Encrypt(b3, ki);
            }

            var kr = encKeys[r];
            b0 = X86Aes.EncryptLast(b0, kr);
            b1 = X86Aes.EncryptLast(b1, kr);
            b2 = X86Aes.EncryptLast(b2, kr);
            b3 = X86Aes.EncryptLast(b3, kr);
        }
        else
        {
            for (var i = 0; i < r - 1; i++)
            {
                var ki = encKeys[i];
                b0 = ArmAes.MixColumns(ArmAes.Encrypt(b0, ki));
                b1 = ArmAes.MixColumns(ArmAes.Encrypt(b1, ki));
                b2 = ArmAes.MixColumns(ArmAes.Encrypt(b2, ki));
                b3 = ArmAes.MixColumns(ArmAes.Encrypt(b3, ki));
            }

            var kLast = encKeys[r - 1];
            var kEnd = encKeys[r];
            b0 = ArmAes.Encrypt(b0, kLast) ^ kEnd;
            b1 = ArmAes.Encrypt(b1, kLast) ^ kEnd;
            b2 = ArmAes.Encrypt(b2, kLast) ^ kEnd;
            b3 = ArmAes.Encrypt(b3, kLast) ^ kEnd;
        }
    }

    /// <summary>
    /// Decrypts four 16-byte AES blocks in parallel using interleaved hardware instructions.
    /// Requires <c>prepareDecrypt: true</c> in the constructor.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void DecryptBlocks4(
        ref Vector128<byte> b0,
        ref Vector128<byte> b1,
        ref Vector128<byte> b2,
        ref Vector128<byte> b3)
    {
        var r = rounds;
        if (X86Aes.IsSupported)
        {
            var k0 = decKeys[0];
            b0 ^= k0;
            b1 ^= k0;
            b2 ^= k0;
            b3 ^= k0;

            for (var i = 1; i < r; i++)
            {
                var ki = decKeys[i];
                b0 = X86Aes.Decrypt(b0, ki);
                b1 = X86Aes.Decrypt(b1, ki);
                b2 = X86Aes.Decrypt(b2, ki);
                b3 = X86Aes.Decrypt(b3, ki);
            }

            var kr = decKeys[r];
            b0 = X86Aes.DecryptLast(b0, kr);
            b1 = X86Aes.DecryptLast(b1, kr);
            b2 = X86Aes.DecryptLast(b2, kr);
            b3 = X86Aes.DecryptLast(b3, kr);
        }
        else
        {
            for (var i = 0; i < r - 1; i++)
            {
                var ki = decKeys[i];
                b0 = ArmAes.InverseMixColumns(ArmAes.Decrypt(b0, ki));
                b1 = ArmAes.InverseMixColumns(ArmAes.Decrypt(b1, ki));
                b2 = ArmAes.InverseMixColumns(ArmAes.Decrypt(b2, ki));
                b3 = ArmAes.InverseMixColumns(ArmAes.Decrypt(b3, ki));
            }

            var kLast = decKeys[r - 1];
            var kEnd = decKeys[r];
            b0 = ArmAes.Decrypt(b0, kLast) ^ kEnd;
            b1 = ArmAes.Decrypt(b1, kLast) ^ kEnd;
            b2 = ArmAes.Decrypt(b2, kLast) ^ kEnd;
            b3 = ArmAes.Decrypt(b3, kLast) ^ kEnd;
        }
    }

    /// <summary>
    /// Encrypts a 16-byte span into <paramref name="output"/> without heap allocation.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void EncryptBlock(scoped ReadOnlySpan<byte> input, scoped Span<byte> output)
    {
        var block = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(input));
        var encrypted = EncryptBlock(block);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(output), encrypted);
    }

    /// <summary>
    /// Decrypts a 16-byte span into <paramref name="output"/> without heap allocation.
    /// Requires <c>prepareDecrypt: true</c> in the constructor.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void DecryptBlock(scoped ReadOnlySpan<byte> input, scoped Span<byte> output)
    {
        var block = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(input));
        var decrypted = DecryptBlock(block);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(output), decrypted);
    }

    /// <summary>
    /// Securely clears all expanded encryption and decryption round keys from the stack buffer.
    /// </summary>
    public void Dispose()
    {
        SecureMemoryOperations.SecureClear(
            MemoryMarshal.AsBytes(
                MemoryMarshal.CreateSpan(ref Unsafe.As<RoundKeyBuffer, Vector128<byte>>(ref encKeys), MaxRoundKeys)));

        if (hasDecKeys)
        {
            SecureMemoryOperations.SecureClear(
                MemoryMarshal.AsBytes(
                    MemoryMarshal.CreateSpan(ref Unsafe.As<RoundKeyBuffer, Vector128<byte>>(ref decKeys), MaxRoundKeys)));
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint SubWord(uint w)
    {
        var broadcast = Vector128.Create(w).AsByte();
        if (X86Aes.IsSupported)
        {
            return X86Aes.KeygenAssist(broadcast, 0).AsUInt32().GetElement(0);
        }

        return ArmAes.Encrypt(broadcast, Vector128<byte>.Zero).AsUInt32().GetElement(0);
    }
}
#endif
