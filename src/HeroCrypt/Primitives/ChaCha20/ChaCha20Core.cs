using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using HeroCrypt.Security;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif

namespace HeroCrypt.Primitives.ChaCha20;

/// <summary>
/// High-performance ChaCha20 stream cipher implementation.
/// Implements RFC 8439 with AVX2 (8-block parallel), SSE2/SSSE3 (1-block), and register-unrolled scalar paths.
/// </summary>
internal sealed class ChaCha20Core
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the ChaCha20Core class.
    /// </summary>
    /// <param name="policy">Security policy options.</param>
    public ChaCha20Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    private const uint Const0 = 0x61707865u;
    private const uint Const1 = 0x3320646eu;
    private const uint Const2 = 0x79622d32u;
    private const uint Const3 = 0x6b206574u;

#if NET8_0_OR_GREATER
    private static readonly Vector256<byte> Rot16Mask256 = Vector256.Create(
        (byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);

    private static readonly Vector256<byte> Rot8Mask256 = Vector256.Create(
        (byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);

    private static readonly Vector128<byte> Rot16Mask128 = Vector128.Create(
        (byte)2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);

    private static readonly Vector128<byte> Rot8Mask128 = Vector128.Create(
        (byte)3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);

    private static readonly Vector256<uint> CounterOffsets256 = Vector256.Create(0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u);
#endif

    /// <summary>Key size in bytes.</summary>
    public const int KEY_SIZE = 32;

    /// <summary>Nonce size in bytes.</summary>
    public const int NONCE_SIZE = 12;

    /// <summary>Block size in bytes.</summary>
    public const int BLOCK_SIZE = 64;

    /// <summary>Checks if hardware acceleration is available.</summary>
    public bool IsHardwareAccelerated =>
#if NET8_0_OR_GREATER
        Avx2.IsSupported || Sse2.IsSupported;
#else
        false;
#endif

    /// <summary>
    /// Encrypts or decrypts data using ChaCha20.
    /// </summary>
    public void Transform(Span<byte> output, ReadOnlySpan<byte> input, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce, uint counter = 0)
    {
        TransformStatic(output, input, key, nonce, counter);
    }

    /// <summary>
    /// Stateless zero-allocation ChaCha20 stream transform.
    /// </summary>
    internal static void TransformStatic(Span<byte> output, ReadOnlySpan<byte> input, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce, uint counter = 0)
    {
        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }

        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes", nameof(nonce));
        }

        if (output.Length < input.Length)
        {
            throw new ArgumentException("Output buffer too small", nameof(output));
        }

        if (input.IsEmpty)
        {
            return;
        }

        // Preflight the entire request before touching the caller's output. The
        // last allowed IETF ChaCha20 block uses counter uint.MaxValue; wrapping
        // would reuse counter 0 with the same key and nonce.
        if (counter + (ulong)((input.Length - 1) / BLOCK_SIZE) > uint.MaxValue)
        {
            throw new CryptographicException("ChaCha20 counter overflow: requested input exceeds the remaining counter space.");
        }

        uint k0 = ReadUInt32LE(key, 0);
        uint k1 = ReadUInt32LE(key, 4);
        uint k2 = ReadUInt32LE(key, 8);
        uint k3 = ReadUInt32LE(key, 12);
        uint k4 = ReadUInt32LE(key, 16);
        uint k5 = ReadUInt32LE(key, 20);
        uint k6 = ReadUInt32LE(key, 24);
        uint k7 = ReadUInt32LE(key, 28);
        uint n0 = ReadUInt32LE(nonce, 0);
        uint n1 = ReadUInt32LE(nonce, 4);
        uint n2 = ReadUInt32LE(nonce, 8);

        TransformLoaded(output, input, k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter);
    }

    /// <summary>
    /// Fused zero-allocation helper for RFC 8439 ChaCha20-Poly1305:
    /// derives the 32-byte Poly1305 one-time key from block 0 and transforms <paramref name="input"/>
    /// starting at block 1 with a single key/nonce load.
    /// </summary>
    internal static void GeneratePolyKeyAndTransform(
        Span<byte> polyKey32,
        Span<byte> output,
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce)
    {
        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }

        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes", nameof(nonce));
        }

        if (polyKey32.Length < 32)
        {
            throw new ArgumentException("Poly1305 key buffer must be at least 32 bytes", nameof(polyKey32));
        }

        if (output.Length < input.Length)
        {
            throw new ArgumentException("Output buffer too small", nameof(output));
        }

        if (!input.IsEmpty && 1UL + (ulong)((input.Length - 1) / BLOCK_SIZE) > uint.MaxValue)
        {
            throw new CryptographicException("ChaCha20 counter overflow: requested input exceeds the remaining counter space.");
        }

        uint k0 = ReadUInt32LE(key, 0);
        uint k1 = ReadUInt32LE(key, 4);
        uint k2 = ReadUInt32LE(key, 8);
        uint k3 = ReadUInt32LE(key, 12);
        uint k4 = ReadUInt32LE(key, 16);
        uint k5 = ReadUInt32LE(key, 20);
        uint k6 = ReadUInt32LE(key, 24);
        uint k7 = ReadUInt32LE(key, 28);
        uint n0 = ReadUInt32LE(nonce, 0);
        uint n1 = ReadUInt32LE(nonce, 4);
        uint n2 = ReadUInt32LE(nonce, 8);

#if NET8_0_OR_GREATER
        if (Avx2.IsSupported && BitConverter.IsLittleEndian && input.Length >= 7 * BLOCK_SIZE)
        {
            // Compute block 0 (Poly1305 key) + blocks 1..7 (448 B payload) in one 8-block AVX2 pass.
            Compute8BlocksAvx2(
                k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter: 0,
                out var u0a, out var u1a, out var u2a, out var u3a,
                out var u0b, out var u1b, out var u2b, out var u3b,
                out var u0c, out var u1c, out var u2c, out var u3c,
                out var u0d, out var u1d, out var u2d, out var u3d);

            ref byte keyRef = ref MemoryMarshal.GetReference(polyKey32);
            Unsafe.WriteUnaligned(ref keyRef, u0a.GetLower());
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref keyRef, 16), u0b.GetLower());

            ref byte inRef = ref MemoryMarshal.GetReference(input);
            ref byte outRef = ref MemoryMarshal.GetReference(output);

            // Blocks 1..3 (lower 128-bit lanes)
            XorStoreBlock(ref outRef, ref inRef, 0, u1a.GetLower(), u1b.GetLower(), u1c.GetLower(), u1d.GetLower());
            XorStoreBlock(ref outRef, ref inRef, 64, u2a.GetLower(), u2b.GetLower(), u2c.GetLower(), u2d.GetLower());
            XorStoreBlock(ref outRef, ref inRef, 128, u3a.GetLower(), u3b.GetLower(), u3c.GetLower(), u3d.GetLower());

            // Blocks 4..7 (upper 128-bit lanes)
            XorStoreBlock(ref outRef, ref inRef, 192, u0a.GetUpper(), u0b.GetUpper(), u0c.GetUpper(), u0d.GetUpper());
            XorStoreBlock(ref outRef, ref inRef, 256, u1a.GetUpper(), u1b.GetUpper(), u1c.GetUpper(), u1d.GetUpper());
            XorStoreBlock(ref outRef, ref inRef, 320, u2a.GetUpper(), u2b.GetUpper(), u2c.GetUpper(), u2d.GetUpper());
            XorStoreBlock(ref outRef, ref inRef, 384, u3a.GetUpper(), u3b.GetUpper(), u3c.GetUpper(), u3d.GetUpper());

            if (input.Length > 7 * BLOCK_SIZE)
            {
                TransformLoaded(
                    output[(7 * BLOCK_SIZE)..],
                    input[(7 * BLOCK_SIZE)..],
                    k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2,
                    counter: 8);
            }

            return;
        }
#endif

        Span<byte> keyBlock = stackalloc byte[BLOCK_SIZE];
        try
        {
            GenerateBlockLoaded(keyBlock, k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter: 0);
            keyBlock[..32].CopyTo(polyKey32);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyBlock);
        }

        if (!input.IsEmpty)
        {
            TransformLoaded(output, input, k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter: 1);
        }
    }

    /// <summary>
    /// Generates a single 64-byte ChaCha20 keystream block for the given key, nonce, and counter.
    /// Used for RFC 8439 Poly1305 one-time key derivation (counter = 0).
    /// </summary>
    internal static void GenerateBlock(Span<byte> output, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter = 0)
    {
        if (output.Length < BLOCK_SIZE)
        {
            throw new ArgumentException($"Output must be at least {BLOCK_SIZE} bytes", nameof(output));
        }

        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }

        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes", nameof(nonce));
        }

        uint k0 = ReadUInt32LE(key, 0);
        uint k1 = ReadUInt32LE(key, 4);
        uint k2 = ReadUInt32LE(key, 8);
        uint k3 = ReadUInt32LE(key, 12);
        uint k4 = ReadUInt32LE(key, 16);
        uint k5 = ReadUInt32LE(key, 20);
        uint k6 = ReadUInt32LE(key, 24);
        uint k7 = ReadUInt32LE(key, 28);
        uint n0 = ReadUInt32LE(nonce, 0);
        uint n1 = ReadUInt32LE(nonce, 4);
        uint n2 = ReadUInt32LE(nonce, 8);

        GenerateBlockLoaded(output, k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter);
    }

    /// <summary>
    /// Generates a keystream block from an explicit 16-word state.
    /// </summary>
    public void GenerateKeystream(Span<byte> output, ReadOnlySpan<uint> state)
    {
        if (output.Length < BLOCK_SIZE)
        {
            throw new ArgumentException($"Output must be at least {BLOCK_SIZE} bytes", nameof(output));
        }

        if (state.Length != 16)
        {
            throw new ArgumentException("State must contain exactly 16 words", nameof(state));
        }

        GenerateBlockLoaded(
            output,
            state[4], state[5], state[6], state[7],
            state[8], state[9], state[10], state[11],
            state[13], state[14], state[15],
            state[12],
            state[0], state[1], state[2], state[3]);
    }

    private static void TransformLoaded(
        Span<byte> output, ReadOnlySpan<byte> input,
        uint k0, uint k1, uint k2, uint k3, uint k4, uint k5, uint k6, uint k7,
        uint n0, uint n1, uint n2, uint counter)
    {
        int offset = 0;
        int remaining = input.Length;

#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            ref byte inRef = ref MemoryMarshal.GetReference(input);
            ref byte outRef = ref MemoryMarshal.GetReference(output);

            if (Avx2.IsSupported)
            {
                while (remaining >= 8 * BLOCK_SIZE)
                {
                    Compute8BlocksAvx2(
                        k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter,
                        out var u0a, out var u1a, out var u2a, out var u3a,
                        out var u0b, out var u1b, out var u2b, out var u3b,
                        out var u0c, out var u1c, out var u2c, out var u3c,
                        out var u0d, out var u1d, out var u2d, out var u3d);

                    XorStoreBlock(ref outRef, ref inRef, offset, u0a.GetLower(), u0b.GetLower(), u0c.GetLower(), u0d.GetLower());
                    XorStoreBlock(ref outRef, ref inRef, offset + 64, u1a.GetLower(), u1b.GetLower(), u1c.GetLower(), u1d.GetLower());
                    XorStoreBlock(ref outRef, ref inRef, offset + 128, u2a.GetLower(), u2b.GetLower(), u2c.GetLower(), u2d.GetLower());
                    XorStoreBlock(ref outRef, ref inRef, offset + 192, u3a.GetLower(), u3b.GetLower(), u3c.GetLower(), u3d.GetLower());
                    XorStoreBlock(ref outRef, ref inRef, offset + 256, u0a.GetUpper(), u0b.GetUpper(), u0c.GetUpper(), u0d.GetUpper());
                    XorStoreBlock(ref outRef, ref inRef, offset + 320, u1a.GetUpper(), u1b.GetUpper(), u1c.GetUpper(), u1d.GetUpper());
                    XorStoreBlock(ref outRef, ref inRef, offset + 384, u2a.GetUpper(), u2b.GetUpper(), u2c.GetUpper(), u2d.GetUpper());
                    XorStoreBlock(ref outRef, ref inRef, offset + 448, u3a.GetUpper(), u3b.GetUpper(), u3c.GetUpper(), u3d.GetUpper());

                    offset += 8 * BLOCK_SIZE;
                    remaining -= 8 * BLOCK_SIZE;
                    counter += 8;
                }
            }

            if (Sse2.IsSupported)
            {
                var init0 = Vector128.Create(Const0, Const1, Const2, Const3);
                var init1 = Vector128.Create(k0, k1, k2, k3);
                var init2 = Vector128.Create(k4, k5, k6, k7);

                while (remaining >= BLOCK_SIZE)
                {
                    var init3 = Vector128.Create(counter, n0, n1, n2);
                    ComputeBlockSse2(init0, init1, init2, init3, out var r0, out var r1, out var r2, out var r3);
                    XorStoreBlock(ref outRef, ref inRef, offset, r0, r1, r2, r3);

                    offset += BLOCK_SIZE;
                    remaining -= BLOCK_SIZE;
                    if (remaining > 0)
                    {
                        counter++;
                    }
                }

                if (remaining > 0)
                {
                    Span<byte> tail = stackalloc byte[BLOCK_SIZE];
                    try
                    {
                        var init3 = Vector128.Create(counter, n0, n1, n2);
                        ComputeBlockSse2(init0, init1, init2, init3, out var r0, out var r1, out var r2, out var r3);
                        ref byte tailRef = ref MemoryMarshal.GetReference(tail);
                        Unsafe.WriteUnaligned(ref tailRef, r0);
                        Unsafe.WriteUnaligned(ref Unsafe.Add(ref tailRef, 16), r1);
                        Unsafe.WriteUnaligned(ref Unsafe.Add(ref tailRef, 32), r2);
                        Unsafe.WriteUnaligned(ref Unsafe.Add(ref tailRef, 48), r3);
                        for (int i = 0; i < remaining; i++)
                        {
                            output[offset + i] = (byte)(input[offset + i] ^ tail[i]);
                        }
                    }
                    finally
                    {
                        SecureMemoryOperations.SecureClear(tail);
                    }
                }

                return;
            }
        }
#endif

        Span<byte> keystream = stackalloc byte[BLOCK_SIZE];
        try
        {
            while (remaining >= BLOCK_SIZE)
            {
                GenerateBlockScalar(keystream, k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter, Const0, Const1, Const2, Const3);
                var inSlice = input.Slice(offset, BLOCK_SIZE);
                var outSlice = output.Slice(offset, BLOCK_SIZE);
                XorBlockScalar(outSlice, inSlice, keystream);

                offset += BLOCK_SIZE;
                remaining -= BLOCK_SIZE;
                if (remaining > 0)
                {
                    counter++;
                }
            }

            if (remaining > 0)
            {
                GenerateBlockScalar(keystream, k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter, Const0, Const1, Const2, Const3);
                for (int i = 0; i < remaining; i++)
                {
                    output[offset + i] = (byte)(input[offset + i] ^ keystream[i]);
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keystream);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GenerateBlockLoaded(
        Span<byte> output,
        uint k0, uint k1, uint k2, uint k3, uint k4, uint k5, uint k6, uint k7,
        uint n0, uint n1, uint n2, uint counter,
        uint c0 = Const0, uint c1 = Const1, uint c2 = Const2, uint c3 = Const3)
    {
#if NET8_0_OR_GREATER
        if (Sse2.IsSupported && BitConverter.IsLittleEndian)
        {
            var init0 = Vector128.Create(c0, c1, c2, c3);
            var init1 = Vector128.Create(k0, k1, k2, k3);
            var init2 = Vector128.Create(k4, k5, k6, k7);
            var init3 = Vector128.Create(counter, n0, n1, n2);
            ComputeBlockSse2(init0, init1, init2, init3, out var r0, out var r1, out var r2, out var r3);
            ref byte outRef = ref MemoryMarshal.GetReference(output);
            Unsafe.WriteUnaligned(ref outRef, r0);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref outRef, 16), r1);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref outRef, 32), r2);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref outRef, 48), r3);
            return;
        }
#endif
        GenerateBlockScalar(output, k0, k1, k2, k3, k4, k5, k6, k7, n0, n1, n2, counter, c0, c1, c2, c3);
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorStoreBlock(
        ref byte outRef, ref byte inRef, int offset,
        Vector128<uint> r0, Vector128<uint> r1, Vector128<uint> r2, Vector128<uint> r3)
    {
        var i0 = Unsafe.ReadUnaligned<Vector128<uint>>(ref Unsafe.Add(ref inRef, offset));
        var i1 = Unsafe.ReadUnaligned<Vector128<uint>>(ref Unsafe.Add(ref inRef, offset + 16));
        var i2 = Unsafe.ReadUnaligned<Vector128<uint>>(ref Unsafe.Add(ref inRef, offset + 32));
        var i3 = Unsafe.ReadUnaligned<Vector128<uint>>(ref Unsafe.Add(ref inRef, offset + 48));

        Unsafe.WriteUnaligned(ref Unsafe.Add(ref outRef, offset), i0 ^ r0);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref outRef, offset + 16), i1 ^ r1);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref outRef, offset + 32), i2 ^ r2);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref outRef, offset + 48), i3 ^ r3);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ComputeBlockSse2(
        Vector128<uint> init0, Vector128<uint> init1, Vector128<uint> init2, Vector128<uint> init3,
        out Vector128<uint> r0, out Vector128<uint> r1, out Vector128<uint> r2, out Vector128<uint> r3)
    {
        r0 = init0; r1 = init1; r2 = init2; r3 = init3;

        for (int i = 0; i < 10; i++)
        {
            // Column round
            r0 = Sse2.Add(r0, r1); r3 = RotL16Sse(r3 ^ r0);
            r2 = Sse2.Add(r2, r3); r1 = Sse2.ShiftLeftLogical(r1 ^ r2, 12) | Sse2.ShiftRightLogical(r1 ^ r2, 20);
            r0 = Sse2.Add(r0, r1); r3 = RotL8Sse(r3 ^ r0);
            r2 = Sse2.Add(r2, r3); r1 = Sse2.ShiftLeftLogical(r1 ^ r2, 7) | Sse2.ShiftRightLogical(r1 ^ r2, 25);

            // Diagonalize
            r1 = Sse2.Shuffle(r1, 0x39);
            r2 = Sse2.Shuffle(r2, 0x4E);
            r3 = Sse2.Shuffle(r3, 0x93);

            // Diagonal round
            r0 = Sse2.Add(r0, r1); r3 = RotL16Sse(r3 ^ r0);
            r2 = Sse2.Add(r2, r3); r1 = Sse2.ShiftLeftLogical(r1 ^ r2, 12) | Sse2.ShiftRightLogical(r1 ^ r2, 20);
            r0 = Sse2.Add(r0, r1); r3 = RotL8Sse(r3 ^ r0);
            r2 = Sse2.Add(r2, r3); r1 = Sse2.ShiftLeftLogical(r1 ^ r2, 7) | Sse2.ShiftRightLogical(r1 ^ r2, 25);

            // Undo diagonalize
            r1 = Sse2.Shuffle(r1, 0x93);
            r2 = Sse2.Shuffle(r2, 0x4E);
            r3 = Sse2.Shuffle(r3, 0x39);
        }

        r0 = Sse2.Add(r0, init0);
        r1 = Sse2.Add(r1, init1);
        r2 = Sse2.Add(r2, init2);
        r3 = Sse2.Add(r3, init3);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<uint> RotL16Sse(Vector128<uint> x) =>
        Ssse3.IsSupported
            ? Ssse3.Shuffle(x.AsByte(), Rot16Mask128).AsUInt32()
            : Sse2.ShiftLeftLogical(x, 16) | Sse2.ShiftRightLogical(x, 16);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<uint> RotL8Sse(Vector128<uint> x) =>
        Ssse3.IsSupported
            ? Ssse3.Shuffle(x.AsByte(), Rot8Mask128).AsUInt32()
            : Sse2.ShiftLeftLogical(x, 8) | Sse2.ShiftRightLogical(x, 24);

    private static void Compute8BlocksAvx2(
        uint k0, uint k1, uint k2, uint k3, uint k4, uint k5, uint k6, uint k7,
        uint n0, uint n1, uint n2, uint counter,
        out Vector256<uint> u0a, out Vector256<uint> u1a, out Vector256<uint> u2a, out Vector256<uint> u3a,
        out Vector256<uint> u0b, out Vector256<uint> u1b, out Vector256<uint> u2b, out Vector256<uint> u3b,
        out Vector256<uint> u0c, out Vector256<uint> u1c, out Vector256<uint> u2c, out Vector256<uint> u3c,
        out Vector256<uint> u0d, out Vector256<uint> u1d, out Vector256<uint> u2d, out Vector256<uint> u3d)
    {
        var i0 = Vector256.Create(Const0);
        var i1 = Vector256.Create(Const1);
        var i2 = Vector256.Create(Const2);
        var i3 = Vector256.Create(Const3);
        var i4 = Vector256.Create(k0);
        var i5 = Vector256.Create(k1);
        var i6 = Vector256.Create(k2);
        var i7 = Vector256.Create(k3);
        var i8 = Vector256.Create(k4);
        var i9 = Vector256.Create(k5);
        var i10 = Vector256.Create(k6);
        var i11 = Vector256.Create(k7);
        var i12 = Avx2.Add(Vector256.Create(counter), CounterOffsets256);
        var i13 = Vector256.Create(n0);
        var i14 = Vector256.Create(n1);
        var i15 = Vector256.Create(n2);

        Vector256<uint> v0 = i0, v1 = i1, v2 = i2, v3 = i3;
        Vector256<uint> v4 = i4, v5 = i5, v6 = i6, v7 = i7;
        Vector256<uint> v8 = i8, v9 = i9, v10 = i10, v11 = i11;
        Vector256<uint> v12 = i12, v13 = i13, v14 = i14, v15 = i15;

        var rot16 = Rot16Mask256;
        var rot8 = Rot8Mask256;

        for (int r = 0; r < 10; r++)
        {
            QrAvx2(ref v0, ref v4, ref v8, ref v12, rot16, rot8);
            QrAvx2(ref v1, ref v5, ref v9, ref v13, rot16, rot8);
            QrAvx2(ref v2, ref v6, ref v10, ref v14, rot16, rot8);
            QrAvx2(ref v3, ref v7, ref v11, ref v15, rot16, rot8);

            QrAvx2(ref v0, ref v5, ref v10, ref v15, rot16, rot8);
            QrAvx2(ref v1, ref v6, ref v11, ref v12, rot16, rot8);
            QrAvx2(ref v2, ref v7, ref v8, ref v13, rot16, rot8);
            QrAvx2(ref v3, ref v4, ref v9, ref v14, rot16, rot8);
        }

        v0 = Avx2.Add(v0, i0); v1 = Avx2.Add(v1, i1); v2 = Avx2.Add(v2, i2); v3 = Avx2.Add(v3, i3);
        v4 = Avx2.Add(v4, i4); v5 = Avx2.Add(v5, i5); v6 = Avx2.Add(v6, i6); v7 = Avx2.Add(v7, i7);
        v8 = Avx2.Add(v8, i8); v9 = Avx2.Add(v9, i9); v10 = Avx2.Add(v10, i10); v11 = Avx2.Add(v11, i11);
        v12 = Avx2.Add(v12, i12); v13 = Avx2.Add(v13, i13); v14 = Avx2.Add(v14, i14); v15 = Avx2.Add(v15, i15);

        Transpose4x8(v0, v1, v2, v3, out u0a, out u1a, out u2a, out u3a);
        Transpose4x8(v4, v5, v6, v7, out u0b, out u1b, out u2b, out u3b);
        Transpose4x8(v8, v9, v10, v11, out u0c, out u1c, out u2c, out u3c);
        Transpose4x8(v12, v13, v14, v15, out u0d, out u1d, out u2d, out u3d);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QrAvx2(
        ref Vector256<uint> a, ref Vector256<uint> b, ref Vector256<uint> c, ref Vector256<uint> d,
        Vector256<byte> rot16, Vector256<byte> rot8)
    {
        a = Avx2.Add(a, b);
        d = Avx2.Shuffle(Avx2.Xor(d, a).AsByte(), rot16).AsUInt32();
        c = Avx2.Add(c, d);
        var b1 = Avx2.Xor(b, c);
        b = Avx2.Or(Avx2.ShiftLeftLogical(b1, 12), Avx2.ShiftRightLogical(b1, 20));
        a = Avx2.Add(a, b);
        d = Avx2.Shuffle(Avx2.Xor(d, a).AsByte(), rot8).AsUInt32();
        c = Avx2.Add(c, d);
        var b2 = Avx2.Xor(b, c);
        b = Avx2.Or(Avx2.ShiftLeftLogical(b2, 7), Avx2.ShiftRightLogical(b2, 25));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Transpose4x8(
        Vector256<uint> w0, Vector256<uint> w1, Vector256<uint> w2, Vector256<uint> w3,
        out Vector256<uint> r0, out Vector256<uint> r1, out Vector256<uint> r2, out Vector256<uint> r3)
    {
        var t0 = Avx2.UnpackLow(w0, w1).AsUInt64();
        var t1 = Avx2.UnpackHigh(w0, w1).AsUInt64();
        var t2 = Avx2.UnpackLow(w2, w3).AsUInt64();
        var t3 = Avx2.UnpackHigh(w2, w3).AsUInt64();

        r0 = Avx2.UnpackLow(t0, t2).AsUInt32();
        r1 = Avx2.UnpackHigh(t0, t2).AsUInt32();
        r2 = Avx2.UnpackLow(t1, t3).AsUInt32();
        r3 = Avx2.UnpackHigh(t1, t3).AsUInt32();
    }
#endif

    private static void GenerateBlockScalar(
        Span<byte> output,
        uint k0, uint k1, uint k2, uint k3, uint k4, uint k5, uint k6, uint k7,
        uint n0, uint n1, uint n2, uint counter,
        uint c0, uint c1, uint c2, uint c3)
    {
        uint x0 = c0, x1 = c1, x2 = c2, x3 = c3;
        uint x4 = k0, x5 = k1, x6 = k2, x7 = k3;
        uint x8 = k4, x9 = k5, x10 = k6, x11 = k7;
        uint x12 = counter, x13 = n0, x14 = n1, x15 = n2;

        for (int i = 0; i < 10; i++)
        {
            Qr(ref x0, ref x4, ref x8, ref x12);
            Qr(ref x1, ref x5, ref x9, ref x13);
            Qr(ref x2, ref x6, ref x10, ref x14);
            Qr(ref x3, ref x7, ref x11, ref x15);

            Qr(ref x0, ref x5, ref x10, ref x15);
            Qr(ref x1, ref x6, ref x11, ref x12);
            Qr(ref x2, ref x7, ref x8, ref x13);
            Qr(ref x3, ref x4, ref x9, ref x14);
        }

        WriteUInt32LE(output, 0, x0 + c0);
        WriteUInt32LE(output, 4, x1 + c1);
        WriteUInt32LE(output, 8, x2 + c2);
        WriteUInt32LE(output, 12, x3 + c3);
        WriteUInt32LE(output, 16, x4 + k0);
        WriteUInt32LE(output, 20, x5 + k1);
        WriteUInt32LE(output, 24, x6 + k2);
        WriteUInt32LE(output, 28, x7 + k3);
        WriteUInt32LE(output, 32, x8 + k4);
        WriteUInt32LE(output, 36, x9 + k5);
        WriteUInt32LE(output, 40, x10 + k6);
        WriteUInt32LE(output, 44, x11 + k7);
        WriteUInt32LE(output, 48, x12 + counter);
        WriteUInt32LE(output, 52, x13 + n0);
        WriteUInt32LE(output, 56, x14 + n1);
        WriteUInt32LE(output, 60, x15 + n2);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Qr(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a += b; d = BitOperations.RotateLeft(d ^ a, 16);
        c += d; b = BitOperations.RotateLeft(b ^ c, 12);
        a += b; d = BitOperations.RotateLeft(d ^ a, 8);
        c += d; b = BitOperations.RotateLeft(b ^ c, 7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBlockScalar(Span<byte> output, ReadOnlySpan<byte> input, ReadOnlySpan<byte> keystream)
    {
        var outU64 = MemoryMarshal.Cast<byte, ulong>(output[..BLOCK_SIZE]);
        var inU64 = MemoryMarshal.Cast<byte, ulong>(input[..BLOCK_SIZE]);
        var ksU64 = MemoryMarshal.Cast<byte, ulong>(keystream[..BLOCK_SIZE]);
        outU64[0] = inU64[0] ^ ksU64[0];
        outU64[1] = inU64[1] ^ ksU64[1];
        outU64[2] = inU64[2] ^ ksU64[2];
        outU64[3] = inU64[3] ^ ksU64[3];
        outU64[4] = inU64[4] ^ ksU64[4];
        outU64[5] = inU64[5] ^ ksU64[5];
        outU64[6] = inU64[6] ^ ksU64[6];
        outU64[7] = inU64[7] ^ ksU64[7];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ReadUInt32LE(ReadOnlySpan<byte> source, int offset) =>
        (uint)(source[offset] | (source[offset + 1] << 8) | (source[offset + 2] << 16) | (source[offset + 3] << 24));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteUInt32LE(Span<byte> dest, int offset, uint value)
    {
        dest[offset] = (byte)value;
        dest[offset + 1] = (byte)(value >> 8);
        dest[offset + 2] = (byte)(value >> 16);
        dest[offset + 3] = (byte)(value >> 24);
    }

    /// <summary>
    /// Seeks to a specific position in the stream.
    /// </summary>
    public void Seek(Span<uint> state, long position)
    {
#if NETSTANDARD
        if (position < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(position));
        }
#else
        ArgumentOutOfRangeException.ThrowIfNegative(position);
#endif

        long blockNumber = position / BLOCK_SIZE;
        if (blockNumber > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(position), "Position exceeds the 32-bit ChaCha20 counter space.");
        }

        state[12] = (uint)blockNumber;
    }

    /// <summary>
    /// Gets the current position in the stream.
    /// </summary>
    public long GetPosition(ReadOnlySpan<uint> state)
    {
        return (long)state[12] * BLOCK_SIZE;
    }
}
