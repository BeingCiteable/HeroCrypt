using System.Runtime.CompilerServices;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Twofish;

/// <summary>
/// Pure-managed Twofish symmetric block cipher implementation (Schneier et al., 1998).
/// Supports 128-bit, 192-bit, and 256-bit keys with a 128-bit (16-byte) block size.
/// </summary>
internal sealed class TwofishCore
{
    /// <summary>
    /// Twofish block size in bytes (128 bits).
    /// </summary>
    public const int BlockSize = 16;

    /// <summary>
    /// Twofish 128-bit key size in bytes.
    /// </summary>
    public const int KeySize128 = 16;

    /// <summary>
    /// Twofish 192-bit key size in bytes.
    /// </summary>
    public const int KeySize192 = 24;

    /// <summary>
    /// Twofish 256-bit key size in bytes.
    /// </summary>
    public const int KeySize256 = 32;

    private const int SubkeyCount = 40;
    private const uint MdsGfMod = 0x169;
    private const uint RsGfMod = 0x14D;

    private static readonly byte[] Q0 = BuildQTable(isQ1: false);
    private static readonly byte[] Q1 = BuildQTable(isQ1: true);

    private static readonly uint[] Mds0 = BuildMdsTable(0x01, 0x5B, 0xEF, 0xEF);
    private static readonly uint[] Mds1 = BuildMdsTable(0xEF, 0xEF, 0x5B, 0x01);
    private static readonly uint[] Mds2 = BuildMdsTable(0x5B, 0xEF, 0x01, 0xEF);
    private static readonly uint[] Mds3 = BuildMdsTable(0x5B, 0x01, 0xEF, 0x5B);

    // 4x8 Reed-Solomon matrix over GF(2^8) with polynomial 0x14D
    private static readonly byte[,] RsMatrix =
    {
        { 0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E },
        { 0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5 },
        { 0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19 },
        { 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03 }
    };

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="TwofishCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public TwofishCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts a single 16-byte block with Twofish.
    /// </summary>
    /// <param name="plaintext">The 16-byte input block.</param>
    /// <param name="ciphertext">The 16-byte destination buffer.</param>
    /// <param name="key">The 16-, 24-, or 32-byte key.</param>
    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> key)
    {
        ValidateBlockBuffers(plaintext, ciphertext);
        ValidateKeyAndPolicy(key, EffectivePolicy);

        using var schedule = CreateSchedule(key, EffectivePolicy);
        schedule.EncryptBlock(plaintext, ciphertext);
    }

    /// <summary>
    /// Decrypts a single 16-byte block with Twofish.
    /// </summary>
    /// <param name="ciphertext">The 16-byte input block.</param>
    /// <param name="plaintext">The 16-byte destination buffer.</param>
    /// <param name="key">The 16-, 24-, or 32-byte key.</param>
    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> key)
    {
        ValidateBlockBuffers(ciphertext, plaintext);
        ValidateKeyAndPolicy(key, EffectivePolicy);

        using var schedule = CreateSchedule(key, EffectivePolicy);
        schedule.DecryptBlock(ciphertext, plaintext);
    }

    /// <summary>
    /// Creates an expanded Twofish key schedule for encrypting or decrypting multiple blocks.
    /// Callers must dispose the returned schedule to clear key material from memory.
    /// </summary>
    internal static TwofishKeySchedule CreateSchedule(ReadOnlySpan<byte> key, SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        ValidateKeyAndPolicy(key, effectivePolicy);
        return new TwofishKeySchedule(key);
    }

    private static void ValidateBlockBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length < BlockSize)
        {
            throw new ArgumentException($"Input block must be at least {BlockSize} bytes.", nameof(input));
        }

        if (output.Length < BlockSize)
        {
            throw new ArgumentException($"Output block must be at least {BlockSize} bytes.", nameof(output));
        }
    }

    private static void ValidateKeyAndPolicy(ReadOnlySpan<byte> key, SecurityPolicyOptions effectivePolicy)
    {
        if (key.Length is not (KeySize128 or KeySize192 or KeySize256))
        {
            throw new ArgumentException(
                $"Twofish key must be {KeySize128}, {KeySize192}, or {KeySize256} bytes, but was {key.Length} bytes.",
                nameof(key));
        }

        effectivePolicy.ValidateSymmetric("TWOFISH");
        effectivePolicy.ValidateKeySize("TWOFISH", key.Length * 8);
    }

    private static byte[] BuildQTable(bool isQ1)
    {
        byte[] t0 = isQ1
            ? [0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5]
            : [0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4];
        byte[] t1 = isQ1
            ? [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8]
            : [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD];
        byte[] t2 = isQ1
            ? [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF]
            : [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1];
        byte[] t3 = isQ1
            ? [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA]
            : [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA];

        var table = new byte[256];
        for (int x = 0; x < 256; x++)
        {
            int a0 = x >> 4;
            int b0 = x & 0x0F;
            int a1 = a0 ^ b0;
            int b1 = a0 ^ Ror4(b0) ^ ((a0 << 3) & 0x0F);
            int a2 = t0[a1];
            int b2 = t1[b1];
            int a3 = a2 ^ b2;
            int b3 = a2 ^ Ror4(b2) ^ ((a2 << 3) & 0x0F);
            int a4 = t2[a3];
            int b4 = t3[b3];
            table[x] = (byte)((b4 << 4) | a4);
        }

        return table;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int Ror4(int v) => ((v >> 1) | ((v & 1) << 3)) & 0x0F;

    private static uint[] BuildMdsTable(byte c0, byte c1, byte c2, byte c3)
    {
        var table = new uint[256];
        for (int i = 0; i < 256; i++)
        {
            uint b0 = GfMul((byte)i, c0, MdsGfMod);
            uint b1 = GfMul((byte)i, c1, MdsGfMod);
            uint b2 = GfMul((byte)i, c2, MdsGfMod);
            uint b3 = GfMul((byte)i, c3, MdsGfMod);
            table[i] = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
        }

        return table;
    }

    private static byte GfMul(byte a, byte b, uint modulus)
    {
        uint p = 0;
        uint aa = a;
        uint bb = b;
        for (int i = 0; i < 8; i++)
        {
            if ((bb & 1) != 0)
            {
                p ^= aa;
            }

            aa <<= 1;
            if ((aa & 0x100) != 0)
            {
                aa ^= modulus;
            }

            bb >>= 1;
        }

        return (byte)p;
    }

    private static uint ComputeRsWord(ReadOnlySpan<byte> eightBytes)
    {
        uint result = 0;
        for (int row = 0; row < 4; row++)
        {
            byte acc = 0;
            for (int col = 0; col < 8; col++)
            {
                acc ^= GfMul(RsMatrix[row, col], eightBytes[col], RsGfMod);
            }

            result |= (uint)acc << (row * 8);
        }

        return result;
    }

    private static uint HFunction(uint x, ReadOnlySpan<uint> lWords, int k)
    {
        byte y0 = (byte)x;
        byte y1 = (byte)(x >> 8);
        byte y2 = (byte)(x >> 16);
        byte y3 = (byte)(x >> 24);

        if (k == 4)
        {
            uint l3 = lWords[3];
            y0 = (byte)(Q1[y0] ^ (byte)l3);
            y1 = (byte)(Q0[y1] ^ (byte)(l3 >> 8));
            y2 = (byte)(Q0[y2] ^ (byte)(l3 >> 16));
            y3 = (byte)(Q1[y3] ^ (byte)(l3 >> 24));
        }

        if (k >= 3)
        {
            uint l2 = lWords[2];
            y0 = (byte)(Q1[y0] ^ (byte)l2);
            y1 = (byte)(Q1[y1] ^ (byte)(l2 >> 8));
            y2 = (byte)(Q0[y2] ^ (byte)(l2 >> 16));
            y3 = (byte)(Q0[y3] ^ (byte)(l2 >> 24));
        }

        uint l1 = lWords[1];
        uint l0 = lWords[0];
        y0 = Q1[Q0[Q0[y0] ^ (byte)l1] ^ (byte)l0];
        y1 = Q0[Q0[Q1[y1] ^ (byte)(l1 >> 8)] ^ (byte)(l0 >> 8)];
        y2 = Q1[Q1[Q0[y2] ^ (byte)(l1 >> 16)] ^ (byte)(l0 >> 16)];
        y3 = Q0[Q1[Q1[y3] ^ (byte)(l1 >> 24)] ^ (byte)(l0 >> 24)];

        return Mds0[y0] ^ Mds1[y1] ^ Mds2[y2] ^ Mds3[y3];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint RotateLeft(uint value, int bits) => (value << bits) | (value >> (32 - bits));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint RotateRight(uint value, int bits) => (value >> bits) | (value << (32 - bits));

    /// <summary>
    /// Expanded Twofish key schedule that securely clears subkeys and S-boxes on disposal.
    /// </summary>
    internal sealed class TwofishKeySchedule : IDisposable
    {
        private readonly uint[] subkeys = new uint[SubkeyCount];
        private readonly uint[] sBox0 = new uint[256];
        private readonly uint[] sBox1 = new uint[256];
        private readonly uint[] sBox2 = new uint[256];
        private readonly uint[] sBox3 = new uint[256];
        private bool disposed;

        internal TwofishKeySchedule(ReadOnlySpan<byte> key)
        {
            int k = key.Length / 8;
            Span<uint> me = stackalloc uint[4];
            Span<uint> mo = stackalloc uint[4];
            Span<uint> sVec = stackalloc uint[4];

            try
            {
                for (int i = 0; i < k; i++)
                {
                    me[i] = BinaryHelpers.ReadUInt32LittleEndian(key, i * 8);
                    mo[i] = BinaryHelpers.ReadUInt32LittleEndian(key, (i * 8) + 4);
                    sVec[k - 1 - i] = ComputeRsWord(key.Slice(i * 8, 8));
                }

                // Expand 40 round/whitening subkeys
                for (int i = 0; i < 20; i++)
                {
                    uint aInput = (uint)(i * 2) * 0x01010101U;
                    uint bInput = (uint)((i * 2) + 1) * 0x01010101U;
                    uint a = HFunction(aInput, me, k);
                    uint b = RotateLeft(HFunction(bInput, mo, k), 8);
                    subkeys[i * 2] = unchecked(a + b);
                    subkeys[(i * 2) + 1] = RotateLeft(unchecked(a + (2U * b)), 9);
                }

                // Precompute key-dependent S-boxes fused with MDS matrix
                for (int x = 0; x < 256; x++)
                {
                    byte y0 = (byte)x;
                    byte y1 = (byte)x;
                    byte y2 = (byte)x;
                    byte y3 = (byte)x;

                    if (k == 4)
                    {
                        uint s3 = sVec[3];
                        y0 = (byte)(Q1[y0] ^ (byte)s3);
                        y1 = (byte)(Q0[y1] ^ (byte)(s3 >> 8));
                        y2 = (byte)(Q0[y2] ^ (byte)(s3 >> 16));
                        y3 = (byte)(Q1[y3] ^ (byte)(s3 >> 24));
                    }

                    if (k >= 3)
                    {
                        uint s2 = sVec[2];
                        y0 = (byte)(Q1[y0] ^ (byte)s2);
                        y1 = (byte)(Q1[y1] ^ (byte)(s2 >> 8));
                        y2 = (byte)(Q0[y2] ^ (byte)(s2 >> 16));
                        y3 = (byte)(Q0[y3] ^ (byte)(s2 >> 24));
                    }

                    uint s1 = sVec[1];
                    uint s0 = sVec[0];
                    y0 = Q1[Q0[Q0[y0] ^ (byte)s1] ^ (byte)s0];
                    y1 = Q0[Q0[Q1[y1] ^ (byte)(s1 >> 8)] ^ (byte)(s0 >> 8)];
                    y2 = Q1[Q1[Q0[y2] ^ (byte)(s1 >> 16)] ^ (byte)(s0 >> 16)];
                    y3 = Q0[Q1[Q1[y3] ^ (byte)(s1 >> 24)] ^ (byte)(s0 >> 24)];

                    sBox0[x] = Mds0[y0];
                    sBox1[x] = Mds1[y1];
                    sBox2[x] = Mds2[y2];
                    sBox3[x] = Mds3[y3];
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(me);
                SecureMemoryOperations.SecureClear(mo);
                SecureMemoryOperations.SecureClear(sVec);
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private uint G(uint x)
            => sBox0[(byte)x]
               ^ sBox1[(byte)(x >> 8)]
               ^ sBox2[(byte)(x >> 16)]
               ^ sBox3[(byte)(x >> 24)];

        /// <summary>
        /// Encrypts a single 16-byte block using the expanded key schedule.
        /// </summary>
        internal void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            uint r0 = BinaryHelpers.ReadUInt32LittleEndian(input, 0) ^ subkeys[0];
            uint r1 = BinaryHelpers.ReadUInt32LittleEndian(input, 4) ^ subkeys[1];
            uint r2 = BinaryHelpers.ReadUInt32LittleEndian(input, 8) ^ subkeys[2];
            uint r3 = BinaryHelpers.ReadUInt32LittleEndian(input, 12) ^ subkeys[3];

            for (int r = 0; r < 16; r++)
            {
                uint t0 = G(r0);
                uint t1 = G(RotateLeft(r1, 8));
                uint f0 = unchecked(t0 + t1 + subkeys[(2 * r) + 8]);
                uint f1 = unchecked(t0 + (2U * t1) + subkeys[(2 * r) + 9]);

                r2 = RotateRight(r2 ^ f0, 1);
                r3 = RotateLeft(r3, 1) ^ f1;

                (r0, r1, r2, r3) = (r2, r3, r0, r1);
            }

            // Undo final swap and apply output whitening
            BinaryHelpers.WriteUInt32LittleEndian(output, 0, r2 ^ subkeys[4]);
            BinaryHelpers.WriteUInt32LittleEndian(output, 4, r3 ^ subkeys[5]);
            BinaryHelpers.WriteUInt32LittleEndian(output, 8, r0 ^ subkeys[6]);
            BinaryHelpers.WriteUInt32LittleEndian(output, 12, r1 ^ subkeys[7]);
        }

        /// <summary>
        /// Decrypts a single 16-byte block using the expanded key schedule.
        /// </summary>
        internal void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            uint r0 = BinaryHelpers.ReadUInt32LittleEndian(input, 0) ^ subkeys[4];
            uint r1 = BinaryHelpers.ReadUInt32LittleEndian(input, 4) ^ subkeys[5];
            uint r2 = BinaryHelpers.ReadUInt32LittleEndian(input, 8) ^ subkeys[6];
            uint r3 = BinaryHelpers.ReadUInt32LittleEndian(input, 12) ^ subkeys[7];

            for (int r = 15; r >= 0; r--)
            {
                uint t0 = G(r0);
                uint t1 = G(RotateLeft(r1, 8));
                uint f0 = unchecked(t0 + t1 + subkeys[(2 * r) + 8]);
                uint f1 = unchecked(t0 + (2U * t1) + subkeys[(2 * r) + 9]);

                r2 = RotateLeft(r2, 1) ^ f0;
                r3 = RotateRight(r3 ^ f1, 1);

                (r0, r1, r2, r3) = (r2, r3, r0, r1);
            }

            // Undo final swap and apply input whitening
            BinaryHelpers.WriteUInt32LittleEndian(output, 0, r2 ^ subkeys[0]);
            BinaryHelpers.WriteUInt32LittleEndian(output, 4, r3 ^ subkeys[1]);
            BinaryHelpers.WriteUInt32LittleEndian(output, 8, r0 ^ subkeys[2]);
            BinaryHelpers.WriteUInt32LittleEndian(output, 12, r1 ^ subkeys[3]);
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!disposed)
            {
                SecureMemoryOperations.SecureClear(subkeys);
                SecureMemoryOperations.SecureClear(sBox0);
                SecureMemoryOperations.SecureClear(sBox1);
                SecureMemoryOperations.SecureClear(sBox2);
                SecureMemoryOperations.SecureClear(sBox3);
                disposed = true;
            }
        }
    }
}
