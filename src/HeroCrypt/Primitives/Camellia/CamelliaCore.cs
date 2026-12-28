using System.Runtime.CompilerServices;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Camellia;

/// <summary>
/// Pure-managed Camellia symmetric block cipher implementation (RFC 3713).
/// Supports 128-bit, 192-bit, and 256-bit keys with a 128-bit (16-byte) block size.
/// </summary>
internal sealed class CamelliaCore
{
    /// <summary>
    /// Camellia block size in bytes (128 bits).
    /// </summary>
    public const int BlockSize = 16;

    /// <summary>
    /// Camellia-128 key size in bytes.
    /// </summary>
    public const int KeySize128 = 16;

    /// <summary>
    /// Camellia-192 key size in bytes.
    /// </summary>
    public const int KeySize192 = 24;

    /// <summary>
    /// Camellia-256 key size in bytes.
    /// </summary>
    public const int KeySize256 = 32;

    private const ulong Sigma1 = 0xA09E667F3BCC908BUL;
    private const ulong Sigma2 = 0xB67AE8584CAA73B2UL;
    private const ulong Sigma3 = 0xC6EF372FE94F82BEUL;
    private const ulong Sigma4 = 0x54FF53A5F1D36F1CUL;
    private const ulong Sigma5 = 0x10E527FADE682D1DUL;
    private const ulong Sigma6 = 0xB05688C2B3E6C1FDUL;

    // RFC 3713 Section 2.4 SBOX1
    private static readonly byte[] SBox1 =
    [
        112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
        35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
        134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
        166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
        139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
        223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
        20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
        254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
        170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
        16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
        135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
        82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
        233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
        120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
        114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
        64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158
    ];

    private static readonly byte[] SBox2 = BuildSBox2();
    private static readonly byte[] SBox3 = BuildSBox3();
    private static readonly byte[] SBox4 = BuildSBox4();

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="CamelliaCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public CamelliaCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts a single 16-byte block with Camellia.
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
    /// Decrypts a single 16-byte block with Camellia.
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
    /// Creates an expanded Camellia key schedule for encrypting or decrypting multiple blocks.
    /// Callers must dispose the returned schedule to clear key material from memory.
    /// </summary>
    internal static CamelliaKeySchedule CreateSchedule(ReadOnlySpan<byte> key, SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        ValidateKeyAndPolicy(key, effectivePolicy);
        return new CamelliaKeySchedule(key);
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
        string algorithmName = key.Length switch
        {
            KeySize128 => "CAMELLIA-128",
            KeySize192 => "CAMELLIA-192",
            KeySize256 => "CAMELLIA-256",
            _ => throw new ArgumentException(
                $"Camellia key must be {KeySize128}, {KeySize192}, or {KeySize256} bytes, but was {key.Length} bytes.",
                nameof(key))
        };

        effectivePolicy.ValidateSymmetric(algorithmName);
    }

    private static byte[] BuildSBox2()
    {
        var table = new byte[256];
        for (int i = 0; i < 256; i++)
        {
            byte v = SBox1[i];
            table[i] = (byte)((v << 1) | (v >> 7));
        }

        return table;
    }

    private static byte[] BuildSBox3()
    {
        var table = new byte[256];
        for (int i = 0; i < 256; i++)
        {
            byte v = SBox1[i];
            table[i] = (byte)((v >> 1) | (v << 7));
        }

        return table;
    }

    private static byte[] BuildSBox4()
    {
        var table = new byte[256];
        for (int i = 0; i < 256; i++)
        {
            int rotated = ((i << 1) | (i >> 7)) & 0xFF;
            table[i] = SBox1[rotated];
        }

        return table;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong F(ulong fIn, ulong ke)
    {
        ulong x = fIn ^ ke;
        byte t1 = SBox1[(byte)(x >> 56)];
        byte t2 = SBox2[(byte)(x >> 48)];
        byte t3 = SBox3[(byte)(x >> 40)];
        byte t4 = SBox4[(byte)(x >> 32)];
        byte t5 = SBox2[(byte)(x >> 24)];
        byte t6 = SBox3[(byte)(x >> 16)];
        byte t7 = SBox4[(byte)(x >> 8)];
        byte t8 = SBox1[(byte)x];

        byte y1 = (byte)(t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8);
        byte y2 = (byte)(t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8);
        byte y3 = (byte)(t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8);
        byte y4 = (byte)(t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7);
        byte y5 = (byte)(t1 ^ t2 ^ t6 ^ t7 ^ t8);
        byte y6 = (byte)(t2 ^ t3 ^ t5 ^ t7 ^ t8);
        byte y7 = (byte)(t3 ^ t4 ^ t5 ^ t6 ^ t8);
        byte y8 = (byte)(t1 ^ t4 ^ t5 ^ t6 ^ t7);

        return ((ulong)y1 << 56)
             | ((ulong)y2 << 48)
             | ((ulong)y3 << 40)
             | ((ulong)y4 << 32)
             | ((ulong)y5 << 24)
             | ((ulong)y6 << 16)
             | ((ulong)y7 << 8)
             | y8;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Fl(ulong flIn, ulong ke)
    {
        uint x1 = (uint)(flIn >> 32);
        uint x2 = (uint)flIn;
        uint k1 = (uint)(ke >> 32);
        uint k2 = (uint)ke;

        x2 ^= RotateLeft32(x1 & k1, 1);
        x1 ^= x2 | k2;

        return ((ulong)x1 << 32) | x2;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong FlInv(ulong flInvIn, ulong ke)
    {
        uint y1 = (uint)(flInvIn >> 32);
        uint y2 = (uint)flInvIn;
        uint k1 = (uint)(ke >> 32);
        uint k2 = (uint)ke;

        y1 ^= y2 | k2;
        y2 ^= RotateLeft32(y1 & k1, 1);

        return ((ulong)y1 << 32) | y2;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint RotateLeft32(uint value, int bits) => (value << bits) | (value >> (32 - bits));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static (ulong Hi, ulong Lo) RotateLeft128(ulong hi, ulong lo, int bits)
    {
        bits &= 127;
        if (bits == 0)
        {
            return (hi, lo);
        }

        if (bits < 64)
        {
            return ((hi << bits) | (lo >> (64 - bits)), (lo << bits) | (hi >> (64 - bits)));
        }

        if (bits == 64)
        {
            return (lo, hi);
        }

        int shift = bits - 64;
        return ((lo << shift) | (hi >> (64 - shift)), (hi << shift) | (lo >> (64 - shift)));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt64BigEndian(ReadOnlySpan<byte> source, int offset)
    {
        return ((ulong)source[offset] << 56)
             | ((ulong)source[offset + 1] << 48)
             | ((ulong)source[offset + 2] << 40)
             | ((ulong)source[offset + 3] << 32)
             | ((ulong)source[offset + 4] << 24)
             | ((ulong)source[offset + 5] << 16)
             | ((ulong)source[offset + 6] << 8)
             | source[offset + 7];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteUInt64BigEndian(Span<byte> destination, int offset, ulong value)
    {
        destination[offset] = (byte)(value >> 56);
        destination[offset + 1] = (byte)(value >> 48);
        destination[offset + 2] = (byte)(value >> 40);
        destination[offset + 3] = (byte)(value >> 32);
        destination[offset + 4] = (byte)(value >> 24);
        destination[offset + 5] = (byte)(value >> 16);
        destination[offset + 6] = (byte)(value >> 8);
        destination[offset + 7] = (byte)value;
    }

    /// <summary>
    /// Expanded Camellia key schedule that securely clears subkeys on disposal.
    /// </summary>
    internal sealed class CamelliaKeySchedule : IDisposable
    {
        private readonly bool is128Bit;
        private readonly ulong[] kw = new ulong[4];
        private readonly ulong[] k;
        private readonly ulong[] ke;
        private bool disposed;

        internal CamelliaKeySchedule(ReadOnlySpan<byte> key)
        {
            is128Bit = key.Length == KeySize128;
            k = new ulong[is128Bit ? 18 : 24];
            ke = new ulong[is128Bit ? 4 : 6];

            ulong klHi = ReadUInt64BigEndian(key, 0);
            ulong klLo = ReadUInt64BigEndian(key, 8);
            ulong krHi = 0;
            ulong krLo = 0;

            if (key.Length == KeySize192)
            {
                krHi = ReadUInt64BigEndian(key, 16);
                krLo = ~krHi;
            }
            else if (key.Length == KeySize256)
            {
                krHi = ReadUInt64BigEndian(key, 16);
                krLo = ReadUInt64BigEndian(key, 24);
            }

            // Compute KA (and KB for 192/256-bit keys) per RFC 3713 Section 2.5
            ulong d1 = klHi ^ krHi;
            ulong d2 = klLo ^ krLo;

            d2 ^= F(d1, Sigma1);
            d1 ^= F(d2, Sigma2);
            d1 ^= klHi;
            d2 ^= klLo;
            d2 ^= F(d1, Sigma3);
            d1 ^= F(d2, Sigma4);

            ulong kaHi = d1;
            ulong kaLo = d2;

            if (is128Bit)
            {
                kw[0] = klHi;
                kw[1] = klLo;

                k[0] = kaHi;
                k[1] = kaLo;

                (k[2], k[3]) = RotateLeft128(klHi, klLo, 15);
                (k[4], k[5]) = RotateLeft128(kaHi, kaLo, 15);
                (ke[0], ke[1]) = RotateLeft128(kaHi, kaLo, 30);
                (k[6], k[7]) = RotateLeft128(klHi, klLo, 45);
                (k[8], _) = RotateLeft128(kaHi, kaLo, 45);
                (_, k[9]) = RotateLeft128(klHi, klLo, 60);
                (k[10], k[11]) = RotateLeft128(kaHi, kaLo, 60);
                (ke[2], ke[3]) = RotateLeft128(klHi, klLo, 77);
                (k[12], k[13]) = RotateLeft128(klHi, klLo, 94);
                (k[14], k[15]) = RotateLeft128(kaHi, kaLo, 94);
                (k[16], k[17]) = RotateLeft128(klHi, klLo, 111);
                (kw[2], kw[3]) = RotateLeft128(kaHi, kaLo, 111);
            }
            else
            {
                d1 = kaHi ^ krHi;
                d2 = kaLo ^ krLo;
                d2 ^= F(d1, Sigma5);
                d1 ^= F(d2, Sigma6);

                ulong kbHi = d1;
                ulong kbLo = d2;

                kw[0] = klHi;
                kw[1] = klLo;

                k[0] = kbHi;
                k[1] = kbLo;

                (k[2], k[3]) = RotateLeft128(krHi, krLo, 15);
                (k[4], k[5]) = RotateLeft128(kaHi, kaLo, 15);
                (ke[0], ke[1]) = RotateLeft128(krHi, krLo, 30);
                (k[6], k[7]) = RotateLeft128(kbHi, kbLo, 30);
                (k[8], k[9]) = RotateLeft128(klHi, klLo, 45);
                (k[10], k[11]) = RotateLeft128(kaHi, kaLo, 45);
                (ke[2], ke[3]) = RotateLeft128(klHi, klLo, 60);
                (k[12], k[13]) = RotateLeft128(krHi, krLo, 60);
                (k[14], k[15]) = RotateLeft128(kbHi, kbLo, 60);
                (k[16], k[17]) = RotateLeft128(klHi, klLo, 77);
                (ke[4], ke[5]) = RotateLeft128(kaHi, kaLo, 77);
                (k[18], k[19]) = RotateLeft128(krHi, krLo, 94);
                (k[20], k[21]) = RotateLeft128(kaHi, kaLo, 94);
                (k[22], k[23]) = RotateLeft128(klHi, klLo, 111);
                (kw[2], kw[3]) = RotateLeft128(kbHi, kbLo, 111);
            }
        }

        /// <summary>
        /// Encrypts a single 16-byte block using the expanded key schedule.
        /// </summary>
        internal void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            ulong d1 = ReadUInt64BigEndian(input, 0) ^ kw[0];
            ulong d2 = ReadUInt64BigEndian(input, 8) ^ kw[1];

            // Rounds 1-6
            d2 ^= F(d1, k[0]);
            d1 ^= F(d2, k[1]);
            d2 ^= F(d1, k[2]);
            d1 ^= F(d2, k[3]);
            d2 ^= F(d1, k[4]);
            d1 ^= F(d2, k[5]);

            d1 = Fl(d1, ke[0]);
            d2 = FlInv(d2, ke[1]);

            // Rounds 7-12
            d2 ^= F(d1, k[6]);
            d1 ^= F(d2, k[7]);
            d2 ^= F(d1, k[8]);
            d1 ^= F(d2, k[9]);
            d2 ^= F(d1, k[10]);
            d1 ^= F(d2, k[11]);

            d1 = Fl(d1, ke[2]);
            d2 = FlInv(d2, ke[3]);

            // Rounds 13-18
            d2 ^= F(d1, k[12]);
            d1 ^= F(d2, k[13]);
            d2 ^= F(d1, k[14]);
            d1 ^= F(d2, k[15]);
            d2 ^= F(d1, k[16]);
            d1 ^= F(d2, k[17]);

            if (!is128Bit)
            {
                d1 = Fl(d1, ke[4]);
                d2 = FlInv(d2, ke[5]);

                // Rounds 19-24
                d2 ^= F(d1, k[18]);
                d1 ^= F(d2, k[19]);
                d2 ^= F(d1, k[20]);
                d1 ^= F(d2, k[21]);
                d2 ^= F(d1, k[22]);
                d1 ^= F(d2, k[23]);
            }

            d2 ^= kw[2];
            d1 ^= kw[3];

            WriteUInt64BigEndian(output, 0, d2);
            WriteUInt64BigEndian(output, 8, d1);
        }

        /// <summary>
        /// Decrypts a single 16-byte block using the expanded key schedule.
        /// </summary>
        internal void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            ulong d1 = ReadUInt64BigEndian(input, 0) ^ kw[2];
            ulong d2 = ReadUInt64BigEndian(input, 8) ^ kw[3];

            if (!is128Bit)
            {
                // Reverse rounds 24-19
                d2 ^= F(d1, k[23]);
                d1 ^= F(d2, k[22]);
                d2 ^= F(d1, k[21]);
                d1 ^= F(d2, k[20]);
                d2 ^= F(d1, k[19]);
                d1 ^= F(d2, k[18]);

                d1 = Fl(d1, ke[5]);
                d2 = FlInv(d2, ke[4]);
            }

            // Reverse rounds 18-13
            d2 ^= F(d1, k[17]);
            d1 ^= F(d2, k[16]);
            d2 ^= F(d1, k[15]);
            d1 ^= F(d2, k[14]);
            d2 ^= F(d1, k[13]);
            d1 ^= F(d2, k[12]);

            d1 = Fl(d1, ke[3]);
            d2 = FlInv(d2, ke[2]);

            // Reverse rounds 12-7
            d2 ^= F(d1, k[11]);
            d1 ^= F(d2, k[10]);
            d2 ^= F(d1, k[9]);
            d1 ^= F(d2, k[8]);
            d2 ^= F(d1, k[7]);
            d1 ^= F(d2, k[6]);

            d1 = Fl(d1, ke[1]);
            d2 = FlInv(d2, ke[0]);

            // Reverse rounds 6-1
            d2 ^= F(d1, k[5]);
            d1 ^= F(d2, k[4]);
            d2 ^= F(d1, k[3]);
            d1 ^= F(d2, k[2]);
            d2 ^= F(d1, k[1]);
            d1 ^= F(d2, k[0]);

            d2 ^= kw[0];
            d1 ^= kw[1];

            WriteUInt64BigEndian(output, 0, d2);
            WriteUInt64BigEndian(output, 8, d1);
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!disposed)
            {
                SecureMemoryOperations.SecureClear(kw);
                SecureMemoryOperations.SecureClear(k);
                SecureMemoryOperations.SecureClear(ke);
                disposed = true;
            }
        }
    }
}
