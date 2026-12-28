using System.Runtime.CompilerServices;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.LegacyCiphers;

/// <summary>
/// Pure-managed Triple DES (3DES / DES-EDE3) symmetric block cipher implementation (FIPS 46-3).
/// Uses a 192-bit (24-byte, 168-bit effective) key and 64-bit (8-byte) block size.
/// </summary>
/// <remarks>
/// <b>Legacy Compatibility Only:</b> 3DES has a 64-bit block size vulnerable to birthday attacks
/// (Sweet32). Access is strictly blocked under Standard, Strict, and Compliance security policies
/// and is only permitted under <see cref="SecurityLevel.None"/> (e.g., <see cref="SecurityPolicy.LegacyScope"/>).
/// </remarks>
internal sealed class TripleDesCore
{
    /// <summary>
    /// 3DES block size in bytes (64 bits).
    /// </summary>
    public const int BlockSize = 8;

    /// <summary>
    /// 3DES 3-key EDE key size in bytes (192 bits / 168 effective bits).
    /// </summary>
    public const int KeySize = 24;

    private static readonly byte[] IpTable =
    [
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7
    ];

    private static readonly byte[] FpTable =
    [
        40, 8, 48, 16, 56, 24, 64, 32,
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9, 49, 17, 57, 25
    ];

    private static readonly byte[] ETable =
    [
        32, 1, 2, 3, 4, 5,
        4, 5, 6, 7, 8, 9,
        8, 9, 10, 11, 12, 13,
        12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21,
        20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29,
        28, 29, 30, 31, 32, 1
    ];

    private static readonly byte[] PTable =
    [
        16, 7, 20, 21, 29, 12, 28, 17,
        1, 15, 23, 26, 5, 18, 31, 10,
        2, 8, 24, 14, 32, 27, 3, 9,
        19, 13, 30, 6, 22, 11, 4, 25
    ];

    private static readonly byte[] Pc1Table =
    [
        57, 49, 41, 33, 25, 17, 9,
        1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27,
        19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15,
        7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29,
        21, 13, 5, 28, 20, 12, 4
    ];

    private static readonly byte[] Pc2Table =
    [
        14, 17, 11, 24, 1, 5, 3, 28,
        15, 6, 21, 10, 23, 19, 12, 4,
        26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40,
        51, 45, 33, 48, 44, 49, 39, 56,
        34, 53, 46, 42, 50, 36, 29, 32
    ];

    private static readonly byte[] KeyShifts = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

    private static readonly byte[][] SBoxes =
    [
        [
            14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
            0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
            4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
            15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13
        ],
        [
            15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
            3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
            0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
            13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9
        ],
        [
            10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
            13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
            13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
            1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12
        ],
        [
            7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
            13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
            10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
            3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14
        ],
        [
            2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
            14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
            4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
            11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3
        ],
        [
            12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
            10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
            9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
            4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13
        ],
        [
            4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
            13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
            1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
            6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12
        ],
        [
            13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
            1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
            7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
            2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11
        ]
    ];

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="TripleDesCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public TripleDesCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts a single 8-byte block with 3DES-EDE.
    /// </summary>
    /// <param name="plaintext">The 8-byte input block.</param>
    /// <param name="ciphertext">The 8-byte destination buffer.</param>
    /// <param name="key">The 24-byte 3DES key.</param>
    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> key)
    {
        ValidateBlockBuffers(plaintext, ciphertext);
        using var schedule = CreateSchedule(key, EffectivePolicy);
        schedule.EncryptBlock(plaintext, ciphertext);
    }

    /// <summary>
    /// Decrypts a single 8-byte block with 3DES-EDE.
    /// </summary>
    /// <param name="ciphertext">The 8-byte input block.</param>
    /// <param name="plaintext">The 8-byte destination buffer.</param>
    /// <param name="key">The 24-byte 3DES key.</param>
    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> key)
    {
        ValidateBlockBuffers(ciphertext, plaintext);
        using var schedule = CreateSchedule(key, EffectivePolicy);
        schedule.DecryptBlock(ciphertext, plaintext);
    }

    /// <summary>
    /// Creates an expanded 3DES key schedule for encrypting or decrypting multiple blocks.
    /// </summary>
    internal static TripleDesKeySchedule CreateSchedule(ReadOnlySpan<byte> key, SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("3DES");

        if (key.Length != KeySize)
        {
            throw new ArgumentException($"3DES key must be {KeySize} bytes, but was {key.Length} bytes.", nameof(key));
        }

        return new TripleDesKeySchedule(key);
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

    private static ulong Permute(ulong value, int inputBits, byte[] table)
    {
        ulong result = 0;
        for (int i = 0; i < table.Length; i++)
        {
            result = (result << 1) | ((value >> (inputBits - table[i])) & 1UL);
        }

        return result;
    }

    private static void ExpandDesSubkeys(ulong key64, Span<ulong> subkeys)
    {
        ulong cd = Permute(key64, 64, Pc1Table);
        uint c = (uint)((cd >> 28) & 0x0FFFFFFFUL);
        uint d = (uint)(cd & 0x0FFFFFFFUL);

        for (int round = 0; round < 16; round++)
        {
            int shift = KeyShifts[round];
            c = ((c << shift) | (c >> (28 - shift))) & 0x0FFFFFFFU;
            d = ((d << shift) | (d >> (28 - shift))) & 0x0FFFFFFFU;
            ulong combined = ((ulong)c << 28) | d;
            subkeys[round] = Permute(combined, 56, Pc2Table);
        }
    }

    private static ulong DesBlock(ulong block, ReadOnlySpan<ulong> subkeys, bool decrypt)
    {
        ulong permuted = Permute(block, 64, IpTable);
        uint left = (uint)(permuted >> 32);
        uint right = (uint)permuted;

        for (int round = 0; round < 16; round++)
        {
            ulong subkey = subkeys[decrypt ? 15 - round : round];
            uint f = Feistel(right, subkey);
            uint nextRight = left ^ f;
            left = right;
            right = nextRight;
        }

        ulong preOutput = ((ulong)right << 32) | left;
        return Permute(preOutput, 64, FpTable);
    }

    private static uint Feistel(uint right, ulong subkey)
    {
        ulong expanded = Permute(right, 32, ETable) ^ subkey;
        uint sOutput = 0;

        for (int i = 0; i < 8; i++)
        {
            int sixBits = (int)((expanded >> (42 - (i * 6))) & 0x3FUL);
            int row = ((sixBits & 0x20) >> 4) | (sixBits & 0x01);
            int col = (sixBits >> 1) & 0x0F;
            uint fourBits = SBoxes[i][(row * 16) + col];
            sOutput = (sOutput << 4) | fourBits;
        }

        return (uint)Permute(sOutput, 32, PTable);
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
    /// Expanded 3DES key schedule that securely clears subkeys on disposal.
    /// </summary>
    internal sealed class TripleDesKeySchedule : IDisposable
    {
        private readonly ulong[] k1 = new ulong[16];
        private readonly ulong[] k2 = new ulong[16];
        private readonly ulong[] k3 = new ulong[16];
        private bool disposed;

        internal TripleDesKeySchedule(ReadOnlySpan<byte> key)
        {
            ExpandDesSubkeys(ReadUInt64BigEndian(key, 0), k1);
            ExpandDesSubkeys(ReadUInt64BigEndian(key, 8), k2);
            ExpandDesSubkeys(ReadUInt64BigEndian(key, 16), k3);
        }

        /// <summary>
        /// Encrypts a single 8-byte block with 3DES-EDE.
        /// </summary>
        internal void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            ulong block = ReadUInt64BigEndian(input, 0);
            block = DesBlock(block, k1, decrypt: false);
            block = DesBlock(block, k2, decrypt: true);
            block = DesBlock(block, k3, decrypt: false);
            WriteUInt64BigEndian(output, 0, block);
        }

        /// <summary>
        /// Decrypts a single 8-byte block with 3DES-EDE.
        /// </summary>
        internal void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            ulong block = ReadUInt64BigEndian(input, 0);
            block = DesBlock(block, k3, decrypt: true);
            block = DesBlock(block, k2, decrypt: false);
            block = DesBlock(block, k1, decrypt: true);
            WriteUInt64BigEndian(output, 0, block);
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!disposed)
            {
                SecureMemoryOperations.SecureClear(k1);
                SecureMemoryOperations.SecureClear(k2);
                SecureMemoryOperations.SecureClear(k3);
                disposed = true;
            }
        }
    }
}
