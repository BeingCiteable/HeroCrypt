using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.LegacyCiphers;

/// <summary>
/// Pure-managed IDEA (International Data Encryption Algorithm) symmetric block cipher implementation
/// (Lai &amp; Massey, 1991). Uses a 128-bit (16-byte) key and 64-bit (8-byte) block size.
/// </summary>
/// <remarks>
/// <b>Legacy Compatibility Only:</b> IDEA has a 64-bit block size vulnerable to birthday attacks.
/// Access is strictly blocked under Standard, Strict, and Compliance security policies
/// and is only permitted under <see cref="SecurityLevel.None"/> (e.g., <see cref="SecurityPolicy.LegacyScope"/>).
/// </remarks>
internal sealed class IdeaCore
{
    /// <summary>
    /// IDEA block size in bytes (64 bits).
    /// </summary>
    public const int BlockSize = 8;

    /// <summary>
    /// IDEA key size in bytes (128 bits).
    /// </summary>
    public const int KeySize = 16;

    private const int SubkeyCount = 52;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="IdeaCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public IdeaCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts a single 8-byte block with IDEA.
    /// </summary>
    /// <param name="plaintext">The 8-byte input block.</param>
    /// <param name="ciphertext">The 8-byte destination buffer.</param>
    /// <param name="key">The 16-byte IDEA key.</param>
    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> key)
    {
        ValidateBlockBuffers(plaintext, ciphertext);
        using var schedule = CreateSchedule(key, EffectivePolicy);
        schedule.EncryptBlock(plaintext, ciphertext);
    }

    /// <summary>
    /// Decrypts a single 8-byte block with IDEA.
    /// </summary>
    /// <param name="ciphertext">The 8-byte input block.</param>
    /// <param name="plaintext">The 8-byte destination buffer.</param>
    /// <param name="key">The 16-byte IDEA key.</param>
    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> key)
    {
        ValidateBlockBuffers(ciphertext, plaintext);
        using var schedule = CreateSchedule(key, EffectivePolicy);
        schedule.DecryptBlock(ciphertext, plaintext);
    }

    /// <summary>
    /// Creates an expanded IDEA key schedule for encrypting or decrypting multiple blocks.
    /// </summary>
    internal static IdeaKeySchedule CreateSchedule(ReadOnlySpan<byte> key, SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("IDEA");

        if (key.Length != KeySize)
        {
            throw new ArgumentException($"IDEA key must be {KeySize} bytes, but was {key.Length} bytes.", nameof(key));
        }

        return new IdeaKeySchedule(key);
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

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort Mul(ushort a, ushort b)
    {
        uint ua = a == 0 ? 65536U : a;
        uint ub = b == 0 ? 65536U : b;
        uint r = (uint)(((ulong)ua * ub) % 65537UL);
        return (ushort)(r == 65536U ? 0U : r);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort AddInv(ushort x) => unchecked((ushort)(0 - x));

    private static ushort MulInv(ushort x)
    {
        if (x <= 1)
        {
            return x;
        }

        int t0 = 1;
        int t1 = 65537 / x;
        int y = 65537 % x;
        int a = x;

        while (y != 1)
        {
            int q = a / y;
            a %= y;
            t0 = (t0 + (t1 * q)) & 0xFFFF;
            if (a == 1)
            {
                return (ushort)t0;
            }

            q = y / a;
            y %= a;
            t1 = (t1 + (t0 * q)) & 0xFFFF;
        }

        return (ushort)((65537 - t1) & 0xFFFF);
    }

    private static void RunCipher(ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<ushort> subkeys)
    {
        ushort x1 = ReadUInt16BigEndian(input, 0);
        ushort x2 = ReadUInt16BigEndian(input, 2);
        ushort x3 = ReadUInt16BigEndian(input, 4);
        ushort x4 = ReadUInt16BigEndian(input, 6);

        int idx = 0;
        for (int round = 0; round < 8; round++)
        {
            x1 = Mul(x1, subkeys[idx++]);
            x2 = unchecked((ushort)(x2 + subkeys[idx++]));
            x3 = unchecked((ushort)(x3 + subkeys[idx++]));
            x4 = Mul(x4, subkeys[idx++]);

            ushort t0 = Mul((ushort)(x1 ^ x3), subkeys[idx++]);
            ushort t1 = Mul(unchecked((ushort)((ushort)(x2 ^ x4) + t0)), subkeys[idx++]);
            ushort t2 = unchecked((ushort)(t0 + t1));

            x1 ^= t1;
            x4 ^= t2;

            ushort nextX3 = (ushort)(x2 ^ t2);
            x2 = (ushort)(x3 ^ t1);
            x3 = nextX3;
        }

        // Output transformation (undoing final inner swap of x2 and x3)
        WriteUInt16BigEndian(output, 0, Mul(x1, subkeys[48]));
        WriteUInt16BigEndian(output, 2, unchecked((ushort)(x3 + subkeys[49])));
        WriteUInt16BigEndian(output, 4, unchecked((ushort)(x2 + subkeys[50])));
        WriteUInt16BigEndian(output, 6, Mul(x4, subkeys[51]));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ushort ReadUInt16BigEndian(ReadOnlySpan<byte> source, int offset)
        => (ushort)((source[offset] << 8) | source[offset + 1]);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteUInt16BigEndian(Span<byte> destination, int offset, ushort value)
    {
        destination[offset] = (byte)(value >> 8);
        destination[offset + 1] = (byte)value;
    }

    /// <summary>
    /// Expanded IDEA key schedule that securely clears subkeys on disposal.
    /// </summary>
    internal sealed class IdeaKeySchedule : IDisposable
    {
        private readonly ushort[] encryptSubkeys = new ushort[SubkeyCount];
        private ushort[]? decryptSubkeys;
        private bool disposed;

        internal IdeaKeySchedule(ReadOnlySpan<byte> key)
        {
            for (int i = 0; i < 8; i++)
            {
                encryptSubkeys[i] = ReadUInt16BigEndian(key, i * 2);
            }

            for (int i = 8; i < SubkeyCount; i++)
            {
                int lane = i & 7;
                encryptSubkeys[i] = lane switch
                {
                    < 6 => (ushort)((encryptSubkeys[i - 7] << 9) | (encryptSubkeys[i - 6] >> 7)),
                    6 => (ushort)((encryptSubkeys[i - 7] << 9) | (encryptSubkeys[i - 14] >> 7)),
                    _ => (ushort)((encryptSubkeys[i - 15] << 9) | (encryptSubkeys[i - 14] >> 7))
                };
            }
        }

        private ushort[] GetDecryptSubkeys()
        {
            if (decryptSubkeys != null)
            {
                return decryptSubkeys;
            }

            var d = new ushort[SubkeyCount];
            var e = encryptSubkeys;

            d[0] = MulInv(e[48]);
            d[1] = AddInv(e[49]);
            d[2] = AddInv(e[50]);
            d[3] = MulInv(e[51]);

            for (int r = 1; r < 8; r++)
            {
                int src = 48 - (6 * r);
                int dst = 6 * r;
                d[dst - 2] = e[src + 4];
                d[dst - 1] = e[src + 5];
                d[dst] = MulInv(e[src]);
                d[dst + 1] = AddInv(e[src + 2]);
                d[dst + 2] = AddInv(e[src + 1]);
                d[dst + 3] = MulInv(e[src + 3]);
            }

            d[46] = e[4];
            d[47] = e[5];
            d[48] = MulInv(e[0]);
            d[49] = AddInv(e[1]);
            d[50] = AddInv(e[2]);
            d[51] = MulInv(e[3]);

            decryptSubkeys = d;
            return d;
        }

        /// <summary>
        /// Encrypts a single 8-byte block with IDEA.
        /// </summary>
        internal void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            RunCipher(input, output, encryptSubkeys);
        }

        /// <summary>
        /// Decrypts a single 8-byte block with IDEA.
        /// </summary>
        internal void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            RunCipher(input, output, GetDecryptSubkeys());
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!disposed)
            {
                SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(encryptSubkeys.AsSpan()));
                if (decryptSubkeys != null)
                {
                    SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(decryptSubkeys.AsSpan()));
                }

                disposed = true;
            }
        }
    }
}
