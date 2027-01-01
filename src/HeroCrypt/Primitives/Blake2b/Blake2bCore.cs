using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
#endif
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Blake2b;

/// <summary>
/// Blake2b cryptographic hash function implementation.
/// Implements RFC 7693 specification.
/// </summary>
internal sealed class Blake2bCore
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="Blake2bCore"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public Blake2bCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }
    private const ulong Iv0 = 0x6a09e667f3bcc908UL;
    private const ulong Iv1 = 0xbb67ae8584caa73bUL;
    private const ulong Iv2 = 0x3c6ef372fe94f82bUL;
    private const ulong Iv3 = 0xa54ff53a5f1d36f1UL;
    private const ulong Iv4 = 0x510e527fade682d1UL;
    private const ulong Iv5 = 0x9b05688c2b3e6c1fUL;
    private const ulong Iv6 = 0x1f83d9abfb41bd6bUL;
    private const ulong Iv7 = 0x5be0cd19137e2179UL;

    /// <summary>
    /// Blake2b initialization vectors (first 64 bits of the fractional parts of the square roots of the first 8 primes).
    /// </summary>
    public static readonly ulong[] Blake2bIv =
    [
        Iv0, Iv1, Iv2, Iv3, Iv4, Iv5, Iv6, Iv7
    ];

    /// <summary>
    /// Blake2b message schedule permutation table.
    /// </summary>
    public static readonly byte[,] Blake2bSigma = new byte[10, 16]
    {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
        { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
        { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
        { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
        { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
        { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
        { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
        { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
        { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
        { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
    };

    /// <summary>
    /// Blake2b parameter block structure containing algorithm configuration
    /// </summary>
    public struct Blake2bParams
    {
        /// <summary>
        /// Digest length in bytes (1-64)
        /// </summary>
        public byte DigestSize { get; set; }

        /// <summary>
        /// Key length in bytes (0-64, 0 for no key)
        /// </summary>
        public byte KeyLength { get; set; }

        /// <summary>
        /// Fanout (0-255, 1 for sequential hashing)
        /// </summary>
        public byte FanOut { get; set; }

        /// <summary>
        /// Depth (0-255, 1 for sequential hashing)
        /// </summary>
        public byte Depth { get; set; }

        /// <summary>
        /// Leaf length (0 means unlimited)
        /// </summary>
        public uint LeafLength { get; set; }

        /// <summary>
        /// Node offset for tree hashing
        /// </summary>
        public ulong NodeOffset { get; set; }

        /// <summary>
        /// Node depth for tree hashing
        /// </summary>
        public byte NodeDepth { get; set; }

        /// <summary>
        /// Inner hash length for tree hashing
        /// </summary>
        public byte InnerLength { get; set; }

        /// <summary>
        /// Reserved bytes (must be zero)
        /// </summary>
        public byte[]? Reserved { get; set; }

        /// <summary>
        /// Salt value (16 bytes)
        /// </summary>
        public byte[]? Salt { get; set; }

        /// <summary>
        /// Personalization value (16 bytes)
        /// </summary>
        public byte[]? Personalization { get; set; }

        /// <summary>
        /// Creates default Blake2b parameters for sequential hashing
        /// </summary>
        /// <param name="outputLength">Output hash length in bytes (default: 64)</param>
        /// <returns>Default Blake2b parameters</returns>
        public static Blake2bParams Default(int outputLength = 64)
        {
            return new Blake2bParams
            {
                DigestSize = (byte)outputLength,
                KeyLength = 0,
                FanOut = 1,
                Depth = 1,
                LeafLength = 0,
                NodeOffset = 0,
                NodeDepth = 0,
                InnerLength = 0,
                Reserved = new byte[14],
                Salt = new byte[16],
                Personalization = new byte[16]
            };
        }

        /// <summary>
        /// Converts the parameter block to an array of 64-bit words
        /// </summary>
        /// <returns>Parameter block as 8 x 64-bit words</returns>
        public readonly ulong[] ToWords()
        {
            ulong[] words = new ulong[8];
            byte[] paramBytes = new byte[64];

            paramBytes[0] = DigestSize;
            paramBytes[1] = KeyLength;
            paramBytes[2] = FanOut;
            paramBytes[3] = Depth;

            BinaryHelpers.WriteUInt32LittleEndian(paramBytes, 4, LeafLength);
            BinaryHelpers.WriteUInt64LittleEndian(paramBytes, 8, NodeOffset);

            paramBytes[16] = NodeDepth;
            paramBytes[17] = InnerLength;

            byte[]? reserved = Reserved;
            if (reserved != null)
            {
                Array.Copy(reserved, 0, paramBytes, 18, Math.Min(14, reserved.Length));
            }

            byte[]? salt = Salt;
            if (salt != null)
            {
                Array.Copy(salt, 0, paramBytes, 32, Math.Min(16, salt.Length));
            }

            byte[]? personalization = Personalization;
            if (personalization != null)
            {
                Array.Copy(personalization, 0, paramBytes, 48, Math.Min(16, personalization.Length));
            }

            for (int i = 0; i < 8; i++)
            {
                words[i] = BinaryHelpers.ReadUInt64LittleEndian(paramBytes, i * 8);
            }

            return words;
        }
    }

    /// <summary>
    /// Computes a Blake2b hash with the specified parameters
    /// </summary>
    /// <param name="input">Input data to hash</param>
    /// <param name="outputLength">Output hash length in bytes (1-64, default: 64)</param>
    /// <param name="key">Optional key for keyed hashing (max 64 bytes)</param>
    /// <param name="salt">Optional salt value (must be exactly 16 bytes)</param>
    /// <param name="personalization">Optional personalization value (must be exactly 16 bytes)</param>
    /// <returns>Blake2b hash as byte array</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid</exception>
    public byte[] ComputeHash(
        ReadOnlySpan<byte> input,
        int outputLength = 64,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default)
    {
        return ComputeHashStatic(input, outputLength, key, salt, personalization, policy);
    }

    /// <summary>
    /// Computes a Blake2b hash directly into a caller-provided destination span with zero heap allocations.
    /// </summary>
    /// <param name="data">Input data to hash.</param>
    /// <param name="destination">Destination span whose length (1-64 bytes) determines the digest size.</param>
    /// <param name="key">Optional key for keyed hashing (max 64 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 16 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 16 bytes).</param>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid.</exception>
    public void ComputeHash(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default)
    {
        TryComputeHashStatic(data, destination, out _, destination.Length, key, salt, personalization, policy);
    }

    /// <summary>
    /// Attempts to compute a Blake2b hash directly into a caller-provided destination span with zero heap allocations.
    /// </summary>
    /// <param name="data">Input data to hash.</param>
    /// <param name="destination">Destination span to receive the digest.</param>
    /// <param name="bytesWritten">Number of bytes written to <paramref name="destination"/>, or 0 if it was too small.</param>
    /// <param name="outputLength">Output hash length in bytes (1-64, default: 64).</param>
    /// <param name="key">Optional key for keyed hashing (max 64 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 16 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 16 bytes).</param>
    /// <returns><c>true</c> if the hash was written to <paramref name="destination"/>; <c>false</c> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid.</exception>
    public bool TryComputeHash(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = 64,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default)
    {
        return TryComputeHashStatic(data, destination, out bytesWritten, outputLength, key, salt, personalization, policy);
    }

    /// <summary>
    /// Stateless helper that validates parameters and allocates only the output digest array.
    /// </summary>
    internal static byte[] ComputeHashStatic(
        ReadOnlySpan<byte> input,
        int outputLength = 64,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default,
        SecurityPolicyOptions? policy = null)
    {
        ValidateParameters(outputLength, key, salt, personalization, policy);

        byte[] output = new byte[outputLength];
        ComputeHashZeroAlloc(input, output, outputLength, key, salt, personalization);
        return output;
    }

    /// <summary>
    /// Stateless zero-allocation BLAKE2b computation into a caller-provided span.
    /// </summary>
    internal static bool TryComputeHashStatic(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = 64,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default,
        SecurityPolicyOptions? policy = null)
    {
        ValidateParameters(outputLength, key, salt, personalization, policy);

        if (destination.Length < outputLength)
        {
            bytesWritten = 0;
            return false;
        }

        ComputeHashZeroAlloc(data, destination[..outputLength], outputLength, key, salt, personalization);
        bytesWritten = outputLength;
        return true;
    }

    private static void ValidateParameters(
        int outputLength,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> personalization,
        SecurityPolicyOptions? policy)
    {
        // Validate hash algorithm against security policy using pre-uppercased name to avoid string allocations
        SecurityPolicy.GetEffective(policy).ValidateHash("BLAKE2B");

        if (outputLength is < 1 or > 64)
        {
            throw new ArgumentException("Output length must be between 1 and 64 bytes", nameof(outputLength));
        }

        if (key.Length > 64)
        {
            throw new ArgumentException("Key length must not exceed 64 bytes", nameof(key));
        }

        if (!salt.IsEmpty && salt.Length != 16)
        {
            throw new ArgumentException("Salt must be exactly 16 bytes", nameof(salt));
        }

        if (!personalization.IsEmpty && personalization.Length != 16)
        {
            throw new ArgumentException("Personalization must be exactly 16 bytes", nameof(personalization));
        }
    }

    /// <summary>
    /// Computes a Blake2b hash with arbitrary output length using the long hash construction
    /// Used for Argon2 where hash outputs can exceed 64 bytes (H' as per Argon2 specification)
    /// </summary>
    /// <param name="input">Input data to hash</param>
    /// <param name="outputLength">Desired output length in bytes</param>
    /// <returns>Blake2b long hash as byte array</returns>
    /// <exception cref="ArgumentException">Thrown when output length is not positive</exception>
    public byte[] ComputeLongHash(ReadOnlySpan<byte> input, int outputLength)
    {
        // Validate hash algorithm against security policy
        policy.ValidateHash("BLAKE2B");

        if (outputLength < 1)
        {
            throw new ArgumentException("Output length must be positive", nameof(outputLength));
        }

        // Create input with prepended length: LE32(T) || A
        byte[] inputWithLength = new byte[4 + input.Length];
        BinaryHelpers.WriteInt32LittleEndian(inputWithLength, 0, outputLength);
        input.CopyTo(inputWithLength.AsSpan(4));

        try
        {
            if (outputLength <= 64)
            {
                // For T <= 64: H'(A) = H^T(LE32(T) || A)
                return ComputeHash(inputWithLength, outputLength);
            }
            else
            {
                // For T > 64: Use multi-stage approach
                byte[] output = new byte[outputLength];
                int r = ((outputLength + 31) / 32) - 2;

                // V_1 = H^(64)(LE32(T) || A)
                Span<byte> v = stackalloc byte[64];
                Span<byte> nextV = stackalloc byte[64];

                try
                {
                    ComputeHashZeroAlloc(inputWithLength, v, 64, default, default, default);

                    // W_1: first 32 bytes of V_1
                    v[..32].CopyTo(output.AsSpan(0, 32));
                    int position = 32;

                    // Generate V_2, V_3, ..., V_r
                    for (int i = 1; i < r; i++)
                    {
                        ComputeHashZeroAlloc(v, nextV, 64, default, default, default);
                        nextV.CopyTo(v);

                        v[..32].CopyTo(output.AsSpan(position, 32));
                        position += 32;
                    }

                    // Final block V_{r+1} with reduced length
                    int finalLength = outputLength - (32 * r);
                    if (finalLength > 0)
                    {
                        ComputeHashZeroAlloc(v, output.AsSpan(position, finalLength), finalLength, default, default, default);
                    }
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(v);
                    SecureMemoryOperations.SecureClear(nextV);
                }

                return output;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(inputWithLength);
        }
    }

    private static void ComputeHashZeroAlloc(
        ReadOnlySpan<byte> input,
        Span<byte> destination,
        int outputLength,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> personalization)
    {
        // Sequential parameter block: digestLen | (keyLen << 8) | (fanout=1 << 16) | (depth=1 << 24)
        ulong h0 = Iv0 ^ (ulong)outputLength ^ ((ulong)key.Length << 8) ^ 0x0000000001010000UL;
        ulong h1 = Iv1;
        ulong h2 = Iv2;
        ulong h3 = Iv3;
        ulong h4 = Iv4;
        ulong h5 = Iv5;
        ulong h6 = Iv6;
        ulong h7 = Iv7;

        if (!salt.IsEmpty)
        {
            h4 ^= ReadUInt64LE(salt, 0);
            h5 ^= ReadUInt64LE(salt, 8);
        }

        if (!personalization.IsEmpty)
        {
            h6 ^= ReadUInt64LE(personalization, 0);
            h7 ^= ReadUInt64LE(personalization, 8);
        }

        Span<byte> buffer = stackalloc byte[128];
        Span<byte> lastBytes = stackalloc byte[8];
        bool needsClear = !key.IsEmpty;

        try
        {
            ulong bytesCompressed = 0;

            // If keyed, process the key as the first 128-byte zero-padded block
            if (!key.IsEmpty)
            {
                buffer.Clear();
                key.CopyTo(buffer);

                if (input.IsEmpty)
                {
                    Compress(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, buffer, 128, isLastBlock: true);
                    WriteOutput(h0, h1, h2, h3, h4, h5, h6, h7, destination, outputLength, lastBytes);
                    return;
                }

                bytesCompressed = 128;
                Compress(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, buffer, bytesCompressed, isLastBlock: false);
            }

            // Process all strictly non-final 128-byte blocks directly from input without copying
            int offset = 0;
            int remaining = input.Length;
            while (remaining > 128)
            {
                bytesCompressed += 128;
                Compress(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, input.Slice(offset, 128), bytesCompressed, isLastBlock: false);
                offset += 128;
                remaining -= 128;
            }

            // Process final block (0..128 bytes), zero-padded to 128 bytes
            buffer.Clear();
            if (remaining > 0)
            {
                input.Slice(offset, remaining).CopyTo(buffer);
                needsClear = true;
            }

            bytesCompressed += (ulong)remaining;
            Compress(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, buffer, bytesCompressed, isLastBlock: true);

            WriteOutput(h0, h1, h2, h3, h4, h5, h6, h7, destination, outputLength, lastBytes);
        }
        finally
        {
            if (needsClear)
            {
                SecureMemoryOperations.SecureClear(buffer);
                SecureMemoryOperations.SecureClear(lastBytes);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt64LE(ReadOnlySpan<byte> source, int offset)
    {
#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            return Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref MemoryMarshal.GetReference(source), offset));
        }
#endif
        return BinaryHelpers.ReadUInt64LittleEndian(source, offset);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteOutput(
        ulong h0, ulong h1, ulong h2, ulong h3, ulong h4, ulong h5, ulong h6, ulong h7,
        Span<byte> destination, int outputLength, Span<byte> lastBytes)
    {
        if (outputLength == 64)
        {
            BinaryHelpers.WriteUInt64LittleEndian(destination, 0, h0);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 8, h1);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 16, h2);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 24, h3);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 32, h4);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 40, h5);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 48, h6);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 56, h7);
            return;
        }

        if (outputLength == 32)
        {
            BinaryHelpers.WriteUInt64LittleEndian(destination, 0, h0);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 8, h1);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 16, h2);
            BinaryHelpers.WriteUInt64LittleEndian(destination, 24, h3);
            return;
        }

        Span<ulong> h = [h0, h1, h2, h3, h4, h5, h6, h7];

        int fullWords = outputLength / 8;
        for (int i = 0; i < fullWords; i++)
        {
            BinaryHelpers.WriteUInt64LittleEndian(destination, i * 8, h[i]);
        }

        int remainder = outputLength % 8;
        if (remainder != 0)
        {
            BinaryHelpers.WriteUInt64LittleEndian(lastBytes, 0, h[fullWords]);
            lastBytes[..remainder].CopyTo(destination.Slice(fullWords * 8, remainder));
        }

        SecureMemoryOperations.SecureClear(h);
    }

    private static void Compress(
        ref ulong h0, ref ulong h1, ref ulong h2, ref ulong h3,
        ref ulong h4, ref ulong h5, ref ulong h6, ref ulong h7,
        ReadOnlySpan<byte> messageBlock,
        ulong bytesCompressed,
        bool isLastBlock)
    {
        ulong m0 = ReadUInt64LE(messageBlock, 0);
        ulong m1 = ReadUInt64LE(messageBlock, 8);
        ulong m2 = ReadUInt64LE(messageBlock, 16);
        ulong m3 = ReadUInt64LE(messageBlock, 24);
        ulong m4 = ReadUInt64LE(messageBlock, 32);
        ulong m5 = ReadUInt64LE(messageBlock, 40);
        ulong m6 = ReadUInt64LE(messageBlock, 48);
        ulong m7 = ReadUInt64LE(messageBlock, 56);
        ulong m8 = ReadUInt64LE(messageBlock, 64);
        ulong m9 = ReadUInt64LE(messageBlock, 72);
        ulong m10 = ReadUInt64LE(messageBlock, 80);
        ulong m11 = ReadUInt64LE(messageBlock, 88);
        ulong m12 = ReadUInt64LE(messageBlock, 96);
        ulong m13 = ReadUInt64LE(messageBlock, 104);
        ulong m14 = ReadUInt64LE(messageBlock, 112);
        ulong m15 = ReadUInt64LE(messageBlock, 120);

        ulong v0 = h0, v1 = h1, v2 = h2, v3 = h3;
        ulong v4 = h4, v5 = h5, v6 = h6, v7 = h7;
        ulong v8 = Iv0, v9 = Iv1, v10 = Iv2, v11 = Iv3;
        ulong v12 = Iv4 ^ bytesCompressed, v13 = Iv5;
        ulong v14 = isLastBlock ? ~Iv6 : Iv6;
        ulong v15 = Iv7;

        // Round 0: { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }
        G(ref v0, ref v4, ref v8, ref v12, m0, m1);
        G(ref v1, ref v5, ref v9, ref v13, m2, m3);
        G(ref v2, ref v6, ref v10, ref v14, m4, m5);
        G(ref v3, ref v7, ref v11, ref v15, m6, m7);
        G(ref v0, ref v5, ref v10, ref v15, m8, m9);
        G(ref v1, ref v6, ref v11, ref v12, m10, m11);
        G(ref v2, ref v7, ref v8, ref v13, m12, m13);
        G(ref v3, ref v4, ref v9, ref v14, m14, m15);

        // Round 1: { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
        G(ref v0, ref v4, ref v8, ref v12, m14, m10);
        G(ref v1, ref v5, ref v9, ref v13, m4, m8);
        G(ref v2, ref v6, ref v10, ref v14, m9, m15);
        G(ref v3, ref v7, ref v11, ref v15, m13, m6);
        G(ref v0, ref v5, ref v10, ref v15, m1, m12);
        G(ref v1, ref v6, ref v11, ref v12, m0, m2);
        G(ref v2, ref v7, ref v8, ref v13, m11, m7);
        G(ref v3, ref v4, ref v9, ref v14, m5, m3);

        // Round 2: { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 }
        G(ref v0, ref v4, ref v8, ref v12, m11, m8);
        G(ref v1, ref v5, ref v9, ref v13, m12, m0);
        G(ref v2, ref v6, ref v10, ref v14, m5, m2);
        G(ref v3, ref v7, ref v11, ref v15, m15, m13);
        G(ref v0, ref v5, ref v10, ref v15, m10, m14);
        G(ref v1, ref v6, ref v11, ref v12, m3, m6);
        G(ref v2, ref v7, ref v8, ref v13, m7, m1);
        G(ref v3, ref v4, ref v9, ref v14, m9, m4);

        // Round 3: { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 }
        G(ref v0, ref v4, ref v8, ref v12, m7, m9);
        G(ref v1, ref v5, ref v9, ref v13, m3, m1);
        G(ref v2, ref v6, ref v10, ref v14, m13, m12);
        G(ref v3, ref v7, ref v11, ref v15, m11, m14);
        G(ref v0, ref v5, ref v10, ref v15, m2, m6);
        G(ref v1, ref v6, ref v11, ref v12, m5, m10);
        G(ref v2, ref v7, ref v8, ref v13, m4, m0);
        G(ref v3, ref v4, ref v9, ref v14, m15, m8);

        // Round 4: { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 }
        G(ref v0, ref v4, ref v8, ref v12, m9, m0);
        G(ref v1, ref v5, ref v9, ref v13, m5, m7);
        G(ref v2, ref v6, ref v10, ref v14, m2, m4);
        G(ref v3, ref v7, ref v11, ref v15, m10, m15);
        G(ref v0, ref v5, ref v10, ref v15, m14, m1);
        G(ref v1, ref v6, ref v11, ref v12, m11, m12);
        G(ref v2, ref v7, ref v8, ref v13, m6, m8);
        G(ref v3, ref v4, ref v9, ref v14, m3, m13);

        // Round 5: { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 }
        G(ref v0, ref v4, ref v8, ref v12, m2, m12);
        G(ref v1, ref v5, ref v9, ref v13, m6, m10);
        G(ref v2, ref v6, ref v10, ref v14, m0, m11);
        G(ref v3, ref v7, ref v11, ref v15, m8, m3);
        G(ref v0, ref v5, ref v10, ref v15, m4, m13);
        G(ref v1, ref v6, ref v11, ref v12, m7, m5);
        G(ref v2, ref v7, ref v8, ref v13, m15, m14);
        G(ref v3, ref v4, ref v9, ref v14, m1, m9);

        // Round 6: { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 }
        G(ref v0, ref v4, ref v8, ref v12, m12, m5);
        G(ref v1, ref v5, ref v9, ref v13, m1, m15);
        G(ref v2, ref v6, ref v10, ref v14, m14, m13);
        G(ref v3, ref v7, ref v11, ref v15, m4, m10);
        G(ref v0, ref v5, ref v10, ref v15, m0, m7);
        G(ref v1, ref v6, ref v11, ref v12, m6, m3);
        G(ref v2, ref v7, ref v8, ref v13, m9, m2);
        G(ref v3, ref v4, ref v9, ref v14, m8, m11);

        // Round 7: { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 }
        G(ref v0, ref v4, ref v8, ref v12, m13, m11);
        G(ref v1, ref v5, ref v9, ref v13, m7, m14);
        G(ref v2, ref v6, ref v10, ref v14, m12, m1);
        G(ref v3, ref v7, ref v11, ref v15, m3, m9);
        G(ref v0, ref v5, ref v10, ref v15, m5, m0);
        G(ref v1, ref v6, ref v11, ref v12, m15, m4);
        G(ref v2, ref v7, ref v8, ref v13, m8, m6);
        G(ref v3, ref v4, ref v9, ref v14, m2, m10);

        // Round 8: { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 }
        G(ref v0, ref v4, ref v8, ref v12, m6, m15);
        G(ref v1, ref v5, ref v9, ref v13, m14, m9);
        G(ref v2, ref v6, ref v10, ref v14, m11, m3);
        G(ref v3, ref v7, ref v11, ref v15, m0, m8);
        G(ref v0, ref v5, ref v10, ref v15, m12, m2);
        G(ref v1, ref v6, ref v11, ref v12, m13, m7);
        G(ref v2, ref v7, ref v8, ref v13, m1, m4);
        G(ref v3, ref v4, ref v9, ref v14, m10, m5);

        // Round 9: { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
        G(ref v0, ref v4, ref v8, ref v12, m10, m2);
        G(ref v1, ref v5, ref v9, ref v13, m8, m4);
        G(ref v2, ref v6, ref v10, ref v14, m7, m6);
        G(ref v3, ref v7, ref v11, ref v15, m1, m5);
        G(ref v0, ref v5, ref v10, ref v15, m15, m11);
        G(ref v1, ref v6, ref v11, ref v12, m9, m14);
        G(ref v2, ref v7, ref v8, ref v13, m3, m12);
        G(ref v3, ref v4, ref v9, ref v14, m13, m0);

        // Round 10 (row 0): { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }
        G(ref v0, ref v4, ref v8, ref v12, m0, m1);
        G(ref v1, ref v5, ref v9, ref v13, m2, m3);
        G(ref v2, ref v6, ref v10, ref v14, m4, m5);
        G(ref v3, ref v7, ref v11, ref v15, m6, m7);
        G(ref v0, ref v5, ref v10, ref v15, m8, m9);
        G(ref v1, ref v6, ref v11, ref v12, m10, m11);
        G(ref v2, ref v7, ref v8, ref v13, m12, m13);
        G(ref v3, ref v4, ref v9, ref v14, m14, m15);

        // Round 11 (row 1): { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
        G(ref v0, ref v4, ref v8, ref v12, m14, m10);
        G(ref v1, ref v5, ref v9, ref v13, m4, m8);
        G(ref v2, ref v6, ref v10, ref v14, m9, m15);
        G(ref v3, ref v7, ref v11, ref v15, m13, m6);
        G(ref v0, ref v5, ref v10, ref v15, m1, m12);
        G(ref v1, ref v6, ref v11, ref v12, m0, m2);
        G(ref v2, ref v7, ref v8, ref v13, m11, m7);
        G(ref v3, ref v4, ref v9, ref v14, m5, m3);

        h0 ^= v0 ^ v8;
        h1 ^= v1 ^ v9;
        h2 ^= v2 ^ v10;
        h3 ^= v3 ^ v11;
        h4 ^= v4 ^ v12;
        h5 ^= v5 ^ v13;
        h6 ^= v6 ^ v14;
        h7 ^= v7 ^ v15;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(ref ulong a, ref ulong b, ref ulong c, ref ulong d, ulong x, ulong y)
    {
        a = a + b + x;
        d = BitOperations.RotateRight(d ^ a, 32);
        c += d;
        b = BitOperations.RotateRight(b ^ c, 24);
        a = a + b + y;
        d = BitOperations.RotateRight(d ^ a, 16);
        c += d;
        b = BitOperations.RotateRight(b ^ c, 63);
    }
}
