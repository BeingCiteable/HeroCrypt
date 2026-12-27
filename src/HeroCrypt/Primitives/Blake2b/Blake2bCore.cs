using System.Runtime.CompilerServices;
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
    /// <summary>
    /// Blake2b initialization vectors (first 64 bits of the fractional parts of the square roots of the first 8 primes).
    /// </summary>
    public static readonly ulong[] Blake2bIv =
    [
        0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
        0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL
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
        Span<ulong> h = stackalloc ulong[8];
        Span<byte> paramBytes = stackalloc byte[64];
        Span<byte> buffer = stackalloc byte[128];
        Span<ulong> m = stackalloc ulong[16];
        Span<ulong> v = stackalloc ulong[16];
        Span<byte> lastBytes = stackalloc byte[8];

        try
        {
            // Build parameter block in stackalloc storage (sequential: fanout=1, depth=1)
            paramBytes.Clear();
            paramBytes[0] = (byte)outputLength;
            paramBytes[1] = (byte)key.Length;
            paramBytes[2] = 1; // FanOut
            paramBytes[3] = 1; // Depth

            if (!salt.IsEmpty)
            {
                salt.CopyTo(paramBytes.Slice(32, 16));
            }

            if (!personalization.IsEmpty)
            {
                personalization.CopyTo(paramBytes.Slice(48, 16));
            }

            // Initialize hash state with IV XOR parameter block words
            for (int i = 0; i < 8; i++)
            {
                h[i] = Blake2bIv[i] ^ BinaryHelpers.ReadUInt64LittleEndian(paramBytes, i * 8);
            }

            ulong bytesCompressed = 0;

            // If keyed, process the key as the first 128-byte zero-padded block
            if (!key.IsEmpty)
            {
                buffer.Clear();
                key.CopyTo(buffer);

                if (input.IsEmpty)
                {
                    // Key block is the sole (final) block
                    bytesCompressed = 128;
                    Compress(h, buffer, bytesCompressed, isLastBlock: true, m, v);
                    WriteOutput(h, destination, outputLength, lastBytes);
                    return;
                }

                bytesCompressed = 128;
                Compress(h, buffer, bytesCompressed, isLastBlock: false, m, v);
            }

            // Process all strictly non-final 128-byte blocks directly from input without copying
            int offset = 0;
            int remaining = input.Length;
            while (remaining > 128)
            {
                bytesCompressed += 128;
                Compress(h, input.Slice(offset, 128), bytesCompressed, isLastBlock: false, m, v);
                offset += 128;
                remaining -= 128;
            }

            // Process final block (0..128 bytes), zero-padded to 128 bytes
            buffer.Clear();
            if (remaining > 0)
            {
                input.Slice(offset, remaining).CopyTo(buffer);
            }

            bytesCompressed += (ulong)remaining;
            Compress(h, buffer, bytesCompressed, isLastBlock: true, m, v);

            WriteOutput(h, destination, outputLength, lastBytes);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(paramBytes);
            SecureMemoryOperations.SecureClear(buffer);
            SecureMemoryOperations.SecureClear(m);
            SecureMemoryOperations.SecureClear(v);
            SecureMemoryOperations.SecureClear(lastBytes);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteOutput(ReadOnlySpan<ulong> h, Span<byte> destination, int outputLength, Span<byte> lastBytes)
    {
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
    }

    private static void Compress(Span<ulong> h, ReadOnlySpan<byte> messageBlock, ulong bytesCompressed, bool isLastBlock, Span<ulong> m, Span<ulong> v)
    {
        // Convert message block to 16 64-bit words
        for (int i = 0; i < 16; i++)
        {
            m[i] = BinaryHelpers.ReadUInt64LittleEndian(messageBlock, i * 8);
        }

        // Initialize working vector
        h.CopyTo(v);
        Blake2bIv.AsSpan().CopyTo(v.Slice(8, 8));

        // XOR in counter and final block flag
        v[12] ^= bytesCompressed;
        v[13] ^= 0; // High 64 bits of counter
        if (isLastBlock)
        {
            v[14] ^= 0xFFFFFFFFFFFFFFFFUL;
        }

        // 12 rounds of mixing
        for (int round = 0; round < 12; round++)
        {
            int sigmaRow = round % 10;

            // Column step
            G(v, 0, 4, 8, 12, m[Blake2bSigma[sigmaRow, 0]], m[Blake2bSigma[sigmaRow, 1]]);
            G(v, 1, 5, 9, 13, m[Blake2bSigma[sigmaRow, 2]], m[Blake2bSigma[sigmaRow, 3]]);
            G(v, 2, 6, 10, 14, m[Blake2bSigma[sigmaRow, 4]], m[Blake2bSigma[sigmaRow, 5]]);
            G(v, 3, 7, 11, 15, m[Blake2bSigma[sigmaRow, 6]], m[Blake2bSigma[sigmaRow, 7]]);

            // Diagonal step
            G(v, 0, 5, 10, 15, m[Blake2bSigma[sigmaRow, 8]], m[Blake2bSigma[sigmaRow, 9]]);
            G(v, 1, 6, 11, 12, m[Blake2bSigma[sigmaRow, 10]], m[Blake2bSigma[sigmaRow, 11]]);
            G(v, 2, 7, 8, 13, m[Blake2bSigma[sigmaRow, 12]], m[Blake2bSigma[sigmaRow, 13]]);
            G(v, 3, 4, 9, 14, m[Blake2bSigma[sigmaRow, 14]], m[Blake2bSigma[sigmaRow, 15]]);
        }

        // Finalize hash value
        for (int i = 0; i < 8; i++)
        {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(Span<ulong> v, int a, int b, int c, int d, ulong x, ulong y)
    {
        v[a] = v[a] + v[b] + x;
        v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
    }
}
