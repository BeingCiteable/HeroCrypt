using System.Runtime.CompilerServices;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Blake2s;

/// <summary>
/// Blake2s cryptographic hash function implementation.
/// Implements RFC 7693 specification (32-bit word size, 1-32 byte output, 0-32 byte key, 8-byte salt/personalization).
/// </summary>
internal sealed class Blake2sCore
{
    /// <summary>Default digest length in bytes (32 bytes / 256 bits).</summary>
    public const int DefaultDigestSize = 32;

    /// <summary>Maximum digest length in bytes (32 bytes / 256 bits).</summary>
    public const int MaxDigestSize = 32;

    /// <summary>Maximum key length in bytes (32 bytes / 256 bits).</summary>
    public const int MaxKeySize = 32;

    /// <summary>Required salt length in bytes when specified (8 bytes).</summary>
    public const int SaltSize = 8;

    /// <summary>Required personalization length in bytes when specified (8 bytes).</summary>
    public const int PersonalizationSize = 8;

    /// <summary>Compression block size in bytes (64 bytes).</summary>
    public const int BlockSize = 64;

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Blake2s initialization vectors (first 32 bits of the fractional parts of the square roots of the first 8 primes).
    /// </summary>
    public static readonly uint[] Blake2sIv =
    [
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    ];

    /// <summary>
    /// Blake2s message schedule permutation table (RFC 7693 Section 2.7).
    /// </summary>
    public static readonly byte[,] Blake2sSigma = new byte[10, 16]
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
    /// Initializes a new instance of the <see cref="Blake2sCore"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public Blake2sCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Computes a Blake2s hash with the specified parameters.
    /// </summary>
    /// <param name="input">Input data to hash.</param>
    /// <param name="outputLength">Output hash length in bytes (1-32, default: 32).</param>
    /// <param name="key">Optional key for keyed hashing (0-32 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 8 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 8 bytes).</param>
    /// <returns>Blake2s hash as byte array.</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid.</exception>
    public byte[] ComputeHash(
        ReadOnlySpan<byte> input,
        int outputLength = DefaultDigestSize,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default)
    {
        return ComputeHashStatic(input, outputLength, key, salt, personalization, policy);
    }

    /// <summary>
    /// Computes a Blake2s hash directly into a caller-provided destination span with zero heap allocations.
    /// </summary>
    /// <param name="data">Input data to hash.</param>
    /// <param name="destination">Destination span whose length (1-32 bytes) determines the digest size.</param>
    /// <param name="key">Optional key for keyed hashing (0-32 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 8 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 8 bytes).</param>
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
    /// Attempts to compute a Blake2s hash directly into a caller-provided destination span with zero heap allocations.
    /// </summary>
    /// <param name="data">Input data to hash.</param>
    /// <param name="destination">Destination span to receive the digest.</param>
    /// <param name="bytesWritten">Number of bytes written to <paramref name="destination"/>, or 0 if it was too small.</param>
    /// <param name="outputLength">Output hash length in bytes (1-32, default: 32).</param>
    /// <param name="key">Optional key for keyed hashing (0-32 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 8 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 8 bytes).</param>
    /// <returns><see langword="true"/> if the hash was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid.</exception>
    public bool TryComputeHash(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = DefaultDigestSize,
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
        int outputLength = DefaultDigestSize,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default,
        SecurityPolicyOptions? policy = null)
    {
        ValidateParameters(outputLength, key, salt, personalization, policy);

        var output = new byte[outputLength];
        ComputeHashZeroAlloc(input, output, outputLength, key, salt, personalization);
        return output;
    }

    /// <summary>
    /// Stateless zero-allocation BLAKE2s computation into a caller-provided span.
    /// </summary>
    internal static bool TryComputeHashStatic(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = DefaultDigestSize,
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

    /// <summary>
    /// Creates an incremental BLAKE2s hasher for streaming inputs.
    /// </summary>
    internal static Incremental CreateIncremental(
        int outputLength = DefaultDigestSize,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default,
        SecurityPolicyOptions? policy = null)
    {
        ValidateParameters(outputLength, key, salt, personalization, policy);
        return new Incremental(outputLength, key, salt, personalization);
    }

    private static void ValidateParameters(
        int outputLength,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> personalization,
        SecurityPolicyOptions? policy)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("BLAKE2S");

        if (outputLength is < 1 or > MaxDigestSize)
        {
            throw new ArgumentException("Output length must be between 1 and 32 bytes", nameof(outputLength));
        }

        if (key.Length > MaxKeySize)
        {
            throw new ArgumentException("Key length must not exceed 32 bytes", nameof(key));
        }

        if (!salt.IsEmpty && salt.Length != SaltSize)
        {
            throw new ArgumentException("Salt must be exactly 8 bytes", nameof(salt));
        }

        if (!personalization.IsEmpty && personalization.Length != PersonalizationSize)
        {
            throw new ArgumentException("Personalization must be exactly 8 bytes", nameof(personalization));
        }
    }

    private static void InitializeState(
        Span<uint> h,
        int outputLength,
        int keyLength,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> personalization,
        Span<byte> paramBytes)
    {
        paramBytes.Clear();
        paramBytes[0] = (byte)outputLength;
        paramBytes[1] = (byte)keyLength;
        paramBytes[2] = 1; // FanOut
        paramBytes[3] = 1; // Depth

        if (!salt.IsEmpty)
        {
            salt.CopyTo(paramBytes.Slice(16, SaltSize));
        }

        if (!personalization.IsEmpty)
        {
            personalization.CopyTo(paramBytes.Slice(24, PersonalizationSize));
        }

        for (var i = 0; i < 8; i++)
        {
            h[i] = Blake2sIv[i] ^ BinaryHelpers.ReadUInt32LittleEndian(paramBytes, i * 4);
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
        Span<uint> h = stackalloc uint[8];
        Span<byte> paramBytes = stackalloc byte[32];
        Span<byte> buffer = stackalloc byte[BlockSize];
        Span<uint> m = stackalloc uint[16];
        Span<uint> v = stackalloc uint[16];
        Span<byte> lastBytes = stackalloc byte[4];

        try
        {
            InitializeState(h, outputLength, key.Length, salt, personalization, paramBytes);

            ulong bytesCompressed = 0;

            if (!key.IsEmpty)
            {
                buffer.Clear();
                key.CopyTo(buffer);

                if (input.IsEmpty)
                {
                    bytesCompressed = BlockSize;
                    Compress(h, buffer, bytesCompressed, isLastBlock: true, m, v);
                    WriteOutput(h, destination, outputLength, lastBytes);
                    return;
                }

                bytesCompressed = BlockSize;
                Compress(h, buffer, bytesCompressed, isLastBlock: false, m, v);
            }

            var offset = 0;
            var remaining = input.Length;
            while (remaining > BlockSize)
            {
                bytesCompressed += BlockSize;
                Compress(h, input.Slice(offset, BlockSize), bytesCompressed, isLastBlock: false, m, v);
                offset += BlockSize;
                remaining -= BlockSize;
            }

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
    private static void WriteOutput(ReadOnlySpan<uint> h, Span<byte> destination, int outputLength, Span<byte> lastBytes)
    {
        var fullWords = outputLength / 4;
        for (var i = 0; i < fullWords; i++)
        {
            BinaryHelpers.WriteUInt32LittleEndian(destination, i * 4, h[i]);
        }

        var remainder = outputLength % 4;
        if (remainder != 0)
        {
            BinaryHelpers.WriteUInt32LittleEndian(lastBytes, 0, h[fullWords]);
            lastBytes[..remainder].CopyTo(destination.Slice(fullWords * 4, remainder));
        }
    }

    private static void Compress(
        Span<uint> h,
        ReadOnlySpan<byte> messageBlock,
        ulong bytesCompressed,
        bool isLastBlock,
        Span<uint> m,
        Span<uint> v)
    {
        for (var i = 0; i < 16; i++)
        {
            m[i] = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, i * 4);
        }

        h.CopyTo(v);
        Blake2sIv.AsSpan().CopyTo(v.Slice(8, 8));

        v[12] ^= (uint)bytesCompressed;
        v[13] ^= (uint)(bytesCompressed >> 32);
        if (isLastBlock)
        {
            v[14] ^= 0xFFFFFFFFu;
        }

        for (var round = 0; round < 10; round++)
        {
            // Column step
            G(v, 0, 4, 8, 12, m[Blake2sSigma[round, 0]], m[Blake2sSigma[round, 1]]);
            G(v, 1, 5, 9, 13, m[Blake2sSigma[round, 2]], m[Blake2sSigma[round, 3]]);
            G(v, 2, 6, 10, 14, m[Blake2sSigma[round, 4]], m[Blake2sSigma[round, 5]]);
            G(v, 3, 7, 11, 15, m[Blake2sSigma[round, 6]], m[Blake2sSigma[round, 7]]);

            // Diagonal step
            G(v, 0, 5, 10, 15, m[Blake2sSigma[round, 8]], m[Blake2sSigma[round, 9]]);
            G(v, 1, 6, 11, 12, m[Blake2sSigma[round, 10]], m[Blake2sSigma[round, 11]]);
            G(v, 2, 7, 8, 13, m[Blake2sSigma[round, 12]], m[Blake2sSigma[round, 13]]);
            G(v, 3, 4, 9, 14, m[Blake2sSigma[round, 14]], m[Blake2sSigma[round, 15]]);
        }

        for (var i = 0; i < 8; i++)
        {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(Span<uint> v, int a, int b, int c, int d, uint x, uint y)
    {
        unchecked
        {
            v[a] = v[a] + v[b] + x;
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 12);
            v[a] = v[a] + v[b] + y;
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 8);
            v[c] = v[c] + v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 7);
        }
    }

    /// <summary>
    /// Incremental BLAKE2s hasher for streaming inputs.
    /// </summary>
    internal sealed class Incremental : IDisposable
    {
        private readonly uint[] h = new uint[8];
        private readonly byte[] buffer = new byte[BlockSize];
        private readonly uint[] m = new uint[16];
        private readonly uint[] v = new uint[16];
        private readonly int outputLength;
        private int bufferLength;
        private ulong bytesCompressed;
        private bool disposed;

        internal Incremental(
            int outputLength,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> personalization)
        {
            this.outputLength = outputLength;
            Span<byte> paramBytes = stackalloc byte[32];
            try
            {
                InitializeState(h, outputLength, key.Length, salt, personalization, paramBytes);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(paramBytes);
            }

            if (!key.IsEmpty)
            {
                buffer.AsSpan().Clear();
                key.CopyTo(buffer);
                bufferLength = BlockSize;
            }
        }

        /// <summary>
        /// Appends data to the incremental BLAKE2s computation.
        /// </summary>
        /// <param name="data">The input bytes to append.</param>
        public void AppendData(ReadOnlySpan<byte> data)
        {
            if (data.IsEmpty)
            {
                return;
            }

            var offset = 0;

            // Keep the final block buffered until more data arrives so isLastBlock can be set accurately.
            if (bufferLength == BlockSize)
            {
                bytesCompressed += BlockSize;
                Compress(h, buffer, bytesCompressed, isLastBlock: false, m, v);
                bufferLength = 0;
            }

            if (bufferLength > 0)
            {
                var toCopy = Math.Min(BlockSize - bufferLength, data.Length);
                data[..toCopy].CopyTo(buffer.AsSpan(bufferLength));
                bufferLength += toCopy;
                offset += toCopy;

                if (bufferLength == BlockSize && offset < data.Length)
                {
                    bytesCompressed += BlockSize;
                    Compress(h, buffer, bytesCompressed, isLastBlock: false, m, v);
                    bufferLength = 0;
                }
            }

            while (data.Length - offset > BlockSize)
            {
                bytesCompressed += BlockSize;
                Compress(h, data.Slice(offset, BlockSize), bytesCompressed, isLastBlock: false, m, v);
                offset += BlockSize;
            }

            var remaining = data.Length - offset;
            if (remaining > 0)
            {
                data.Slice(offset, remaining).CopyTo(buffer);
                bufferLength = remaining;
            }
        }

        /// <summary>
        /// Finalizes the incremental BLAKE2s hash and returns the digest bytes.
        /// </summary>
        /// <returns>The computed digest.</returns>
        public byte[] FinalizeHash()
        {
            var result = new byte[outputLength];
            Span<byte> lastBytes = stackalloc byte[4];
            try
            {
                if (bufferLength < BlockSize)
                {
                    buffer.AsSpan(bufferLength).Clear();
                }

                bytesCompressed += (ulong)bufferLength;
                Compress(h, buffer, bytesCompressed, isLastBlock: true, m, v);
                WriteOutput(h, result, outputLength, lastBytes);
                return result;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(lastBytes);
            }
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (disposed)
            {
                return;
            }

            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(buffer);
            SecureMemoryOperations.SecureClear(m);
            SecureMemoryOperations.SecureClear(v);
            disposed = true;
        }
    }
}
