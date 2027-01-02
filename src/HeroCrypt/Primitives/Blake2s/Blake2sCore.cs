using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
#endif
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
                    Compress(h, buffer, bytesCompressed, isLastBlock: true);
                    WriteOutput(h, destination, outputLength, lastBytes);
                    return;
                }

                bytesCompressed = BlockSize;
                Compress(h, buffer, bytesCompressed, isLastBlock: false);
            }

            var offset = 0;
            var remaining = input.Length;
            while (remaining > BlockSize)
            {
                bytesCompressed += BlockSize;
                Compress(h, input.Slice(offset, BlockSize), bytesCompressed, isLastBlock: false);
                offset += BlockSize;
                remaining -= BlockSize;
            }

            buffer.Clear();
            if (remaining > 0)
            {
                input.Slice(offset, remaining).CopyTo(buffer);
            }

            bytesCompressed += (ulong)remaining;
            Compress(h, buffer, bytesCompressed, isLastBlock: true);

            WriteOutput(h, destination, outputLength, lastBytes);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(h);
            SecureMemoryOperations.SecureClear(paramBytes);
            SecureMemoryOperations.SecureClear(buffer);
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
        bool isLastBlock)
    {
#if NET8_0_OR_GREATER
        uint m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15;
        if (BitConverter.IsLittleEndian)
        {
            ref var blockRef = ref MemoryMarshal.GetReference(messageBlock);
            m0 = Unsafe.ReadUnaligned<uint>(ref blockRef);
            m1 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 4));
            m2 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 8));
            m3 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 12));
            m4 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 16));
            m5 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 20));
            m6 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 24));
            m7 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 28));
            m8 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 32));
            m9 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 36));
            m10 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 40));
            m11 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 44));
            m12 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 48));
            m13 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 52));
            m14 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 56));
            m15 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref blockRef, 60));
        }
        else
        {
            m0 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 0);
            m1 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 4);
            m2 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 8);
            m3 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 12);
            m4 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 16);
            m5 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 20);
            m6 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 24);
            m7 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 28);
            m8 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 32);
            m9 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 36);
            m10 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 40);
            m11 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 44);
            m12 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 48);
            m13 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 52);
            m14 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 56);
            m15 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 60);
        }
#else
        var m0 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 0);
        var m1 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 4);
        var m2 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 8);
        var m3 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 12);
        var m4 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 16);
        var m5 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 20);
        var m6 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 24);
        var m7 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 28);
        var m8 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 32);
        var m9 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 36);
        var m10 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 40);
        var m11 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 44);
        var m12 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 48);
        var m13 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 52);
        var m14 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 56);
        var m15 = BinaryHelpers.ReadUInt32LittleEndian(messageBlock, 60);
#endif

        var v0 = h[0];
        var v1 = h[1];
        var v2 = h[2];
        var v3 = h[3];
        var v4 = h[4];
        var v5 = h[5];
        var v6 = h[6];
        var v7 = h[7];
        var v8 = 0x6a09e667u;
        var v9 = 0xbb67ae85u;
        var v10 = 0x3c6ef372u;
        var v11 = 0xa54ff53au;
        var v12 = 0x510e527fu ^ (uint)bytesCompressed;
        var v13 = 0x9b05688cu ^ (uint)(bytesCompressed >> 32);
        var v14 = isLastBlock ? (0x1f83d9abu ^ 0xFFFFFFFFu) : 0x1f83d9abu;
        var v15 = 0x5be0cd19u;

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

        h[0] ^= v0 ^ v8;
        h[1] ^= v1 ^ v9;
        h[2] ^= v2 ^ v10;
        h[3] ^= v3 ^ v11;
        h[4] ^= v4 ^ v12;
        h[5] ^= v5 ^ v13;
        h[6] ^= v6 ^ v14;
        h[7] ^= v7 ^ v15;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(ref uint a, ref uint b, ref uint c, ref uint d, uint x, uint y)
    {
        unchecked
        {
#if NET5_0_OR_GREATER
            a = a + b + x;
            d = System.Numerics.BitOperations.RotateRight(d ^ a, 16);
            c += d;
            b = System.Numerics.BitOperations.RotateRight(b ^ c, 12);
            a = a + b + y;
            d = System.Numerics.BitOperations.RotateRight(d ^ a, 8);
            c += d;
            b = System.Numerics.BitOperations.RotateRight(b ^ c, 7);
#else
            a = a + b + x;
            d = BitOperations.RotateRight(d ^ a, 16);
            c += d;
            b = BitOperations.RotateRight(b ^ c, 12);
            a = a + b + y;
            d = BitOperations.RotateRight(d ^ a, 8);
            c += d;
            b = BitOperations.RotateRight(b ^ c, 7);
#endif
        }
    }

    /// <summary>
    /// Incremental BLAKE2s hasher for streaming inputs.
    /// </summary>
    internal sealed class Incremental : IDisposable
    {
        private readonly uint[] h = new uint[8];
        private readonly byte[] buffer = new byte[BlockSize];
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
                Compress(h, buffer, bytesCompressed, isLastBlock: false);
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
                    Compress(h, buffer, bytesCompressed, isLastBlock: false);
                    bufferLength = 0;
                }
            }

            while (data.Length - offset > BlockSize)
            {
                bytesCompressed += BlockSize;
                Compress(h, data.Slice(offset, BlockSize), bytesCompressed, isLastBlock: false);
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
                Compress(h, buffer, bytesCompressed, isLastBlock: true);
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
            disposed = true;
        }
    }
}
