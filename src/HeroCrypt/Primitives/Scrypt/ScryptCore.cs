using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Pbkdf2;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Scrypt;

/// <summary>
/// scrypt (Script) key derivation function implementation
/// RFC 7914 compliant memory-hard key derivation function
/// Designed to be resistant to hardware brute-force attacks
/// </summary>
internal sealed class ScryptCore
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="ScryptCore"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public ScryptCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Minimum recommended N parameter (CPU/memory cost)
    /// </summary>
    public const int MIN_RECOMMENDED_N = 16384; // 2^14

    /// <summary>
    /// Default N parameter for general use
    /// </summary>
    public const int DEFAULT_N = 32768; // 2^15

    /// <summary>
    /// Recommended r parameter (block size)
    /// </summary>
    public const int DEFAULT_R = 8;

    /// <summary>
    /// Recommended p parameter (parallelization)
    /// </summary>
    public const int DEFAULT_P = 1;

    /// <summary>
    /// Minimum salt length in bytes
    /// </summary>
    public const int MIN_SALT_LENGTH = KdfConstants.MinSaltLength;

    /// <summary>
    /// Default salt length in bytes
    /// </summary>
    public const int DEFAULT_SALT_LENGTH = KdfConstants.DefaultSaltLength;

    /// <summary>
    /// Maximum memory usage limit (128 MB by default)
    /// </summary>
    public const long DEFAULT_MAX_MEMORY = 128 * 1024 * 1024;

    /// <summary>
    /// Derives a key using scrypt
    /// </summary>
    /// <param name="password">Password bytes</param>
    /// <param name="salt">Salt bytes</param>
    /// <param name="n">CPU/memory cost parameter (must be power of 2)</param>
    /// <param name="r">Block size parameter</param>
    /// <param name="p">Parallelization parameter</param>
    /// <param name="outputLength">Desired output length in bytes</param>
    /// <returns>Derived key</returns>
    public byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt,
        int n, int r, int p, int outputLength)
    {
        policy.ValidateKdf("SCRYPT");
        // Validate hash algorithm (SHA256) against security policy
        policy.ValidateHash("SHA256");

        ValidateParameters(password, salt, n, r, p, outputLength);

        // Use PBKDF2-HMAC-SHA256 for initial key stretching
        // Allow weak parameters for RFC test vectors (empty passwords/salts)
        var pbkdf2 = new Pbkdf2Core(policy);
        var b = pbkdf2.DeriveKey(password, salt, 1, p * 128 * r, HashAlgorithmName.SHA256, allowWeakParameters: true);

        try
        {
            // Apply ROMix to each block
            for (var i = 0; i < p; i++)
            {
                var blockOffset = i * 128 * r;
                var block = b.AsSpan(blockOffset, 128 * r);
                ROMix(block, n);
            }

            // Final PBKDF2 to produce output
            // Allow weak parameters for RFC test vectors
            return pbkdf2.DeriveKey(password, b, 1, outputLength, HashAlgorithmName.SHA256, allowWeakParameters: true);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(b);
        }
    }

    /// <summary>
    /// Derives a key from a password string using scrypt
    /// </summary>
    /// <param name="password">Password string</param>
    /// <param name="salt">Salt bytes</param>
    /// <param name="n">CPU/memory cost parameter</param>
    /// <param name="r">Block size parameter</param>
    /// <param name="p">Parallelization parameter</param>
    /// <param name="outputLength">Desired output length</param>
    /// <returns>Derived key</returns>
    public byte[] DeriveKeyFromString(string password, ReadOnlySpan<byte> salt,
        int n, int r, int p, int outputLength)
    {
        if (string.IsNullOrEmpty(password))
        {
            throw new ArgumentException("Password cannot be null or empty", nameof(password));
        }

        var passwordBytes = System.Text.Encoding.UTF8.GetBytes(password);

        try
        {
            return DeriveKey(passwordBytes, salt, n, r, p, outputLength);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(passwordBytes);
        }
    }

    /// <summary>
    /// Validates scrypt parameters
    /// </summary>
    /// <param name="password">Password bytes</param>
    /// <param name="salt">Salt bytes</param>
    /// <param name="n">CPU/memory cost parameter</param>
    /// <param name="r">Block size parameter</param>
    /// <param name="p">Parallelization parameter</param>
    /// <param name="outputLength">Output length</param>
    public void ValidateParameters(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt,
        int n, int r, int p, int outputLength)
    {
        _ = password;
        _ = salt;

        if (n <= 0 || !BitOperations.IsPowerOfTwo(n))
        {
            throw new ArgumentException("N must be a power of 2 greater than 0", nameof(n));
        }

        if (r <= 0)
        {
            throw new ArgumentException("r must be positive", nameof(r));
        }

        if (p <= 0)
        {
            throw new ArgumentException("p must be positive", nameof(p));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentException("Output length must be positive", nameof(outputLength));
        }

        // Check memory requirements (use 128L to ensure long arithmetic and prevent overflow)
        var memoryRequired = 128L * r * n * p;
        if (memoryRequired > DEFAULT_MAX_MEMORY)
        {
            throw new ArgumentException($"Parameters require too much memory: {memoryRequired} bytes (max: {DEFAULT_MAX_MEMORY})", nameof(n));
        }

        // RFC 7914 constraint: p <= (2^32 - 1) * 32 / (128 * r)
        var maxP = ((1L << 32) - 1) * 32 / (128 * r);
        if (p > maxP)
        {
            throw new ArgumentException($"p too large for given r (max: {maxP})", nameof(p));
        }
    }

    /// <summary>
    /// Generates a random salt for scrypt
    /// </summary>
    /// <param name="length">Salt length (default: 32 bytes)</param>
    /// <returns>Random salt</returns>
    public static byte[] GenerateRandomSalt(int length = DEFAULT_SALT_LENGTH)
        => KdfConstants.GenerateRandomSalt(length);

    /// <summary>
    /// Gets recommended parameters for different use cases
    /// </summary>
    /// <param name="useCase">scrypt use case</param>
    /// <returns>Recommended parameters</returns>
    public ScryptParameters GetRecommendedParameters(ScryptUseCase useCase)
    {
        return useCase switch
        {
            ScryptUseCase.Interactive => new ScryptParameters
            {
                N = 32768,      // 2^15
                R = 8,
                P = 1,
                SaltLength = DEFAULT_SALT_LENGTH,
                OutputLength = 32,
                Description = "Interactive login (fast)"
            },
            ScryptUseCase.Sensitive => new ScryptParameters
            {
                N = 1048576,    // 2^20
                R = 8,
                P = 1,
                SaltLength = DEFAULT_SALT_LENGTH,
                OutputLength = 32,
                Description = "Sensitive data (slow)"
            },
            ScryptUseCase.FileEncryption => new ScryptParameters
            {
                N = 65536,      // 2^16
                R = 8,
                P = 1,
                SaltLength = 32,
                OutputLength = 64,
                Description = "File encryption keys"
            },
            ScryptUseCase.LegacyCompatibility => new ScryptParameters
            {
                N = 16384,      // 2^14
                R = 8,
                P = 1,
                SaltLength = MIN_SALT_LENGTH,
                OutputLength = 32,
                Description = "Legacy compatibility"
            },
            _ => throw new ArgumentException($"Unknown use case: {useCase}", nameof(useCase))
        };
    }

    /// <summary>
    /// Calculates memory usage for given parameters
    /// </summary>
    /// <param name="n">CPU/memory cost parameter</param>
    /// <param name="r">Block size parameter</param>
    /// <param name="p">Parallelization parameter</param>
    /// <returns>Memory usage in bytes</returns>
    public static long CalculateMemoryUsage(int n, int r, int p)
    {
        return (long)128 * r * n * p;
    }

    /// <summary>
    /// Suggests parameters for target memory usage
    /// </summary>
    /// <param name="targetMemoryMB">Target memory usage in MB</param>
    /// <returns>Suggested parameters</returns>
    public static (int N, int R, int P) SuggestParameters(int targetMemoryMB)
    {
        if (targetMemoryMB <= 0)
        {
            throw new ArgumentException("Target memory must be positive", nameof(targetMemoryMB));
        }

        var targetBytes = (long)targetMemoryMB * 1024 * 1024;
        var r = DEFAULT_R;
        var p = DEFAULT_P;

        var n = (int)(targetBytes / (128 * r * p));

#if !NETSTANDARD
        n = (int)Math.Pow(2, Math.Floor(Math.Log2(n)));
#else
        n = (int)Math.Pow(2, Math.Floor(Math.Log(n) / Math.Log(2)));
#endif

        n = Math.Max(n, MIN_RECOMMENDED_N);

        return (n, r, p);
    }

    /// <summary>
    /// ROMix function - the core memory-hard component of scrypt (word-native, pooled buffers)
    /// </summary>
    /// <param name="block">128*r byte block to process</param>
    /// <param name="n">Number of iterations</param>
    internal static void ROMix(Span<byte> block, int n)
    {
#if NET8_0_OR_GREATER
        if (Sse2.IsSupported)
        {
            ROMixSse2(block, n);
            return;
        }
#endif
        ROMixScalar(block, n);
    }

#if NET8_0_OR_GREATER
    internal static void ROMixSse2(Span<byte> block, int n)
    {
        var wordCount = block.Length >> 2;
        var vLen = checked(n * wordCount);
        var vArr = ArrayPool<uint>.Shared.Rent(vLen);
        var xArr = ArrayPool<uint>.Shared.Rent(wordCount);
        var yArr = ArrayPool<uint>.Shared.Rent(wordCount);
        var r = wordCount >> 5;
        var mask = (uint)(n - 1);

        try
        {
            var v = vArr.AsSpan(0, vLen);
            var x = xArr.AsSpan(0, wordCount);
            var y = yArr.AsSpan(0, wordCount);

            for (var i = 0; i < wordCount; i++)
            {
                x[i] = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(i << 2, 4));
            }

            // Diagonalize every 16-word chunk once before entering ROMix loops
            for (var off = 0; off < wordCount; off += 16)
            {
                DiagonalizeBlock(x.Slice(off, 16));
            }

            for (var i = 0; i < n; i++)
            {
                x.CopyTo(v.Slice(i * wordCount, wordCount));
                BlockMixSse2(x, y, r);
                (xArr, yArr) = (yArr, xArr);
                x = xArr.AsSpan(0, wordCount);
                y = yArr.AsSpan(0, wordCount);
            }

            var lastChunkOffset = wordCount - 16;
            for (var i = 0; i < n; i++)
            {
                // Word 0 of the last 16-word chunk is invariant under diagonalization
                var j = (int)(x[lastChunkOffset] & mask);
                XorWords(x, v.Slice(j * wordCount, wordCount));
                BlockMixSse2(x, y, r);
                (xArr, yArr) = (yArr, xArr);
                x = xArr.AsSpan(0, wordCount);
                y = yArr.AsSpan(0, wordCount);
            }

            // Undiagonalize every 16-word chunk once before writing bytes out
            for (var off = 0; off < wordCount; off += 16)
            {
                UndiagonalizeBlock(x.Slice(off, 16));
            }

            for (var i = 0; i < wordCount; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(i << 2, 4), x[i]);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(vArr.AsSpan(0, vLen)));
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(xArr.AsSpan(0, wordCount)));
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(yArr.AsSpan(0, wordCount)));
            ArrayPool<uint>.Shared.Return(vArr);
            ArrayPool<uint>.Shared.Return(xArr);
            ArrayPool<uint>.Shared.Return(yArr);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void DiagonalizeBlock(Span<uint> b)
    {
        uint t0 = b[0], t1 = b[1], t2 = b[2], t3 = b[3];
        uint t4 = b[4], t5 = b[5], t6 = b[6], t7 = b[7];
        uint t8 = b[8], t9 = b[9], t10 = b[10], t11 = b[11];
        uint t12 = b[12], t13 = b[13], t14 = b[14], t15 = b[15];

        b[0] = t0; b[1] = t5; b[2] = t10; b[3] = t15;
        b[4] = t4; b[5] = t9; b[6] = t14; b[7] = t3;
        b[8] = t8; b[9] = t13; b[10] = t2; b[11] = t7;
        b[12] = t12; b[13] = t1; b[14] = t6; b[15] = t11;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void UndiagonalizeBlock(Span<uint> b)
    {
        uint d0 = b[0], d1 = b[1], d2 = b[2], d3 = b[3];
        uint d4 = b[4], d5 = b[5], d6 = b[6], d7 = b[7];
        uint d8 = b[8], d9 = b[9], d10 = b[10], d11 = b[11];
        uint d12 = b[12], d13 = b[13], d14 = b[14], d15 = b[15];

        b[0] = d0; b[5] = d1; b[10] = d2; b[15] = d3;
        b[4] = d4; b[9] = d5; b[14] = d6; b[3] = d7;
        b[8] = d8; b[13] = d9; b[2] = d10; b[7] = d11;
        b[12] = d12; b[1] = d13; b[6] = d14; b[11] = d15;
    }

    private static void BlockMixSse2(ReadOnlySpan<uint> input, Span<uint> output, int r)
    {
        ref var inRef = ref MemoryMarshal.GetReference(input);
        ref var outRef = ref MemoryMarshal.GetReference(output);
        var chunks = 2 * r;
        var lastOff = (nuint)((chunks - 1) * 16);

        var d0 = Vector128.LoadUnsafe(ref inRef, lastOff);
        var d1 = Vector128.LoadUnsafe(ref inRef, lastOff + 4);
        var d2 = Vector128.LoadUnsafe(ref inRef, lastOff + 8);
        var d3 = Vector128.LoadUnsafe(ref inRef, lastOff + 12);

        for (var i = 0; i < chunks; i++)
        {
            var inOff = (nuint)(i * 16);
            d0 ^= Vector128.LoadUnsafe(ref inRef, inOff);
            d1 ^= Vector128.LoadUnsafe(ref inRef, inOff + 4);
            d2 ^= Vector128.LoadUnsafe(ref inRef, inOff + 8);
            d3 ^= Vector128.LoadUnsafe(ref inRef, inOff + 12);

            var o0 = d0;
            var o1 = d1;
            var o2 = d2;
            var o3 = d3;

            // 8 rounds (4 double rounds) in diagonalized layout
            SalsaDoubleRoundDiagSse2(ref d0, ref d1, ref d2, ref d3);
            SalsaDoubleRoundDiagSse2(ref d0, ref d1, ref d2, ref d3);
            SalsaDoubleRoundDiagSse2(ref d0, ref d1, ref d2, ref d3);
            SalsaDoubleRoundDiagSse2(ref d0, ref d1, ref d2, ref d3);

            d0 += o0;
            d1 += o1;
            d2 += o2;
            d3 += o3;

            var outOff = (nuint)(((i & 1) == 0 ? i >> 1 : r + (i >> 1)) * 16);
            d0.StoreUnsafe(ref outRef, outOff);
            d1.StoreUnsafe(ref outRef, outOff + 4);
            d2.StoreUnsafe(ref outRef, outOff + 8);
            d3.StoreUnsafe(ref outRef, outOff + 12);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void SalsaDoubleRoundDiagSse2(
        ref Vector128<uint> d0,
        ref Vector128<uint> d1,
        ref Vector128<uint> d2,
        ref Vector128<uint> d3)
    {
        // Column quarter-round: (d0, d1, d2, d3)
        var t = d0 + d3;
        d1 ^= Sse2.ShiftLeftLogical(t, 7) | Sse2.ShiftRightLogical(t, 25);
        t = d1 + d0;
        d2 ^= Sse2.ShiftLeftLogical(t, 9) | Sse2.ShiftRightLogical(t, 23);
        t = d2 + d1;
        d3 ^= Sse2.ShiftLeftLogical(t, 13) | Sse2.ShiftRightLogical(t, 19);
        t = d3 + d2;
        d0 ^= Sse2.ShiftLeftLogical(t, 18) | Sse2.ShiftRightLogical(t, 14);

        // Transpose to row order
        var b = Sse2.Shuffle(d3, 0x39);
        var c = Sse2.Shuffle(d2, 0x4E);
        var d = Sse2.Shuffle(d1, 0x93);

        // Row quarter-round: (d0, b, c, d)
        t = d0 + d;
        b ^= Sse2.ShiftLeftLogical(t, 7) | Sse2.ShiftRightLogical(t, 25);
        t = b + d0;
        c ^= Sse2.ShiftLeftLogical(t, 9) | Sse2.ShiftRightLogical(t, 23);
        t = c + b;
        d ^= Sse2.ShiftLeftLogical(t, 13) | Sse2.ShiftRightLogical(t, 19);
        t = d + c;
        d0 ^= Sse2.ShiftLeftLogical(t, 18) | Sse2.ShiftRightLogical(t, 14);

        // Undo transpose
        d1 = Sse2.Shuffle(d, 0x39);
        d2 = Sse2.Shuffle(c, 0x4E);
        d3 = Sse2.Shuffle(b, 0x93);
    }
#endif

    internal static void ROMixScalar(Span<byte> block, int n)
    {
        var wordCount = block.Length >> 2;
        var vLen = checked(n * wordCount);
        var vArr = ArrayPool<uint>.Shared.Rent(vLen);
        var xArr = ArrayPool<uint>.Shared.Rent(wordCount);
        var yArr = ArrayPool<uint>.Shared.Rent(wordCount);
        var r = wordCount >> 5;
        var mask = (uint)(n - 1);

        try
        {
            var v = vArr.AsSpan(0, vLen);
            var x = xArr.AsSpan(0, wordCount);
            var y = yArr.AsSpan(0, wordCount);

            for (var i = 0; i < wordCount; i++)
            {
                x[i] = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(i << 2, 4));
            }

            for (var i = 0; i < n; i++)
            {
                x.CopyTo(v.Slice(i * wordCount, wordCount));
                BlockMixScalar(x, y, r);
                (xArr, yArr) = (yArr, xArr);
                x = xArr.AsSpan(0, wordCount);
                y = yArr.AsSpan(0, wordCount);
            }

            var lastChunkOffset = wordCount - 16;
            for (var i = 0; i < n; i++)
            {
                var j = (int)(x[lastChunkOffset] & mask);
                XorWords(x, v.Slice(j * wordCount, wordCount));
                BlockMixScalar(x, y, r);
                (xArr, yArr) = (yArr, xArr);
                x = xArr.AsSpan(0, wordCount);
                y = yArr.AsSpan(0, wordCount);
            }

            for (var i = 0; i < wordCount; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(i << 2, 4), x[i]);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(vArr.AsSpan(0, vLen)));
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(xArr.AsSpan(0, wordCount)));
            SecureMemoryOperations.SecureClear(MemoryMarshal.AsBytes(yArr.AsSpan(0, wordCount)));
            ArrayPool<uint>.Shared.Return(vArr);
            ArrayPool<uint>.Shared.Return(xArr);
            ArrayPool<uint>.Shared.Return(yArr);
        }
    }

    private static void BlockMixScalar(ReadOnlySpan<uint> input, Span<uint> output, int r)
    {
        var chunks = 2 * r;
        var lastOff = (chunks - 1) * 16;

        uint x0 = input[lastOff], x1 = input[lastOff + 1], x2 = input[lastOff + 2], x3 = input[lastOff + 3];
        uint x4 = input[lastOff + 4], x5 = input[lastOff + 5], x6 = input[lastOff + 6], x7 = input[lastOff + 7];
        uint x8 = input[lastOff + 8], x9 = input[lastOff + 9], x10 = input[lastOff + 10], x11 = input[lastOff + 11];
        uint x12 = input[lastOff + 12], x13 = input[lastOff + 13], x14 = input[lastOff + 14], x15 = input[lastOff + 15];

        for (var i = 0; i < chunks; i++)
        {
            var inOff = i * 16;
            x0 ^= input[inOff]; x1 ^= input[inOff + 1]; x2 ^= input[inOff + 2]; x3 ^= input[inOff + 3];
            x4 ^= input[inOff + 4]; x5 ^= input[inOff + 5]; x6 ^= input[inOff + 6]; x7 ^= input[inOff + 7];
            x8 ^= input[inOff + 8]; x9 ^= input[inOff + 9]; x10 ^= input[inOff + 10]; x11 ^= input[inOff + 11];
            x12 ^= input[inOff + 12]; x13 ^= input[inOff + 13]; x14 ^= input[inOff + 14]; x15 ^= input[inOff + 15];

            uint o0 = x0, o1 = x1, o2 = x2, o3 = x3;
            uint o4 = x4, o5 = x5, o6 = x6, o7 = x7;
            uint o8 = x8, o9 = x9, o10 = x10, o11 = x11;
            uint o12 = x12, o13 = x13, o14 = x14, o15 = x15;

            for (var round = 0; round < 4; round++)
            {
                // Column rounds
                QuarterRound(ref x0, ref x4, ref x8, ref x12);
                QuarterRound(ref x5, ref x9, ref x13, ref x1);
                QuarterRound(ref x10, ref x14, ref x2, ref x6);
                QuarterRound(ref x15, ref x3, ref x7, ref x11);

                // Row rounds
                QuarterRound(ref x0, ref x1, ref x2, ref x3);
                QuarterRound(ref x5, ref x6, ref x7, ref x4);
                QuarterRound(ref x10, ref x11, ref x8, ref x9);
                QuarterRound(ref x15, ref x12, ref x13, ref x14);
            }

            x0 += o0; x1 += o1; x2 += o2; x3 += o3;
            x4 += o4; x5 += o5; x6 += o6; x7 += o7;
            x8 += o8; x9 += o9; x10 += o10; x11 += o11;
            x12 += o12; x13 += o13; x14 += o14; x15 += o15;

            var outOff = ((i & 1) == 0 ? i >> 1 : r + (i >> 1)) * 16;
            output[outOff] = x0; output[outOff + 1] = x1; output[outOff + 2] = x2; output[outOff + 3] = x3;
            output[outOff + 4] = x4; output[outOff + 5] = x5; output[outOff + 6] = x6; output[outOff + 7] = x7;
            output[outOff + 8] = x8; output[outOff + 9] = x9; output[outOff + 10] = x10; output[outOff + 11] = x11;
            output[outOff + 12] = x12; output[outOff + 13] = x13; output[outOff + 14] = x14; output[outOff + 15] = x15;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        b ^= BitOperations.RotateLeft(a + d, 7);
        c ^= BitOperations.RotateLeft(b + a, 9);
        d ^= BitOperations.RotateLeft(c + b, 13);
        a ^= BitOperations.RotateLeft(d + c, 18);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorWords(Span<uint> dst, ReadOnlySpan<uint> src)
    {
#if NET8_0_OR_GREATER
        if (Vector256.IsHardwareAccelerated)
        {
            ref var dstRef = ref MemoryMarshal.GetReference(dst);
            ref var srcRef = ref MemoryMarshal.GetReference(src);
            var i = 0;
            for (; i + 8 <= dst.Length; i += 8)
            {
                (Vector256.LoadUnsafe(ref dstRef, (nuint)i) ^ Vector256.LoadUnsafe(ref srcRef, (nuint)i))
                    .StoreUnsafe(ref dstRef, (nuint)i);
            }

            for (; i < dst.Length; i++)
            {
                dst[i] ^= src[i];
            }

            return;
        }
#endif
        for (var i = 0; i < dst.Length; i++)
        {
            dst[i] ^= src[i];
        }
    }
}

/// <summary>
/// scrypt use cases for parameter recommendations
/// </summary>
public enum ScryptUseCase
{
    /// <summary>Interactive login scenarios (fast)</summary>
    Interactive,
    /// <summary>Sensitive data protection (slow)</summary>
    Sensitive,
    /// <summary>File encryption keys</summary>
    FileEncryption,
    /// <summary>Legacy system compatibility</summary>
    LegacyCompatibility
}

/// <summary>
/// scrypt parameters for different use cases
/// </summary>
public class ScryptParameters
{
    /// <summary>CPU/memory cost parameter (must be power of 2)</summary>
    public int N { get; set; }

    /// <summary>Block size parameter</summary>
    public int R { get; set; }

    /// <summary>Parallelization parameter</summary>
    public int P { get; set; }

    /// <summary>Recommended salt length</summary>
    public int SaltLength { get; set; }

    /// <summary>Recommended output length</summary>
    public int OutputLength { get; set; }

    /// <summary>Description of the parameters</summary>
    public string Description { get; set; } = string.Empty;

    /// <summary>Memory usage in bytes</summary>
    public long MemoryUsage => (long)128 * R * N * P;

    /// <summary>Memory usage in MB</summary>
    public double MemoryUsageMB => MemoryUsage / (1024.0 * 1024.0);
}
