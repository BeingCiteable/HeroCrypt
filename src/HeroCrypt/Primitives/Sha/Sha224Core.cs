using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Sha;

/// <summary>
/// Pure-managed NIST FIPS 180-4 SHA-224 cryptographic hash implementation with zero-allocation span hashing.
/// </summary>
internal static class Sha224Core
{
    /// <summary>The size of a SHA-224 digest in bytes (28 bytes / 224 bits).</summary>
    public const int DigestSize = 28;

    /// <summary>The compression block size of SHA-224 in bytes (64 bytes / 512 bits).</summary>
    public const int BlockSize = 64;

    private static readonly uint[] RoundConstants =
    [
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    ];

    /// <summary>
    /// Computes the 28-byte SHA-224 digest of <paramref name="data"/>.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <returns>The 28-byte SHA-224 digest.</returns>
    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        var digest = new byte[DigestSize];
        TryHash(data, digest, out _);
        return digest;
    }

    /// <summary>
    /// Attempts to compute the 28-byte SHA-224 digest of <paramref name="data"/> into <paramref name="destination"/>
    /// with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The buffer to receive the 28-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 28; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryHash(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        if (destination.Length < DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

        Span<uint> state = stackalloc uint[8];
        Span<uint> w = stackalloc uint[64];
        Span<byte> tail = stackalloc byte[128];

        try
        {
            InitializeState(state);

            var offset = 0;
            while (data.Length - offset >= BlockSize)
            {
                Compress(data.Slice(offset, BlockSize), state, w);
                offset += BlockSize;
            }

            var remaining = data.Length - offset;
            tail.Clear();
            if (remaining > 0)
            {
                data.Slice(offset, remaining).CopyTo(tail);
            }

            tail[remaining] = 0x80;
            var paddedLength = remaining < 56 ? 64 : 128;
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 8, 8), (ulong)data.Length * 8);

            Compress(tail[..64], state, w);
            if (paddedLength == 128)
            {
                Compress(tail.Slice(64, 64), state, w);
            }

            WriteDigest(state, destination);
            bytesWritten = DigestSize;
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(tail);
            SecureMemoryOperations.SecureClear(w);
            SecureMemoryOperations.SecureClear(state);
        }
    }

    /// <summary>
    /// Computes the 28-byte HMAC-SHA-224 authentication code of <paramref name="data"/> using <paramref name="key"/>.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    /// <param name="data">The message to authenticate.</param>
    /// <returns>The 28-byte HMAC-SHA-224 tag.</returns>
    public static byte[] ComputeHmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        var tag = new byte[DigestSize];
        TryComputeHmac(key, data, tag, out _);
        return tag;
    }

    /// <summary>
    /// Attempts to compute the 28-byte HMAC-SHA-224 authentication code of <paramref name="data"/> into <paramref name="destination"/>
    /// with zero heap allocations.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    /// <param name="data">The message to authenticate.</param>
    /// <param name="destination">The buffer to receive the 28-byte tag.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 28; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeHmac(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten)
    {
        if (destination.Length < DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

        Span<byte> keyBlock = stackalloc byte[BlockSize];
        Span<byte> pad = stackalloc byte[BlockSize];
        Span<byte> innerDigest = stackalloc byte[DigestSize];
        Span<uint> state = stackalloc uint[8];
        Span<uint> w = stackalloc uint[64];
        Span<byte> tail = stackalloc byte[128];

        try
        {
            keyBlock.Clear();
            if (key.Length > BlockSize)
            {
                TryHash(key, keyBlock, out _);
            }
            else
            {
                key.CopyTo(keyBlock);
            }

            // Inner hash: SHA-224((keyBlock ^ 0x36) || data)
            for (var i = 0; i < BlockSize; i++)
            {
                pad[i] = (byte)(keyBlock[i] ^ 0x36);
            }

            InitializeState(state);
            Compress(pad, state, w);

            var offset = 0;
            while (data.Length - offset >= BlockSize)
            {
                Compress(data.Slice(offset, BlockSize), state, w);
                offset += BlockSize;
            }

            var remaining = data.Length - offset;
            tail.Clear();
            if (remaining > 0)
            {
                data.Slice(offset, remaining).CopyTo(tail);
            }

            tail[remaining] = 0x80;
            var paddedLength = remaining < 56 ? 64 : 128;
            var innerTotalBytes = BlockSize + (ulong)data.Length;
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 8, 8), innerTotalBytes * 8);

            Compress(tail[..64], state, w);
            if (paddedLength == 128)
            {
                Compress(tail.Slice(64, 64), state, w);
            }

            WriteDigest(state, innerDigest);

            // Outer hash: SHA-224((keyBlock ^ 0x5C) || innerDigest)
            for (var i = 0; i < BlockSize; i++)
            {
                pad[i] = (byte)(keyBlock[i] ^ 0x5C);
            }

            InitializeState(state);
            Compress(pad, state, w);

            tail.Clear();
            innerDigest.CopyTo(tail);
            tail[DigestSize] = 0x80;
            var outerTotalBytes = (ulong)(BlockSize + DigestSize);
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(56, 8), outerTotalBytes * 8);
            Compress(tail[..64], state, w);

            WriteDigest(state, destination);
            bytesWritten = DigestSize;
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyBlock);
            SecureMemoryOperations.SecureClear(pad);
            SecureMemoryOperations.SecureClear(innerDigest);
            SecureMemoryOperations.SecureClear(tail);
            SecureMemoryOperations.SecureClear(w);
            SecureMemoryOperations.SecureClear(state);
        }
    }

    /// <summary>
    /// Creates an incremental SHA-224 hasher for streaming inputs.
    /// </summary>
    public static Incremental CreateIncremental() => new(key: default);

    /// <summary>
    /// Creates an incremental HMAC-SHA-224 hasher for streaming inputs.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    public static Incremental CreateHmacIncremental(ReadOnlySpan<byte> key) => new(key);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void InitializeState(Span<uint> state)
    {
        state[0] = 0xc1059ed8u;
        state[1] = 0x367cd507u;
        state[2] = 0x3070dd17u;
        state[3] = 0xf70e5939u;
        state[4] = 0xffc00b31u;
        state[5] = 0x68581511u;
        state[6] = 0x64f98fa7u;
        state[7] = 0xbefa4fa4u;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteDigest(ReadOnlySpan<uint> state, Span<byte> destination)
    {
        for (var i = 0; i < 7; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(i * 4, 4), state[i]);
        }
    }

    private static void Compress(ReadOnlySpan<byte> block, Span<uint> state, Span<uint> w)
    {
        for (var i = 0; i < 16; i++)
        {
            w[i] = BinaryPrimitives.ReadUInt32BigEndian(block.Slice(i * 4, 4));
        }

        unchecked
        {
            for (var i = 16; i < 64; i++)
            {
                var w15 = w[i - 15];
                var s0 = BitOperations.RotateRight(w15, 7) ^ BitOperations.RotateRight(w15, 18) ^ (w15 >> 3);
                var w2 = w[i - 2];
                var s1 = BitOperations.RotateRight(w2, 17) ^ BitOperations.RotateRight(w2, 19) ^ (w2 >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            var a = state[0];
            var b = state[1];
            var c = state[2];
            var d = state[3];
            var e = state[4];
            var f = state[5];
            var g = state[6];
            var h = state[7];

            for (var i = 0; i < 64; i++)
            {
                var s1 = BitOperations.RotateRight(e, 6) ^ BitOperations.RotateRight(e, 11) ^ BitOperations.RotateRight(e, 25);
                var ch = (e & f) ^ (~e & g);
                var temp1 = h + s1 + ch + RoundConstants[i] + w[i];
                var s0 = BitOperations.RotateRight(a, 2) ^ BitOperations.RotateRight(a, 13) ^ BitOperations.RotateRight(a, 22);
                var maj = (a & b) ^ (a & c) ^ (b & c);
                var temp2 = s0 + maj;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
            state[4] += e;
            state[5] += f;
            state[6] += g;
            state[7] += h;
        }
    }

    /// <summary>
    /// Incremental SHA-224 / HMAC-SHA-224 hasher for streaming inputs.
    /// </summary>
    internal sealed class Incremental : IDisposable
    {
        private readonly uint[] state = new uint[8];
        private readonly uint[] work = new uint[64];
        private readonly byte[] buffer = new byte[BlockSize];
        private readonly byte[]? outerPad;
        private int bufferLength;
        private ulong totalBytes;
        private bool disposed;

        internal Incremental(ReadOnlySpan<byte> key)
        {
            InitializeState(state);
            if (!key.IsEmpty)
            {
                Span<byte> keyBlock = stackalloc byte[BlockSize];
                Span<byte> innerPad = stackalloc byte[BlockSize];
                try
                {
                    keyBlock.Clear();
                    if (key.Length > BlockSize)
                    {
                        TryHash(key, keyBlock, out _);
                    }
                    else
                    {
                        key.CopyTo(keyBlock);
                    }

                    outerPad = new byte[BlockSize];
                    for (var i = 0; i < BlockSize; i++)
                    {
                        innerPad[i] = (byte)(keyBlock[i] ^ 0x36);
                        outerPad[i] = (byte)(keyBlock[i] ^ 0x5C);
                    }

                    Compress(innerPad, state, work);
                    totalBytes = BlockSize;
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(keyBlock);
                    SecureMemoryOperations.SecureClear(innerPad);
                }
            }
        }

        /// <summary>
        /// Appends data to the incremental hash computation.
        /// </summary>
        /// <param name="data">The data to append.</param>
        public void AppendData(ReadOnlySpan<byte> data)
        {
            if (data.IsEmpty)
            {
                return;
            }

            totalBytes += (ulong)data.Length;
            var offset = 0;

            if (bufferLength > 0)
            {
                var toCopy = Math.Min(BlockSize - bufferLength, data.Length);
                data[..toCopy].CopyTo(buffer.AsSpan(bufferLength));
                bufferLength += toCopy;
                offset += toCopy;

                if (bufferLength == BlockSize)
                {
                    Compress(buffer, state, work);
                    bufferLength = 0;
                }
            }

            while (data.Length - offset >= BlockSize)
            {
                Compress(data.Slice(offset, BlockSize), state, work);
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
        /// Finalizes the computation and returns the 28-byte digest.
        /// </summary>
        /// <returns>The 28-byte digest.</returns>
        public byte[] GetHashAndReset()
        {
            var result = new byte[DigestSize];
            Span<byte> tail = stackalloc byte[128];
            Span<byte> innerDigest = stackalloc byte[DigestSize];
            try
            {
                tail.Clear();
                if (bufferLength > 0)
                {
                    buffer.AsSpan(0, bufferLength).CopyTo(tail);
                }

                tail[bufferLength] = 0x80;
                var paddedLength = bufferLength < 56 ? 64 : 128;
                BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 8, 8), totalBytes * 8);

                Compress(tail[..64], state, work);
                if (paddedLength == 128)
                {
                    Compress(tail.Slice(64, 64), state, work);
                }

                if (outerPad != null)
                {
                    WriteDigest(state, innerDigest);

                    InitializeState(state);
                    Compress(outerPad, state, work);

                    tail.Clear();
                    innerDigest.CopyTo(tail);
                    tail[DigestSize] = 0x80;
                    BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(56, 8), (ulong)(BlockSize + DigestSize) * 8);
                    Compress(tail[..64], state, work);
                }

                WriteDigest(state, result);
                return result;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(tail);
                SecureMemoryOperations.SecureClear(innerDigest);
                Reset();
            }
        }

        private void Reset()
        {
            InitializeState(state);
            SecureMemoryOperations.SecureClear(buffer);
            SecureMemoryOperations.SecureClear(work);
            bufferLength = 0;
            totalBytes = 0;

            if (outerPad != null)
            {
                Span<byte> innerPad = stackalloc byte[BlockSize];
                try
                {
                    for (var i = 0; i < BlockSize; i++)
                    {
                        innerPad[i] = (byte)(outerPad[i] ^ 0x5C ^ 0x36);
                    }

                    Compress(innerPad, state, work);
                    totalBytes = BlockSize;
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(innerPad);
                }
            }
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (disposed)
            {
                return;
            }

            SecureMemoryOperations.SecureClear(state);
            SecureMemoryOperations.SecureClear(work);
            SecureMemoryOperations.SecureClear(buffer);
            if (outerPad != null)
            {
                SecureMemoryOperations.SecureClear(outerPad);
            }

            disposed = true;
        }
    }
}
