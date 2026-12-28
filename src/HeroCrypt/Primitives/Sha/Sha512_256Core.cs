using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Sha;

/// <summary>
/// Pure-managed NIST FIPS 180-4 SHA-512/256 cryptographic hash implementation with zero-allocation span hashing.
/// </summary>
internal static class Sha512_256Core
{
    /// <summary>The size of a SHA-512/256 digest in bytes (32 bytes / 256 bits).</summary>
    public const int DigestSize = 32;

    /// <summary>The compression block size of SHA-512/256 in bytes (128 bytes / 1024 bits).</summary>
    public const int BlockSize = 128;

    private static readonly ulong[] RoundConstants =
    [
        0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
        0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
        0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
        0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
        0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
        0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
        0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
        0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
        0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
        0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
        0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
        0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
        0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
        0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
        0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
        0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
        0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
        0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
        0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
        0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL
    ];

    /// <summary>
    /// Computes the 32-byte SHA-512/256 digest of <paramref name="data"/>.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <returns>The 32-byte SHA-512/256 digest.</returns>
    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        var digest = new byte[DigestSize];
        TryHash(data, digest, out _);
        return digest;
    }

    /// <summary>
    /// Attempts to compute the 32-byte SHA-512/256 digest of <paramref name="data"/> into <paramref name="destination"/>
    /// with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryHash(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        if (destination.Length < DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

        Span<ulong> state = stackalloc ulong[8];
        Span<ulong> w = stackalloc ulong[80];
        Span<byte> tail = stackalloc byte[256];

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
            var paddedLength = remaining < 112 ? 128 : 256;
            var totalBytes = (ulong)data.Length;
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 16, 8), totalBytes >> 61);
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 8, 8), totalBytes << 3);

            Compress(tail[..128], state, w);
            if (paddedLength == 256)
            {
                Compress(tail.Slice(128, 128), state, w);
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
    /// Computes the 32-byte HMAC-SHA-512/256 authentication code of <paramref name="data"/> using <paramref name="key"/>.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    /// <param name="data">The message to authenticate.</param>
    /// <returns>The 32-byte HMAC-SHA-512/256 tag.</returns>
    public static byte[] ComputeHmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        var tag = new byte[DigestSize];
        TryComputeHmac(key, data, tag, out _);
        return tag;
    }

    /// <summary>
    /// Attempts to compute the 32-byte HMAC-SHA-512/256 authentication code of <paramref name="data"/> into <paramref name="destination"/>
    /// with zero heap allocations.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    /// <param name="data">The message to authenticate.</param>
    /// <param name="destination">The buffer to receive the 32-byte tag.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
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
        Span<ulong> state = stackalloc ulong[8];
        Span<ulong> w = stackalloc ulong[80];
        Span<byte> tail = stackalloc byte[256];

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

            // Inner hash: SHA-512/256((keyBlock ^ 0x36) || data)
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
            var paddedLength = remaining < 112 ? 128 : 256;
            var innerTotalBytes = BlockSize + (ulong)data.Length;
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 16, 8), innerTotalBytes >> 61);
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 8, 8), innerTotalBytes << 3);

            Compress(tail[..128], state, w);
            if (paddedLength == 256)
            {
                Compress(tail.Slice(128, 128), state, w);
            }

            WriteDigest(state, innerDigest);

            // Outer hash: SHA-512/256((keyBlock ^ 0x5C) || innerDigest)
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
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(112, 8), outerTotalBytes >> 61);
            BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(120, 8), outerTotalBytes << 3);
            Compress(tail[..128], state, w);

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
    /// Creates an incremental SHA-512/256 hasher for streaming inputs.
    /// </summary>
    public static Incremental CreateIncremental() => new(key: default);

    /// <summary>
    /// Creates an incremental HMAC-SHA-512/256 hasher for streaming inputs.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    public static Incremental CreateHmacIncremental(ReadOnlySpan<byte> key) => new(key);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void InitializeState(Span<ulong> state)
    {
        state[0] = 0x22312194fc2bf72cUL;
        state[1] = 0x9f555fa3c84c64c2UL;
        state[2] = 0x2393b86b6f53b151UL;
        state[3] = 0x963877195940eabdUL;
        state[4] = 0x96283ee2a88effe3UL;
        state[5] = 0xbe5e1e2553863992UL;
        state[6] = 0x2b0199fc2c85b8aaUL;
        state[7] = 0x0eb72ddc81c52ca2UL;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteDigest(ReadOnlySpan<ulong> state, Span<byte> destination)
    {
        for (var i = 0; i < 4; i++)
        {
            BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(i * 8, 8), state[i]);
        }
    }

    private static void Compress(ReadOnlySpan<byte> block, Span<ulong> state, Span<ulong> w)
    {
        for (var i = 0; i < 16; i++)
        {
            w[i] = BinaryPrimitives.ReadUInt64BigEndian(block.Slice(i * 8, 8));
        }

        unchecked
        {
            for (var i = 16; i < 80; i++)
            {
                var w15 = w[i - 15];
                var s0 = BitOperations.RotateRight(w15, 1) ^ BitOperations.RotateRight(w15, 8) ^ (w15 >> 7);
                var w2 = w[i - 2];
                var s1 = BitOperations.RotateRight(w2, 19) ^ BitOperations.RotateRight(w2, 61) ^ (w2 >> 6);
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

            for (var i = 0; i < 80; i++)
            {
                var s1 = BitOperations.RotateRight(e, 14) ^ BitOperations.RotateRight(e, 18) ^ BitOperations.RotateRight(e, 41);
                var ch = (e & f) ^ (~e & g);
                var temp1 = h + s1 + ch + RoundConstants[i] + w[i];
                var s0 = BitOperations.RotateRight(a, 28) ^ BitOperations.RotateRight(a, 34) ^ BitOperations.RotateRight(a, 39);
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
    /// Incremental SHA-512/256 / HMAC-SHA-512/256 hasher for streaming inputs.
    /// </summary>
    internal sealed class Incremental : IDisposable
    {
        private readonly ulong[] state = new ulong[8];
        private readonly ulong[] work = new ulong[80];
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
        /// Finalizes the computation and returns the 32-byte digest.
        /// </summary>
        /// <returns>The 32-byte digest.</returns>
        public byte[] GetHashAndReset()
        {
            var result = new byte[DigestSize];
            Span<byte> tail = stackalloc byte[256];
            Span<byte> innerDigest = stackalloc byte[DigestSize];
            try
            {
                tail.Clear();
                if (bufferLength > 0)
                {
                    buffer.AsSpan(0, bufferLength).CopyTo(tail);
                }

                tail[bufferLength] = 0x80;
                var paddedLength = bufferLength < 112 ? 128 : 256;
                BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 16, 8), totalBytes >> 61);
                BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(paddedLength - 8, 8), totalBytes << 3);

                Compress(tail[..128], state, work);
                if (paddedLength == 256)
                {
                    Compress(tail.Slice(128, 128), state, work);
                }

                if (outerPad != null)
                {
                    WriteDigest(state, innerDigest);

                    InitializeState(state);
                    Compress(outerPad, state, work);

                    tail.Clear();
                    innerDigest.CopyTo(tail);
                    tail[DigestSize] = 0x80;
                    var outerTotalBytes = (ulong)(BlockSize + DigestSize);
                    BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(112, 8), outerTotalBytes >> 61);
                    BinaryPrimitives.WriteUInt64BigEndian(tail.Slice(120, 8), outerTotalBytes << 3);
                    Compress(tail[..128], state, work);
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
