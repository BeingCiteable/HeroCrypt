using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Sha;

/// <summary>
/// Pure-managed NIST FIPS 202 Keccak-f[1600] sponge implementation supporting
/// SHA3-256, SHA3-384, SHA3-512, SHAKE128, and SHAKE256 across all target frameworks and platforms.
/// </summary>
internal static class KeccakCore
{
    internal const int StateLanes = 25;
    internal const int StateBytes = 200;

    internal const int Sha3_256Rate = 136;
    internal const int Sha3_384Rate = 104;
    internal const int Sha3_512Rate = 72;
    internal const int Shake128Rate = 168;
    internal const int Shake256Rate = 136;

    internal const byte Sha3DomainSuffix = 0x06;
    internal const byte ShakeDomainSuffix = 0x1F;

    private static readonly ulong[] RoundConstants =
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
    ];

    private static readonly int[] RhoOffsets =
    [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    ];

    private static readonly int[] PiLanes =
    [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    ];

    /// <summary>
    /// Computes SHA3-256 (32 bytes) into a newly allocated array.
    /// </summary>
    public static byte[] Sha3_256(ReadOnlySpan<byte> data)
    {
        var output = new byte[32];
        Sha3_256(data, output);
        return output;
    }

    /// <summary>
    /// Computes SHA3-256 (32 bytes) into <paramref name="destination"/>.
    /// </summary>
    public static void Sha3_256(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (destination.Length < 32)
        {
            throw new ArgumentException("Destination buffer must be at least 32 bytes.", nameof(destination));
        }

        ComputeOneShot(data, destination[..32], Sha3_256Rate, Sha3DomainSuffix);
    }

    /// <summary>
    /// Computes SHA3-384 (48 bytes) into a newly allocated array.
    /// </summary>
    public static byte[] Sha3_384(ReadOnlySpan<byte> data)
    {
        var output = new byte[48];
        Sha3_384(data, output);
        return output;
    }

    /// <summary>
    /// Computes SHA3-384 (48 bytes) into <paramref name="destination"/>.
    /// </summary>
    public static void Sha3_384(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (destination.Length < 48)
        {
            throw new ArgumentException("Destination buffer must be at least 48 bytes.", nameof(destination));
        }

        ComputeOneShot(data, destination[..48], Sha3_384Rate, Sha3DomainSuffix);
    }

    /// <summary>
    /// Computes SHA3-512 (64 bytes) into a newly allocated array.
    /// </summary>
    public static byte[] Sha3_512(ReadOnlySpan<byte> data)
    {
        var output = new byte[64];
        Sha3_512(data, output);
        return output;
    }

    /// <summary>
    /// Computes SHA3-512 (64 bytes) into <paramref name="destination"/>.
    /// </summary>
    public static void Sha3_512(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (destination.Length < 64)
        {
            throw new ArgumentException("Destination buffer must be at least 64 bytes.", nameof(destination));
        }

        ComputeOneShot(data, destination[..64], Sha3_512Rate, Sha3DomainSuffix);
    }

    /// <summary>
    /// Computes SHAKE128 into <paramref name="destination"/>.
    /// </summary>
    public static void Shake128(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        ComputeOneShot(data, destination, Shake128Rate, ShakeDomainSuffix);
    }

    /// <summary>
    /// Computes SHAKE128 of the specified length.
    /// </summary>
    public static byte[] Shake128(ReadOnlySpan<byte> data, int outputLength)
    {
        if (outputLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be non-negative.");
        }

        var output = new byte[outputLength];
        if (outputLength > 0)
        {
            ComputeOneShot(data, output, Shake128Rate, ShakeDomainSuffix);
        }

        return output;
    }

    /// <summary>
    /// Computes SHAKE256 into <paramref name="destination"/>.
    /// </summary>
    public static void Shake256(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        ComputeOneShot(data, destination, Shake256Rate, ShakeDomainSuffix);
    }

    /// <summary>
    /// Computes SHAKE256 of the specified length.
    /// </summary>
    public static byte[] Shake256(ReadOnlySpan<byte> data, int outputLength)
    {
        if (outputLength < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be non-negative.");
        }

        var output = new byte[outputLength];
        if (outputLength > 0)
        {
            ComputeOneShot(data, output, Shake256Rate, ShakeDomainSuffix);
        }

        return output;
    }

    /// <summary>
    /// Computes SHA3-256 (32 bytes) into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeSha3_256(ReadOnlySpan<byte> data, Span<byte> destination) => Sha3_256(data, destination);

    /// <summary>
    /// Computes SHA3-384 (48 bytes) into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeSha3_384(ReadOnlySpan<byte> data, Span<byte> destination) => Sha3_384(data, destination);

    /// <summary>
    /// Computes SHA3-512 (64 bytes) into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeSha3_512(ReadOnlySpan<byte> data, Span<byte> destination) => Sha3_512(data, destination);

    /// <summary>
    /// Computes SHAKE128 into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeShake128(ReadOnlySpan<byte> data, Span<byte> destination) => Shake128(data, destination);

    /// <summary>
    /// Computes SHAKE256 into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    public static void ComputeShake256(ReadOnlySpan<byte> data, Span<byte> destination) => Shake256(data, destination);

    /// <summary>
    /// Creates an incremental SHAKE128 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateShake128() => new(Shake128Rate, ShakeDomainSuffix);

    /// <summary>
    /// Creates an incremental SHAKE256 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateShake256() => new(Shake256Rate, ShakeDomainSuffix);

    /// <summary>
    /// Creates an incremental SHA3-256 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateSha3_256() => new(Sha3_256Rate, Sha3DomainSuffix);

    /// <summary>
    /// Creates an incremental SHA3-384 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateSha3_384() => new(Sha3_384Rate, Sha3DomainSuffix);

    /// <summary>
    /// Creates an incremental SHA3-512 sponge. Caller must dispose or call <see cref="KeccakSponge.Clear"/> in a <c>finally</c> block.
    /// </summary>
    public static KeccakSponge CreateSha3_512() => new(Sha3_512Rate, Sha3DomainSuffix);

    private static void ComputeOneShot(ReadOnlySpan<byte> data, Span<byte> destination, int rate, byte domainSuffix)
    {
        Span<ulong> state = stackalloc ulong[StateLanes];
        try
        {
            var offset = 0;
            while (data.Length - offset >= rate)
            {
                XorFullBlock(state, data.Slice(offset, rate));
                Permute(state);
                offset += rate;
            }

            var remaining = data.Length - offset;
            if (remaining > 0)
            {
                XorPartialBlock(state, data.Slice(offset, remaining), 0);
            }

            XorByte(state, remaining, domainSuffix);
            XorByte(state, rate - 1, 0x80);
            Permute(state);

            var outOffset = 0;
            while (outOffset < destination.Length)
            {
                var toCopy = Math.Min(rate, destination.Length - outOffset);
                ExtractBytes(state, 0, destination.Slice(outOffset, toCopy));
                outOffset += toCopy;
                if (outOffset < destination.Length)
                {
                    Permute(state);
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(state);
        }
    }

    internal static void Permute(Span<ulong> a)
    {
        Span<ulong> c = stackalloc ulong[5];
        Span<ulong> d = stackalloc ulong[5];
        Span<ulong> row = stackalloc ulong[5];

        try
        {
            for (var round = 0; round < 24; round++)
            {
                // Theta
                c[0] = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
                c[1] = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
                c[2] = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
                c[3] = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
                c[4] = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];

                d[0] = c[4] ^ RotateLeft(c[1], 1);
                d[1] = c[0] ^ RotateLeft(c[2], 1);
                d[2] = c[1] ^ RotateLeft(c[3], 1);
                d[3] = c[2] ^ RotateLeft(c[4], 1);
                d[4] = c[3] ^ RotateLeft(c[0], 1);

                for (var y = 0; y < 25; y += 5)
                {
                    a[y] ^= d[0];
                    a[y + 1] ^= d[1];
                    a[y + 2] ^= d[2];
                    a[y + 3] ^= d[3];
                    a[y + 4] ^= d[4];
                }

                // Rho and Pi
                var current = a[1];
                for (var i = 0; i < 24; i++)
                {
                    var target = PiLanes[i];
                    var temp = a[target];
                    a[target] = RotateLeft(current, RhoOffsets[i]);
                    current = temp;
                }

                // Chi
                for (var y = 0; y < 25; y += 5)
                {
                    row[0] = a[y];
                    row[1] = a[y + 1];
                    row[2] = a[y + 2];
                    row[3] = a[y + 3];
                    row[4] = a[y + 4];

                    a[y] = row[0] ^ (~row[1] & row[2]);
                    a[y + 1] = row[1] ^ (~row[2] & row[3]);
                    a[y + 2] = row[2] ^ (~row[3] & row[4]);
                    a[y + 3] = row[3] ^ (~row[4] & row[0]);
                    a[y + 4] = row[4] ^ (~row[0] & row[1]);
                }

                // Iota
                a[0] ^= RoundConstants[round];
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(c);
            SecureMemoryOperations.SecureClear(d);
            SecureMemoryOperations.SecureClear(row);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong RotateLeft(ulong value, int shift) => (value << shift) | (value >> (64 - shift));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void XorFullBlock(Span<ulong> state, ReadOnlySpan<byte> block)
    {
        var lanes = block.Length >> 3;
        for (var i = 0; i < lanes; i++)
        {
            state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(i << 3, 8));
        }
    }

    internal static void XorPartialBlock(Span<ulong> state, ReadOnlySpan<byte> data, int stateByteOffset)
    {
        var i = 0;
        var pos = stateByteOffset;

        while (i < data.Length && (pos & 7) != 0)
        {
            XorByte(state, pos, data[i]);
            i++;
            pos++;
        }

        while (data.Length - i >= 8)
        {
            state[pos >> 3] ^= BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(i, 8));
            i += 8;
            pos += 8;
        }

        while (i < data.Length)
        {
            XorByte(state, pos, data[i]);
            i++;
            pos++;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void XorByte(Span<ulong> state, int byteOffset, byte value)
    {
        state[byteOffset >> 3] ^= (ulong)value << ((byteOffset & 7) << 3);
    }

    internal static void ExtractBytes(ReadOnlySpan<ulong> state, int stateByteOffset, Span<byte> destination)
    {
        var i = 0;
        var pos = stateByteOffset;

        while (i < destination.Length && (pos & 7) != 0)
        {
            destination[i] = (byte)(state[pos >> 3] >> ((pos & 7) << 3));
            i++;
            pos++;
        }

        while (destination.Length - i >= 8)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(i, 8), state[pos >> 3]);
            i += 8;
            pos += 8;
        }

        while (i < destination.Length)
        {
            destination[i] = (byte)(state[pos >> 3] >> ((pos & 7) << 3));
            i++;
            pos++;
        }
    }

    /// <summary>
    /// Incremental FIPS 202 Keccak sponge supporting multi-part absorb and incremental squeeze.
    /// Always dispose or call <see cref="Clear"/> inside a <c>finally</c> block.
    /// </summary>
    internal sealed class KeccakSponge : IDisposable
    {
        private readonly ulong[] state = new ulong[StateLanes];
        private readonly int rate;
        private readonly byte domainSuffix;
        private int position;
        private bool squeezing;

        internal KeccakSponge(int rate, byte domainSuffix)
        {
            this.rate = rate;
            this.domainSuffix = domainSuffix;
        }

        /// <summary>
        /// Resets the sponge to its initial all-zero absorbing state.
        /// </summary>
        public void Reset()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Absorbs a single byte into the sponge.
        /// </summary>
        public void AbsorbByte(byte value)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            XorByte(state, position, value);
            position++;
            if (position == rate)
            {
                Permute(state);
                position = 0;
            }
        }

        /// <summary>
        /// Absorbs a span of bytes into the sponge.
        /// </summary>
        public void Absorb(ReadOnlySpan<byte> data)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            var offset = 0;
            if (position > 0)
            {
                var space = rate - position;
                var toCopy = Math.Min(space, data.Length);
                XorPartialBlock(state, data[..toCopy], position);
                position += toCopy;
                offset += toCopy;

                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }
            }

            while (data.Length - offset >= rate)
            {
                XorFullBlock(state, data.Slice(offset, rate));
                Permute(state);
                offset += rate;
            }

            var remaining = data.Length - offset;
            if (remaining > 0)
            {
                XorPartialBlock(state, data.Slice(offset, remaining), 0);
                position = remaining;
            }
        }

        /// <summary>
        /// Squeezes bytes from the sponge into <paramref name="destination"/>.
        /// Finalizes absorption on the first squeeze call.
        /// </summary>
        public void Squeeze(Span<byte> destination)
        {
            if (!squeezing)
            {
                XorByte(state, position, domainSuffix);
                XorByte(state, rate - 1, 0x80);
                Permute(state);
                position = 0;
                squeezing = true;
            }

            var offset = 0;
            while (offset < destination.Length)
            {
                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }

                var available = rate - position;
                var toCopy = Math.Min(available, destination.Length - offset);
                ExtractBytes(state, position, destination.Slice(offset, toCopy));
                position += toCopy;
                offset += toCopy;
            }
        }

        /// <summary>
        /// Securely clears the internal sponge state.
        /// </summary>
        public void Clear()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Disposes the sponge and securely clears its internal state.
        /// </summary>
        public void Dispose()
        {
            Clear();
        }
    }

    /// <summary>
    /// Stack-only incremental FIPS 202 Keccak sponge backed by a caller-supplied 25-lane state span
    /// (typically <c>stackalloc ulong[KeccakCore.StateLanes]</c>) for strictly zero-allocation incremental hashing.
    /// Always use with <c>using</c> or call <see cref="Clear"/> inside a <c>finally</c> block.
    /// </summary>
    internal ref struct KeccakStackSponge
    {
        private readonly Span<ulong> state;
        private readonly int rate;
        private readonly byte domainSuffix;
        private int position;
        private bool squeezing;

        private KeccakStackSponge(Span<ulong> stateBuffer, int rate, byte domainSuffix)
        {
            if (stateBuffer.Length < StateLanes)
            {
                throw new ArgumentException($"State buffer must have at least {StateLanes} lanes.", nameof(stateBuffer));
            }

            state = stateBuffer[..StateLanes];
            state.Clear();
            this.rate = rate;
            this.domainSuffix = domainSuffix;
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Creates a stack-only incremental SHA3-256 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateSha3_256(Span<ulong> stateBuffer) =>
            new(stateBuffer, Sha3_256Rate, Sha3DomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHA3-384 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateSha3_384(Span<ulong> stateBuffer) =>
            new(stateBuffer, Sha3_384Rate, Sha3DomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHA3-512 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateSha3_512(Span<ulong> stateBuffer) =>
            new(stateBuffer, Sha3_512Rate, Sha3DomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHAKE128 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateShake128(Span<ulong> stateBuffer) =>
            new(stateBuffer, Shake128Rate, ShakeDomainSuffix);

        /// <summary>
        /// Creates a stack-only incremental SHAKE256 sponge over <paramref name="stateBuffer"/>.
        /// </summary>
        public static KeccakStackSponge CreateShake256(Span<ulong> stateBuffer) =>
            new(stateBuffer, Shake256Rate, ShakeDomainSuffix);

        /// <summary>
        /// Resets the sponge to its initial all-zero absorbing state.
        /// </summary>
        public void Reset()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Absorbs a single byte into the sponge.
        /// </summary>
        public void AbsorbByte(byte value)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            XorByte(state, position, value);
            position++;
            if (position == rate)
            {
                Permute(state);
                position = 0;
            }
        }

        /// <summary>
        /// Absorbs a span of bytes into the sponge.
        /// </summary>
        public void Absorb(ReadOnlySpan<byte> data)
        {
            if (squeezing)
            {
                throw new InvalidOperationException("Cannot absorb after squeezing has begun.");
            }

            var offset = 0;
            if (position > 0)
            {
                var space = rate - position;
                var toCopy = Math.Min(space, data.Length);
                XorPartialBlock(state, data[..toCopy], position);
                position += toCopy;
                offset += toCopy;

                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }
            }

            while (data.Length - offset >= rate)
            {
                XorFullBlock(state, data.Slice(offset, rate));
                Permute(state);
                offset += rate;
            }

            var remaining = data.Length - offset;
            if (remaining > 0)
            {
                XorPartialBlock(state, data.Slice(offset, remaining), 0);
                position = remaining;
            }
        }

        /// <summary>
        /// Squeezes bytes from the sponge into <paramref name="destination"/>.
        /// Finalizes absorption on the first squeeze call.
        /// </summary>
        public void Squeeze(Span<byte> destination)
        {
            if (!squeezing)
            {
                XorByte(state, position, domainSuffix);
                XorByte(state, rate - 1, 0x80);
                Permute(state);
                position = 0;
                squeezing = true;
            }

            var offset = 0;
            while (offset < destination.Length)
            {
                if (position == rate)
                {
                    Permute(state);
                    position = 0;
                }

                var available = rate - position;
                var toCopy = Math.Min(available, destination.Length - offset);
                ExtractBytes(state, position, destination.Slice(offset, toCopy));
                position += toCopy;
                offset += toCopy;
            }
        }

        /// <summary>
        /// Securely clears the internal sponge state.
        /// </summary>
        public void Clear()
        {
            SecureMemoryOperations.SecureClear(state);
            position = 0;
            squeezing = false;
        }

        /// <summary>
        /// Disposes the sponge and securely clears its internal state.
        /// </summary>
        public void Dispose()
        {
            Clear();
        }
    }
}
