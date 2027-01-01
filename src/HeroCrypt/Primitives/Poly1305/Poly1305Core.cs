using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
#endif
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Poly1305;

/// <summary>
/// High-performance, constant-time Poly1305 message authentication code implementation.
/// Implements RFC 8439 using radix-2^26 (poly1305-donna-32) arithmetic with zero heap
/// allocations and full key/state zeroization in <c>finally</c>.
/// </summary>
internal sealed class Poly1305Core
{
    /// <summary>
    /// Key size in bytes
    /// </summary>
    public const int KEY_SIZE = 32;

    /// <summary>
    /// Tag size in bytes
    /// </summary>
    public const int TAG_SIZE = 16;

    /// <summary>
    /// Block size in bytes
    /// </summary>
    public const int BLOCK_SIZE = 16;

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="Poly1305Core"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public Poly1305Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Computes Poly1305 MAC for the given message
    /// </summary>
    /// <param name="tag">16-byte output tag</param>
    /// <param name="message">Message to authenticate</param>
    /// <param name="key">32-byte key</param>
    public void ComputeMac(Span<byte> tag, ReadOnlySpan<byte> message, ReadOnlySpan<byte> key)
        => ComputeMacStatic(tag, message, key, policy);

    /// <summary>
    /// Computes the RFC 8439 AEAD Poly1305 tag without concatenating AAD,
    /// ciphertext, padding and lengths into a message-sized temporary buffer.
    /// Each partial AAD/ciphertext block is zero-padded to a full 16-byte
    /// Poly1305 block before appending the full-block Poly1305 high bit.
    /// </summary>
    internal void ComputeAeadMac(Span<byte> tag, ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key)
        => ComputeAeadMacStatic(tag, associatedData, ciphertext, key, policy);

    /// <summary>
    /// Stateless zero-allocation Poly1305 MAC computation.
    /// </summary>
    internal static void ComputeMacStatic(Span<byte> tag, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> key, SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateSignature("POLY1305");
        if (tag.Length != TAG_SIZE)
        {
            throw new ArgumentException($"Tag must be {TAG_SIZE} bytes", nameof(tag));
        }

        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }

        var accumulator = new Poly1305Accumulator(key);
        try
        {
            accumulator.Update(message);
            accumulator.Finish(tag);
        }
        finally
        {
            accumulator.Clear();
        }
    }

    /// <summary>
    /// Stateless zero-allocation RFC 8439 AEAD Poly1305 tag computation using <see cref="Poly1305Accumulator"/>.
    /// Streams <c>AAD || pad16(AAD) || ciphertext || pad16(ciphertext) || le64(len(AAD)) || le64(len(ciphertext))</c>
    /// without allocating any concatenation buffer.
    /// </summary>
    internal static void ComputeAeadMacStatic(Span<byte> tag, ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateSignature("POLY1305");
        if (tag.Length != TAG_SIZE)
        {
            throw new ArgumentException($"Tag must be {TAG_SIZE} bytes", nameof(tag));
        }

        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }

        var accumulator = new Poly1305Accumulator(key);
        Span<byte> lengths = stackalloc byte[BLOCK_SIZE];
        try
        {
            accumulator.Update(associatedData);
            accumulator.Pad16();
            accumulator.Update(ciphertext);
            accumulator.Pad16();

            BinaryHelpers.WriteUInt64LittleEndian(lengths[..8], (ulong)associatedData.Length);
            BinaryHelpers.WriteUInt64LittleEndian(lengths[8..], (ulong)ciphertext.Length);
            accumulator.Update(lengths);

            accumulator.Finish(tag);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(lengths);
            accumulator.Clear();
        }
    }

    /// <summary>
    /// Verifies a Poly1305 MAC in constant time.
    /// </summary>
    /// <param name="tag">Expected tag</param>
    /// <param name="message">Message to verify</param>
    /// <param name="key">32-byte key</param>
    /// <returns>True if verification succeeds</returns>
    public bool VerifyMac(ReadOnlySpan<byte> tag, ReadOnlySpan<byte> message, ReadOnlySpan<byte> key)
    {
        policy.ValidateSignature("POLY1305");
        if (tag.Length != TAG_SIZE)
        {
            return false;
        }

        Span<byte> computedTag = stackalloc byte[TAG_SIZE];
        try
        {
            ComputeMacStatic(computedTag, message, key, policy);
            return SecureMemoryOperations.ConstantTimeEquals(tag, computedTag);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(computedTag);
        }
    }
}

#if NET8_0_OR_GREATER
/// <summary>
/// Stack-only streaming Poly1305 authenticator using constant-time 64-bit radix-2^44
/// (<c>poly1305-donna-64</c>) arithmetic with <see cref="UInt128"/> and zero heap allocations.
/// </summary>
internal unsafe ref struct Poly1305Accumulator
{
    private const ulong Mask44 = 0x0FFFFFFFFFFFUL;
    private const ulong Mask42 = 0x03FFFFFFFFFFUL;
    private const ulong FullBlockHighBit = 1UL << 40;

    private ulong r0;
    private ulong r1;
    private ulong r2;
    private ulong s1;
    private ulong s2;

    private ulong h0;
    private ulong h1;
    private ulong h2;

    private ulong pad0;
    private ulong pad1;

    private fixed byte buffer[Poly1305Core.BLOCK_SIZE];
    private int bufferCount;

    /// <summary>
    /// Initializes a new streaming Poly1305 accumulator from a 32-byte one-time key.
    /// </summary>
    /// <param name="key">The 32-byte Poly1305 one-time key (r || s).</param>
    public Poly1305Accumulator(scoped ReadOnlySpan<byte> key)
    {
        if (key.Length != Poly1305Core.KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {Poly1305Core.KEY_SIZE} bytes", nameof(key));
        }

        ulong t0 = ReadUInt64LE(key, 0) & 0x0FFFFFFC_0FFFFFFFUL;
        ulong t1 = ReadUInt64LE(key, 8) & 0x0FFFFFFC_0FFFFFFCUL;

        r0 = t0 & Mask44;
        r1 = ((t0 >> 44) | (t1 << 20)) & Mask44;
        r2 = (t1 >> 24) & Mask42;

        s1 = r1 * 20;
        s2 = r2 * 20;

        pad0 = ReadUInt64LE(key, 16);
        pad1 = ReadUInt64LE(key, 24);

        h0 = 0;
        h1 = 0;
        h2 = 0;
        bufferCount = 0;
    }

    /// <summary>
    /// Feeds arbitrary bytes into the Poly1305 accumulator.
    /// </summary>
    /// <param name="data">The bytes to authenticate.</param>
    public void Update(scoped ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        ulong lh0 = h0, lh1 = h1, lh2 = h2;
        ulong lr0 = r0, lr1 = r1, lr2 = r2, ls1 = s1, ls2 = s2;

        if (bufferCount > 0)
        {
            int toCopy = Math.Min(Poly1305Core.BLOCK_SIZE - bufferCount, data.Length);
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
                data[..toCopy].CopyTo(bufSpan.Slice(bufferCount, toCopy));
                bufferCount += toCopy;
                data = data[toCopy..];

                if (bufferCount == Poly1305Core.BLOCK_SIZE)
                {
                    ProcessBlock(bufSpan, FullBlockHighBit, ref lh0, ref lh1, ref lh2, lr0, lr1, lr2, ls1, ls2);
                    bufferCount = 0;
                }
            }
        }

        while (data.Length >= Poly1305Core.BLOCK_SIZE)
        {
            ProcessBlock(data, FullBlockHighBit, ref lh0, ref lh1, ref lh2, lr0, lr1, lr2, ls1, ls2);
            data = data[Poly1305Core.BLOCK_SIZE..];
        }

        h0 = lh0;
        h1 = lh1;
        h2 = lh2;

        if (!data.IsEmpty)
        {
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
                data.CopyTo(bufSpan);
                bufferCount = data.Length;
            }
        }
    }

    /// <summary>
    /// Zero-pads the current partial block to a 16-byte boundary and absorbs it as a full block (RFC 8439 <c>pad16</c>).
    /// Does nothing if the stream is already aligned to a 16-byte boundary.
    /// </summary>
    public void Pad16()
    {
        if (bufferCount == 0)
        {
            return;
        }

        fixed (byte* bufPtr = buffer)
        {
            var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
            bufSpan[bufferCount..].Clear();
            ulong lh0 = h0, lh1 = h1, lh2 = h2;
            ProcessBlock(bufSpan, FullBlockHighBit, ref lh0, ref lh1, ref lh2, r0, r1, r2, s1, s2);
            h0 = lh0;
            h1 = lh1;
            h2 = lh2;
            bufferCount = 0;
        }
    }

    /// <summary>
    /// Finalizes any remaining unpadded partial block and writes the 16-byte authentication tag.
    /// </summary>
    /// <param name="tag">Destination span of exactly 16 bytes.</param>
    public void Finish(scoped Span<byte> tag)
    {
        if (tag.Length != Poly1305Core.TAG_SIZE)
        {
            throw new ArgumentException($"Tag must be {Poly1305Core.TAG_SIZE} bytes", nameof(tag));
        }

        ulong lh0 = h0, lh1 = h1, lh2 = h2;

        if (bufferCount > 0)
        {
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
                bufSpan[bufferCount..].Clear();
                bufSpan[bufferCount] = 1;
                ProcessBlock(bufSpan, hibit: 0, ref lh0, ref lh1, ref lh2, r0, r1, r2, s1, s2);
                bufferCount = 0;
            }
        }

        // Fully carry h
        ulong c;
        c = lh1 >> 44; lh1 &= Mask44;
        lh2 += c; c = lh2 >> 42; lh2 &= Mask42;
        lh0 += c * 5; c = lh0 >> 44; lh0 &= Mask44;
        lh1 += c; c = lh1 >> 44; lh1 &= Mask44;
        lh2 += c;

        // Compute g = h + 5 - 2^130 = h - p
        ulong g0 = lh0 + 5; c = g0 >> 44; g0 &= Mask44;
        ulong g1 = lh1 + c; c = g1 >> 44; g1 &= Mask44;
        ulong g2 = lh2 + c - (1UL << 42);

        // Constant-time select: h if h < p (g2 sign bit set), g if h >= p (g2 sign bit clear).
        ulong mask = (g2 >> 63) - 1UL;
        lh0 ^= mask & (lh0 ^ g0);
        lh1 ^= mask & (lh1 ^ g1);
        lh2 ^= mask & (lh2 ^ g2);

        // Pack 3 limbs (44, 44, 42 bits) into 2x64-bit words mod 2^128 and add pad
        ulong f0 = lh0 | (lh1 << 44);
        ulong f1 = (lh1 >> 20) | (lh2 << 24);

        UInt128 sum = new UInt128(f1, f0) + new UInt128(pad1, pad0);
        BinaryHelpers.WriteUInt64LittleEndian(tag, 0, (ulong)sum);
        BinaryHelpers.WriteUInt64LittleEndian(tag, 8, (ulong)(sum >> 64));

        h0 = 0;
        h1 = 0;
        h2 = 0;
    }

    /// <summary>
    /// Securely clears all key-derived and accumulator state from stack memory.
    /// </summary>
    public void Clear()
    {
        Volatile.Write(ref r0, 0);
        Volatile.Write(ref r1, 0);
        Volatile.Write(ref r2, 0);
        Volatile.Write(ref s1, 0);
        Volatile.Write(ref s2, 0);
        Volatile.Write(ref h0, 0);
        Volatile.Write(ref h1, 0);
        Volatile.Write(ref h2, 0);
        Volatile.Write(ref pad0, 0);
        Volatile.Write(ref pad1, 0);
        Volatile.Write(ref bufferCount, 0);

        fixed (byte* bufPtr = buffer)
        {
            SecureMemoryOperations.SecureClear(new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE));
        }

        Thread.MemoryBarrier();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong ReadUInt64LE(scoped ReadOnlySpan<byte> source, int offset)
    {
        if (BitConverter.IsLittleEndian)
        {
            return Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref MemoryMarshal.GetReference(source), offset));
        }

        return BinaryHelpers.ReadUInt64LittleEndian(source, offset);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ProcessBlock(
        scoped ReadOnlySpan<byte> block,
        ulong hibit,
        ref ulong h0, ref ulong h1, ref ulong h2,
        ulong r0, ulong r1, ulong r2,
        ulong s1, ulong s2)
    {
        ulong t0 = ReadUInt64LE(block, 0);
        ulong t1 = ReadUInt64LE(block, 8);

        h0 += t0 & Mask44;
        h1 += ((t0 >> 44) | (t1 << 20)) & Mask44;
        h2 += (t1 >> 24) | hibit;

        UInt128 d0 = ((UInt128)h0 * r0) + ((UInt128)h1 * s2) + ((UInt128)h2 * s1);
        UInt128 d1 = ((UInt128)h0 * r1) + ((UInt128)h1 * r0) + ((UInt128)h2 * s2);
        UInt128 d2 = ((UInt128)h0 * r2) + ((UInt128)h1 * r1) + ((UInt128)h2 * r0);

        ulong c;
        c = (ulong)(d0 >> 44); h0 = (ulong)d0 & Mask44;
        d1 += c; c = (ulong)(d1 >> 44); h1 = (ulong)d1 & Mask44;
        d2 += c; c = (ulong)(d2 >> 42); h2 = (ulong)d2 & Mask42;
        h0 += c * 5; c = h0 >> 44; h0 &= Mask44;
        h1 += c;
    }
}
#else
/// <summary>
/// Stack-only streaming Poly1305 authenticator using constant-time radix-2^26 (poly1305-donna-32) arithmetic.
/// Supports incremental updates and RFC 8439 16-byte AEAD padding with zero heap allocations.
/// </summary>
internal unsafe ref struct Poly1305Accumulator
{
    private const uint LimbMask = 0x3ffffffu;
    private const uint FullBlockHighBit = 1u << 24;

    private uint r0;
    private uint r1;
    private uint r2;
    private uint r3;
    private uint r4;

    private uint s1;
    private uint s2;
    private uint s3;
    private uint s4;

    private uint h0;
    private uint h1;
    private uint h2;
    private uint h3;
    private uint h4;

    private uint pad0;
    private uint pad1;
    private uint pad2;
    private uint pad3;

    private fixed byte buffer[Poly1305Core.BLOCK_SIZE];
    private int bufferCount;

    /// <summary>
    /// Initializes a new streaming Poly1305 accumulator from a 32-byte one-time key.
    /// </summary>
    /// <param name="key">The 32-byte Poly1305 one-time key (r || s).</param>
    public Poly1305Accumulator(scoped ReadOnlySpan<byte> key)
    {
        if (key.Length != Poly1305Core.KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {Poly1305Core.KEY_SIZE} bytes", nameof(key));
        }

        // Clamp r per RFC 8439 directly into 26-bit limbs.
        r0 = BinaryHelpers.ReadUInt32LittleEndian(key, 0) & 0x3ffffffu;
        r1 = (BinaryHelpers.ReadUInt32LittleEndian(key, 3) >> 2) & 0x3ffff03u;
        r2 = (BinaryHelpers.ReadUInt32LittleEndian(key, 6) >> 4) & 0x3ffc0ffu;
        r3 = (BinaryHelpers.ReadUInt32LittleEndian(key, 9) >> 6) & 0x3f03fffu;
        r4 = (BinaryHelpers.ReadUInt32LittleEndian(key, 12) >> 8) & 0x00fffffu;

        s1 = r1 * 5;
        s2 = r2 * 5;
        s3 = r3 * 5;
        s4 = r4 * 5;

        pad0 = BinaryHelpers.ReadUInt32LittleEndian(key, 16);
        pad1 = BinaryHelpers.ReadUInt32LittleEndian(key, 20);
        pad2 = BinaryHelpers.ReadUInt32LittleEndian(key, 24);
        pad3 = BinaryHelpers.ReadUInt32LittleEndian(key, 28);

        h0 = 0;
        h1 = 0;
        h2 = 0;
        h3 = 0;
        h4 = 0;
        bufferCount = 0;
    }

    /// <summary>
    /// Feeds arbitrary bytes into the Poly1305 accumulator.
    /// </summary>
    /// <param name="data">The bytes to authenticate.</param>
    public void Update(scoped ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        if (bufferCount > 0)
        {
            int toCopy = Math.Min(Poly1305Core.BLOCK_SIZE - bufferCount, data.Length);
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
                data[..toCopy].CopyTo(bufSpan.Slice(bufferCount, toCopy));
                bufferCount += toCopy;
                data = data[toCopy..];

                if (bufferCount == Poly1305Core.BLOCK_SIZE)
                {
                    ProcessBlock(bufSpan, FullBlockHighBit);
                    bufferCount = 0;
                }
            }
        }

        while (data.Length >= Poly1305Core.BLOCK_SIZE)
        {
            ProcessBlock(data[..Poly1305Core.BLOCK_SIZE], FullBlockHighBit);
            data = data[Poly1305Core.BLOCK_SIZE..];
        }

        if (!data.IsEmpty)
        {
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
                data.CopyTo(bufSpan);
                bufferCount = data.Length;
            }
        }
    }

    /// <summary>
    /// Zero-pads the current partial block to a 16-byte boundary and absorbs it as a full block (RFC 8439 <c>pad16</c>).
    /// Does nothing if the stream is already aligned to a 16-byte boundary.
    /// </summary>
    public void Pad16()
    {
        if (bufferCount == 0)
        {
            return;
        }

        fixed (byte* bufPtr = buffer)
        {
            var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
            bufSpan[bufferCount..].Clear();
            ProcessBlock(bufSpan, FullBlockHighBit);
            bufferCount = 0;
        }
    }

    /// <summary>
    /// Finalizes any remaining unpadded partial block and writes the 16-byte authentication tag.
    /// </summary>
    /// <param name="tag">Destination span of exactly 16 bytes.</param>
    public void Finish(scoped Span<byte> tag)
    {
        if (tag.Length != Poly1305Core.TAG_SIZE)
        {
            throw new ArgumentException($"Tag must be {Poly1305Core.TAG_SIZE} bytes", nameof(tag));
        }

        if (bufferCount > 0)
        {
            fixed (byte* bufPtr = buffer)
            {
                var bufSpan = new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE);
                bufSpan[bufferCount..].Clear();
                bufSpan[bufferCount] = 1;
                ProcessBlock(bufSpan, hibit: 0);
                bufferCount = 0;
            }
        }

        uint localH0 = h0, localH1 = h1, localH2 = h2, localH3 = h3, localH4 = h4;

        // Fully carry h
        uint c;
        c = localH1 >> 26; localH1 &= LimbMask;
        localH2 += c; c = localH2 >> 26; localH2 &= LimbMask;
        localH3 += c; c = localH3 >> 26; localH3 &= LimbMask;
        localH4 += c; c = localH4 >> 26; localH4 &= LimbMask;
        localH0 += c * 5; c = localH0 >> 26; localH0 &= LimbMask;
        localH1 += c;

        // Compute g = h + 5 - 2^130 = h - p
        uint g0 = localH0 + 5; c = g0 >> 26; g0 &= LimbMask;
        uint g1 = localH1 + c; c = g1 >> 26; g1 &= LimbMask;
        uint g2 = localH2 + c; c = g2 >> 26; g2 &= LimbMask;
        uint g3 = localH3 + c; c = g3 >> 26; g3 &= LimbMask;
        uint g4 = localH4 + c - (1u << 26);

        // Constant-time select: h if h < p (g4 sign bit set), g if h >= p (g4 sign bit clear).
        uint mask = (g4 >> 31) - 1u;
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        mask = ~mask;
        localH0 = (localH0 & mask) | g0;
        localH1 = (localH1 & mask) | g1;
        localH2 = (localH2 & mask) | g2;
        localH3 = (localH3 & mask) | g3;
        localH4 = (localH4 & mask) | g4;

        // Pack 5x26-bit limbs into 4x32-bit words
        localH0 |= localH1 << 26;
        localH1 = (localH1 >> 6) | (localH2 << 20);
        localH2 = (localH2 >> 12) | (localH3 << 14);
        localH3 = (localH3 >> 18) | (localH4 << 8);

        // Add s (mod 2^128)
        ulong f;
        f = (ulong)localH0 + pad0;
        localH0 = (uint)f;
        f = (ulong)localH1 + pad1 + (f >> 32);
        localH1 = (uint)f;
        f = (ulong)localH2 + pad2 + (f >> 32);
        localH2 = (uint)f;
        f = (ulong)localH3 + pad3 + (f >> 32);
        localH3 = (uint)f;

        BinaryHelpers.WriteUInt32LittleEndian(tag, 0, localH0);
        BinaryHelpers.WriteUInt32LittleEndian(tag, 4, localH1);
        BinaryHelpers.WriteUInt32LittleEndian(tag, 8, localH2);
        BinaryHelpers.WriteUInt32LittleEndian(tag, 12, localH3);
    }

    /// <summary>
    /// Securely clears all key-derived and accumulator state from stack memory.
    /// </summary>
    public void Clear()
    {
        Volatile.Write(ref r0, 0);
        Volatile.Write(ref r1, 0);
        Volatile.Write(ref r2, 0);
        Volatile.Write(ref r3, 0);
        Volatile.Write(ref r4, 0);

        Volatile.Write(ref s1, 0);
        Volatile.Write(ref s2, 0);
        Volatile.Write(ref s3, 0);
        Volatile.Write(ref s4, 0);

        Volatile.Write(ref h0, 0);
        Volatile.Write(ref h1, 0);
        Volatile.Write(ref h2, 0);
        Volatile.Write(ref h3, 0);
        Volatile.Write(ref h4, 0);

        Volatile.Write(ref pad0, 0);
        Volatile.Write(ref pad1, 0);
        Volatile.Write(ref pad2, 0);
        Volatile.Write(ref pad3, 0);

        Volatile.Write(ref bufferCount, 0);

        fixed (byte* bufPtr = buffer)
        {
            SecureMemoryOperations.SecureClear(new Span<byte>(bufPtr, Poly1305Core.BLOCK_SIZE));
        }

        Thread.MemoryBarrier();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ProcessBlock(scoped ReadOnlySpan<byte> block, uint hibit)
    {
        uint localH0 = h0 + (BinaryHelpers.ReadUInt32LittleEndian(block, 0) & LimbMask);
        uint localH1 = h1 + ((BinaryHelpers.ReadUInt32LittleEndian(block, 3) >> 2) & LimbMask);
        uint localH2 = h2 + ((BinaryHelpers.ReadUInt32LittleEndian(block, 6) >> 4) & LimbMask);
        uint localH3 = h3 + ((BinaryHelpers.ReadUInt32LittleEndian(block, 9) >> 6) & LimbMask);
        uint localH4 = h4 + ((BinaryHelpers.ReadUInt32LittleEndian(block, 12) >> 8) | hibit);

        ulong d0 = ((ulong)localH0 * r0) + ((ulong)localH1 * s4) + ((ulong)localH2 * s3) + ((ulong)localH3 * s2) + ((ulong)localH4 * s1);
        ulong d1 = ((ulong)localH0 * r1) + ((ulong)localH1 * r0) + ((ulong)localH2 * s4) + ((ulong)localH3 * s3) + ((ulong)localH4 * s2);
        ulong d2 = ((ulong)localH0 * r2) + ((ulong)localH1 * r1) + ((ulong)localH2 * r0) + ((ulong)localH3 * s4) + ((ulong)localH4 * s3);
        ulong d3 = ((ulong)localH0 * r3) + ((ulong)localH1 * r2) + ((ulong)localH2 * r1) + ((ulong)localH3 * r0) + ((ulong)localH4 * s4);
        ulong d4 = ((ulong)localH0 * r4) + ((ulong)localH1 * r3) + ((ulong)localH2 * r2) + ((ulong)localH3 * r1) + ((ulong)localH4 * r0);

        ulong c;
        c = d0 >> 26; localH0 = (uint)d0 & LimbMask;
        d1 += c; c = d1 >> 26; localH1 = (uint)d1 & LimbMask;
        d2 += c; c = d2 >> 26; localH2 = (uint)d2 & LimbMask;
        d3 += c; c = d3 >> 26; localH3 = (uint)d3 & LimbMask;
        d4 += c; c = d4 >> 26; localH4 = (uint)d4 & LimbMask;
        localH0 += (uint)c * 5; c = localH0 >> 26; localH0 &= LimbMask;
        localH1 += (uint)c;

        h0 = localH0;
        h1 = localH1;
        h2 = localH2;
        h3 = localH3;
        h4 = localH4;
    }
}
#endif
