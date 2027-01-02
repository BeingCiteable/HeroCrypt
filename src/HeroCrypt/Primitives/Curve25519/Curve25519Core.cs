using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Curve25519;

/// <summary>
/// Core Curve25519 implementation for X25519 key agreement
/// Based on RFC 7748 specification using radix-2^25.5 representation
/// Ported from curve25519-donna and other reference implementations
/// </summary>
internal sealed class Curve25519Core
{
    private readonly SecurityPolicyOptions policy;
    private const int KEY_SIZE = 32;

    // Radix-2^51 mask: 2^51 - 1
    private const ulong Mask51 = (1UL << 51) - 1;

    /// <summary>
    /// Initializes a new instance of the Curve25519Core class
    /// </summary>
    /// <param name="policy">Security policy options. If null, default policy will be used.</param>
    public Curve25519Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Field element modulo 2^255 - 19 using radix-2^51 representation (5 unsigned 64-bit limbs).
    /// </summary>
    private struct Fe51
    {
        internal ulong L0, L1, L2, L3, L4;

        /// <summary>
        /// Clears all limb values to zero using volatile writes.
        /// </summary>
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref L0, 0);
            Volatile.Write(ref L1, 0);
            Volatile.Write(ref L2, 0);
            Volatile.Write(ref L3, 0);
            Volatile.Write(ref L4, 0);
            Thread.MemoryBarrier();
        }
    }

#if !NET8_0_OR_GREATER
    private readonly struct U128
    {
        internal readonly ulong Lo;
        internal readonly ulong Hi;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal U128(ulong lo, ulong hi)
        {
            Lo = lo;
            Hi = hi;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static U128 Mul(ulong a, ulong b)
        {
            var aLo = a & 0xFFFF_FFFFUL;
            var aHi = a >> 32;
            var bLo = b & 0xFFFF_FFFFUL;
            var bHi = b >> 32;

            var p0 = aLo * bLo;
            var p1 = aLo * bHi;
            var p2 = aHi * bLo;
            var p3 = aHi * bHi;

            var mid = (p0 >> 32) + (p1 & 0xFFFF_FFFFUL) + (p2 & 0xFFFF_FFFFUL);
            var lo = (p0 & 0xFFFF_FFFFUL) | (mid << 32);
            var hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
            return new U128(lo, hi);
        }

        /// <summary>Adds two 128-bit unsigned integers.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static U128 operator +(U128 a, U128 b)
        {
            var lo = a.Lo + b.Lo;
            var hi = a.Hi + b.Hi + (lo < a.Lo ? 1UL : 0UL);
            return new U128(lo, hi);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal U128 Add(ulong c)
        {
            var lo = Lo + c;
            var hi = Hi + (lo < Lo ? 1UL : 0UL);
            return new U128(lo, hi);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal ulong ShiftRight51() => (Lo >> 51) | (Hi << 13);
    }
#endif

    /// <summary>
    /// Generates a random private key for Curve25519
    /// </summary>
    /// <returns>32-byte private key</returns>
    public byte[] GeneratePrivateKey()
    {
        policy.ValidateKeyAgreement("X25519");

        byte[] privateKey = new byte[KEY_SIZE];
        SecureRandomNumberGenerator.Fill(privateKey);

        // Clamp the private key according to RFC 7748
        ClampPrivateKey(privateKey);

        return privateKey;
    }

    /// <summary>
    /// Derives the public key from a private key
    /// </summary>
    /// <param name="privateKey">32-byte private key</param>
    /// <returns>32-byte public key</returns>
    public byte[] DerivePublicKey(byte[] privateKey)
    {
        policy.ValidateKeyAgreement("X25519");

#if !NETSTANDARD
        ArgumentNullException.ThrowIfNull(privateKey);
#else
        if (privateKey == null)
        {
            throw new ArgumentNullException(nameof(privateKey));
        }
#endif
        if (privateKey.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Private key must be {KEY_SIZE} bytes", nameof(privateKey));
        }

        Span<byte> basePoint = stackalloc byte[KEY_SIZE];
        basePoint[0] = 9;

        byte[] publicKey = new byte[KEY_SIZE];
        ScalarMult(privateKey, basePoint, publicKey);
        return publicKey;
    }

    /// <summary>
    /// Derives a 32-byte X25519 public key into a caller-provided buffer without heap allocations.
    /// </summary>
    /// <param name="privateKey">The 32-byte private key.</param>
    /// <param name="destination">The destination buffer (at least 32 bytes).</param>
    /// <returns><c>true</c> if the public key was written to <paramref name="destination"/>; <c>false</c> if <paramref name="destination"/> is too small.</returns>
    public static bool TryDerivePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        SecurityPolicy.CurrentPolicy.ValidateKeyAgreement("X25519");

        if (privateKey.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Private key must be {KEY_SIZE} bytes", nameof(privateKey));
        }

        if (destination.Length < KEY_SIZE)
        {
            return false;
        }

        Span<byte> basePoint = stackalloc byte[KEY_SIZE];
        basePoint[0] = 9;

        ScalarMult(privateKey, basePoint, destination[..KEY_SIZE]);
        return true;
    }

    /// <summary>
    /// Performs X25519 key agreement
    /// </summary>
    /// <param name="privateKey">Local private key (32 bytes)</param>
    /// <param name="publicKey">Remote public key (32 bytes)</param>
    /// <returns>32-byte shared secret</returns>
    public byte[] ComputeSharedSecret(byte[] privateKey, byte[] publicKey)
    {
        policy.ValidateKeyAgreement("X25519");

#if !NETSTANDARD
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(publicKey);
#else
        if (privateKey == null)
        {
            throw new ArgumentNullException(nameof(privateKey));
        }
        if (publicKey == null)
        {
            throw new ArgumentNullException(nameof(publicKey));
        }
#endif
        if (privateKey.Length != KEY_SIZE)
            throw new ArgumentException($"Private key must be {KEY_SIZE} bytes", nameof(privateKey));
        if (publicKey.Length != KEY_SIZE)
            throw new ArgumentException($"Public key must be {KEY_SIZE} bytes", nameof(publicKey));

        var sharedSecret = new byte[KEY_SIZE];
        ScalarMult(privateKey, publicKey, sharedSecret);
        ValidateNonZeroSharedSecret(sharedSecret);
        return sharedSecret;
    }

    /// <summary>
    /// Performs X25519 key agreement into a caller-provided buffer without heap allocations.
    /// </summary>
    /// <param name="privateKey">Local private key (32 bytes).</param>
    /// <param name="publicKey">Remote public key (32 bytes).</param>
    /// <param name="destination">The destination buffer (at least 32 bytes).</param>
    /// <returns><c>true</c> if the shared secret was written to <paramref name="destination"/>; <c>false</c> if <paramref name="destination"/> is too small.</returns>
    public static bool TryComputeSharedSecret(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> publicKey,
        Span<byte> destination)
    {
        SecurityPolicy.CurrentPolicy.ValidateKeyAgreement("X25519");

        if (privateKey.Length != KEY_SIZE)
            throw new ArgumentException($"Private key must be {KEY_SIZE} bytes", nameof(privateKey));
        if (publicKey.Length != KEY_SIZE)
            throw new ArgumentException($"Public key must be {KEY_SIZE} bytes", nameof(publicKey));

        if (destination.Length < KEY_SIZE)
        {
            return false;
        }

        var target = destination[..KEY_SIZE];
        ScalarMult(privateKey, publicKey, target);
        ValidateNonZeroSharedSecret(target);
        return true;
    }

    private static void ValidateNonZeroSharedSecret(Span<byte> sharedSecret)
    {
        var nonzero = 0;
        // RFC 7748 section 6.1: inspect every byte before rejecting a low-order contribution.
        for (var i = 0; i < sharedSecret.Length; i++)
            nonzero |= sharedSecret[i];
        if (nonzero == 0)
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            throw new CryptographicException("X25519 key agreement produced an all-zero shared secret.");
        }
    }

    /// <summary>
    /// Clamps a private key according to RFC 7748
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void ClampPrivateKey(Span<byte> privateKey)
    {
        privateKey[0] &= 248;   // Clear bits 0, 1, 2
        privateKey[31] &= 127;  // Clear bit 255
        privateKey[31] |= 64;   // Set bit 254
    }

    /// <summary>
    /// Scalar multiplication: result = scalar * point
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void ScalarMult(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> point, Span<byte> result)
    {
        Span<byte> clampedScalar = stackalloc byte[KEY_SIZE];
        scalar.CopyTo(clampedScalar);
        ClampPrivateKey(clampedScalar);

        Fe51 dx = default;
        Fe51 t1 = default;
        Fe51 t2 = default;
        Fe51 t3 = default;
        Fe51 t4 = default;
        Fe51 x0 = default;
        Fe51 x1 = default;
        Fe51 z0 = default;
        Fe51 z1 = default;

        try
        {
            // Unpack the base point (RFC 7748 clears bit 255)
            Unpack(out dx, point);

            // 0G = point-at-infinity
            x0.L0 = 1;
            // z0 is already zero

            // 1G = G
            x1 = dx;
            z1.L0 = 1;

            // Montgomery ladder - process all 256 bits using branchless arithmetic cswap
            // (eliminates secret-bit array indexing cache-timing side channel).
            int swap = 0;
            for (int i = 32; i-- != 0;)
            {
                for (int j = 8; j-- != 0;)
                {
                    int bit = ((clampedScalar[i] & 0xFF) >> j) & 1;
                    swap ^= bit;
                    CSwap(ref x0, ref x1, swap);
                    CSwap(ref z0, ref z1, swap);
                    swap = bit;

                    // (x1, z1) = (x1, z1) + (x0, z0)
                    // (x0, z0) = 2 * (x0, z0)
                    MontPrep(ref t1, ref t2, in x1, in z1);
                    MontPrep(ref t3, ref t4, in x0, in z0);
                    MontAdd(ref t1, ref t2, in t3, in t4, ref x1, ref z1, in dx);
                    MontDbl(ref t1, ref t2, in t3, in t4, ref x0, ref z0);
                }
            }

            CSwap(ref x0, ref x1, swap);
            CSwap(ref z0, ref z1, swap);

            Recip(ref t1, in z0);
            Multiply(ref dx, in x0, in t1);

            Pack(in dx, result);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(clampedScalar);
            dx.Clear();
            t1.Clear();
            t2.Clear();
            t3.Clear();
            t4.Clear();
            x0.Clear();
            x1.Clear();
            z0.Clear();
            z1.Clear();
        }
    }

    /// <summary>
    /// Constant-time branchless conditional swap of two field elements.
    /// Swaps when <paramref name="swap"/> is 1; leaves unchanged when 0.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void CSwap(ref Fe51 a, ref Fe51 b, int swap)
    {
        ulong mask = 0UL - (ulong)swap;
        ulong t;
        t = mask & (a.L0 ^ b.L0); a.L0 ^= t; b.L0 ^= t;
        t = mask & (a.L1 ^ b.L1); a.L1 ^= t; b.L1 ^= t;
        t = mask & (a.L2 ^ b.L2); a.L2 ^= t; b.L2 ^= t;
        t = mask & (a.L3 ^ b.L3); a.L3 ^= t; b.L3 ^= t;
        t = mask & (a.L4 ^ b.L4); a.L4 ^= t; b.L4 ^= t;
    }

    /// <summary>
    /// Prepare for Montgomery operations: t1 = a+b, t2 = a-b
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MontPrep(ref Fe51 t1, ref Fe51 t2, in Fe51 ax, in Fe51 az)
    {
        Add(ref t1, in ax, in az);
        Sub(ref t2, in ax, in az);
    }

    /// <summary>
    /// Montgomery point addition: A = P + Q
    /// where X(A) = ax/az, X(P) = (t1+t2)/(t1-t2), X(Q) = (t3+t4)/(t3-t4), X(P-Q) = dx
    /// Clobbers t1 and t2, preserves t3 and t4
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MontAdd(ref Fe51 t1, ref Fe51 t2, in Fe51 t3, in Fe51 t4, ref Fe51 ax, ref Fe51 az, in Fe51 dx)
    {
        Multiply(ref ax, in t2, in t3);
        Multiply(ref az, in t1, in t4);
        Add(ref t1, in ax, in az);
        Sub(ref t2, in ax, in az);
        Square(ref ax, in t1);
        Square(ref t1, in t2);
        Multiply(ref az, in t1, in dx);
    }

    /// <summary>
    /// Montgomery point doubling: B = 2 * Q
    /// where X(B) = bx/bz, X(Q) = (t3+t4)/(t3-t4)
    /// Clobbers t1 and t2, preserves t3 and t4
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MontDbl(ref Fe51 t1, ref Fe51 t2, in Fe51 t3, in Fe51 t4, ref Fe51 bx, ref Fe51 bz)
    {
        Square(ref t1, in t3);
        Square(ref t2, in t4);
        Multiply(ref bx, in t1, in t2);
        Sub(ref t2, in t1, in t2);
        Multiply121665(ref bz, in t2);
        Add(ref t1, in t1, in bz);
        Multiply(ref bz, in t1, in t2);
    }

    /// <summary>
    /// Unpacks 32 bytes (little-endian) into radix-2^51 representation, masking bit 255 per RFC 7748 Section 5.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Unpack(out Fe51 x, ReadOnlySpan<byte> m)
    {
        var u0 = BinaryPrimitives.ReadUInt64LittleEndian(m.Slice(0, 8));
        var u1 = BinaryPrimitives.ReadUInt64LittleEndian(m.Slice(8, 8));
        var u2 = BinaryPrimitives.ReadUInt64LittleEndian(m.Slice(16, 8));
        var u3 = BinaryPrimitives.ReadUInt64LittleEndian(m.Slice(24, 8));

        x.L0 = u0 & Mask51;
        x.L1 = ((u0 >> 51) | (u1 << 13)) & Mask51;
        x.L2 = ((u1 >> 38) | (u2 << 26)) & Mask51;
        x.L3 = ((u2 >> 25) | (u3 << 39)) & Mask51;
        // RFC 7748 section 5: X25519 ignores the most significant input bit (bit 255).
        x.L4 = (u3 >> 12) & Mask51;
    }

    /// <summary>
    /// Packs radix-2^51 representation into canonical 32 bytes (little-endian) modulo 2^255 - 19.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Pack(in Fe51 x, Span<byte> m)
    {
        ulong h0 = x.L0, h1 = x.L1, h2 = x.L2, h3 = x.L3, h4 = x.L4;

        // First carry pass
        ulong c = h0 >> 51; h0 &= Mask51; h1 += c;
        c = h1 >> 51; h1 &= Mask51; h2 += c;
        c = h2 >> 51; h2 &= Mask51; h3 += c;
        c = h3 >> 51; h3 &= Mask51; h4 += c;
        c = h4 >> 51; h4 &= Mask51; h0 += c * 19;
        c = h0 >> 51; h0 &= Mask51; h1 += c;

        // Constant-time conditional subtraction of p = 2^255 - 19
        ulong q = (h0 + 19) >> 51;
        q = (h1 + q) >> 51;
        q = (h2 + q) >> 51;
        q = (h3 + q) >> 51;
        q = (h4 + q) >> 51;

        h0 += 19 * q;
        c = h0 >> 51; h0 &= Mask51; h1 += c;
        c = h1 >> 51; h1 &= Mask51; h2 += c;
        c = h2 >> 51; h2 &= Mask51; h3 += c;
        c = h3 >> 51; h3 &= Mask51; h4 += c;
        h4 &= Mask51;

        BinaryPrimitives.WriteUInt64LittleEndian(m.Slice(0, 8), h0 | (h1 << 51));
        BinaryPrimitives.WriteUInt64LittleEndian(m.Slice(8, 8), (h1 >> 13) | (h2 << 38));
        BinaryPrimitives.WriteUInt64LittleEndian(m.Slice(16, 8), (h2 >> 26) | (h3 << 25));
        BinaryPrimitives.WriteUInt64LittleEndian(m.Slice(24, 8), (h3 >> 39) | (h4 << 12));
    }

    /// <summary>
    /// Field addition
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Add(ref Fe51 r, in Fe51 a, in Fe51 b)
    {
        r.L0 = a.L0 + b.L0;
        r.L1 = a.L1 + b.L1;
        r.L2 = a.L2 + b.L2;
        r.L3 = a.L3 + b.L3;
        r.L4 = a.L4 + b.L4;
    }

    /// <summary>
    /// Field subtraction with 4*p bias to prevent underflow.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sub(ref Fe51 r, in Fe51 a, in Fe51 b)
    {
        const ulong fourP0 = 0x001F_FFFF_FFFF_FFB4UL;
        const ulong fourP = 0x001F_FFFF_FFFF_FFFCUL;

        ulong l0 = a.L0 + fourP0 - b.L0;
        ulong l1 = a.L1 + fourP - b.L1;
        ulong l2 = a.L2 + fourP - b.L2;
        ulong l3 = a.L3 + fourP - b.L3;
        ulong l4 = a.L4 + fourP - b.L4;

        ulong c = l0 >> 51; l0 &= Mask51; l1 += c;
        c = l1 >> 51; l1 &= Mask51; l2 += c;
        c = l2 >> 51; l2 &= Mask51; l3 += c;
        c = l3 >> 51; l3 &= Mask51; l4 += c;
        c = l4 >> 51; l4 &= Mask51; l0 += c * 19;
        c = l0 >> 51; l0 &= Mask51; l1 += c;

        r.L0 = l0; r.L1 = l1; r.L2 = l2; r.L3 = l3; r.L4 = l4;
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulAcc(ref ulong lo, ref ulong hi, ulong a, ulong b)
    {
        ulong pHi = Math.BigMul(a, b, out ulong pLo);
        lo += pLo;
        hi += pHi + (lo < pLo ? 1UL : 0UL);
    }
#endif

    /// <summary>
    /// Field multiplication modulo 2^255 - 19 using 5x5 radix-2^51 arithmetic.
    /// </summary>
    private static void Multiply(ref Fe51 r, in Fe51 a, in Fe51 b)
    {
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3, a4 = a.L4;
        ulong b0 = b.L0, b1 = b.L1, b2 = b.L2, b3 = b.L3, b4 = b.L4;
        ulong b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19, b4_19 = b4 * 19;

#if NET8_0_OR_GREATER
        ulong h0Hi = Math.BigMul(a0, b0, out ulong h0Lo);
        MulAcc(ref h0Lo, ref h0Hi, a1, b4_19);
        MulAcc(ref h0Lo, ref h0Hi, a2, b3_19);
        MulAcc(ref h0Lo, ref h0Hi, a3, b2_19);
        MulAcc(ref h0Lo, ref h0Hi, a4, b1_19);

        ulong h1Hi = Math.BigMul(a0, b1, out ulong h1Lo);
        MulAcc(ref h1Lo, ref h1Hi, a1, b0);
        MulAcc(ref h1Lo, ref h1Hi, a2, b4_19);
        MulAcc(ref h1Lo, ref h1Hi, a3, b3_19);
        MulAcc(ref h1Lo, ref h1Hi, a4, b2_19);

        ulong h2Hi = Math.BigMul(a0, b2, out ulong h2Lo);
        MulAcc(ref h2Lo, ref h2Hi, a1, b1);
        MulAcc(ref h2Lo, ref h2Hi, a2, b0);
        MulAcc(ref h2Lo, ref h2Hi, a3, b4_19);
        MulAcc(ref h2Lo, ref h2Hi, a4, b3_19);

        ulong h3Hi = Math.BigMul(a0, b3, out ulong h3Lo);
        MulAcc(ref h3Lo, ref h3Hi, a1, b2);
        MulAcc(ref h3Lo, ref h3Hi, a2, b1);
        MulAcc(ref h3Lo, ref h3Hi, a3, b0);
        MulAcc(ref h3Lo, ref h3Hi, a4, b4_19);

        ulong h4Hi = Math.BigMul(a0, b4, out ulong h4Lo);
        MulAcc(ref h4Lo, ref h4Hi, a1, b3);
        MulAcc(ref h4Lo, ref h4Hi, a2, b2);
        MulAcc(ref h4Lo, ref h4Hi, a3, b1);
        MulAcc(ref h4Lo, ref h4Hi, a4, b0);

        ulong c = (h0Lo >> 51) | (h0Hi << 13); ulong r0 = h0Lo & Mask51;
        h1Lo += c; h1Hi += h1Lo < c ? 1UL : 0UL; c = (h1Lo >> 51) | (h1Hi << 13); ulong r1 = h1Lo & Mask51;
        h2Lo += c; h2Hi += h2Lo < c ? 1UL : 0UL; c = (h2Lo >> 51) | (h2Hi << 13); ulong r2 = h2Lo & Mask51;
        h3Lo += c; h3Hi += h3Lo < c ? 1UL : 0UL; c = (h3Lo >> 51) | (h3Hi << 13); ulong r3 = h3Lo & Mask51;
        h4Lo += c; h4Hi += h4Lo < c ? 1UL : 0UL; c = (h4Lo >> 51) | (h4Hi << 13); ulong r4 = h4Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#else
        U128 h0 = U128.Mul(a0, b0) + U128.Mul(a1, b4_19) + U128.Mul(a2, b3_19) + U128.Mul(a3, b2_19) + U128.Mul(a4, b1_19);
        U128 h1 = U128.Mul(a0, b1) + U128.Mul(a1, b0) + U128.Mul(a2, b4_19) + U128.Mul(a3, b3_19) + U128.Mul(a4, b2_19);
        U128 h2 = U128.Mul(a0, b2) + U128.Mul(a1, b1) + U128.Mul(a2, b0) + U128.Mul(a3, b4_19) + U128.Mul(a4, b3_19);
        U128 h3 = U128.Mul(a0, b3) + U128.Mul(a1, b2) + U128.Mul(a2, b1) + U128.Mul(a3, b0) + U128.Mul(a4, b4_19);
        U128 h4 = U128.Mul(a0, b4) + U128.Mul(a1, b3) + U128.Mul(a2, b2) + U128.Mul(a3, b1) + U128.Mul(a4, b0);

        ulong c = h0.ShiftRight51(); ulong r0 = h0.Lo & Mask51;
        h1 = h1.Add(c); c = h1.ShiftRight51(); ulong r1 = h1.Lo & Mask51;
        h2 = h2.Add(c); c = h2.ShiftRight51(); ulong r2 = h2.Lo & Mask51;
        h3 = h3.Add(c); c = h3.ShiftRight51(); ulong r3 = h3.Lo & Mask51;
        h4 = h4.Add(c); c = h4.ShiftRight51(); ulong r4 = h4.Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#endif
    }

    /// <summary>
    /// Field squaring modulo 2^255 - 19 using radix-2^51 arithmetic.
    /// </summary>
    private static void Square(ref Fe51 r, in Fe51 a)
    {
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3, a4 = a.L4;
        ulong a0_2 = a0 * 2, a1_2 = a1 * 2;
        ulong a1_38 = a1 * 38, a2_38 = a2 * 38, a3_38 = a3 * 38, a4_19 = a4 * 19;

#if NET8_0_OR_GREATER
        ulong h0Hi = Math.BigMul(a0, a0, out ulong h0Lo);
        MulAcc(ref h0Lo, ref h0Hi, a1_38, a4);
        MulAcc(ref h0Lo, ref h0Hi, a2_38, a3);

        ulong h1Hi = Math.BigMul(a0_2, a1, out ulong h1Lo);
        MulAcc(ref h1Lo, ref h1Hi, a2_38, a4);
        MulAcc(ref h1Lo, ref h1Hi, a3 * 19, a3);

        ulong h2Hi = Math.BigMul(a0_2, a2, out ulong h2Lo);
        MulAcc(ref h2Lo, ref h2Hi, a1, a1);
        MulAcc(ref h2Lo, ref h2Hi, a3_38, a4);

        ulong h3Hi = Math.BigMul(a0_2, a3, out ulong h3Lo);
        MulAcc(ref h3Lo, ref h3Hi, a1_2, a2);
        MulAcc(ref h3Lo, ref h3Hi, a4_19, a4);

        ulong h4Hi = Math.BigMul(a0_2, a4, out ulong h4Lo);
        MulAcc(ref h4Lo, ref h4Hi, a1_2, a3);
        MulAcc(ref h4Lo, ref h4Hi, a2, a2);

        ulong c = (h0Lo >> 51) | (h0Hi << 13); ulong r0 = h0Lo & Mask51;
        h1Lo += c; h1Hi += h1Lo < c ? 1UL : 0UL; c = (h1Lo >> 51) | (h1Hi << 13); ulong r1 = h1Lo & Mask51;
        h2Lo += c; h2Hi += h2Lo < c ? 1UL : 0UL; c = (h2Lo >> 51) | (h2Hi << 13); ulong r2 = h2Lo & Mask51;
        h3Lo += c; h3Hi += h3Lo < c ? 1UL : 0UL; c = (h3Lo >> 51) | (h3Hi << 13); ulong r3 = h3Lo & Mask51;
        h4Lo += c; h4Hi += h4Lo < c ? 1UL : 0UL; c = (h4Lo >> 51) | (h4Hi << 13); ulong r4 = h4Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#else
        U128 h0 = U128.Mul(a0, a0) + U128.Mul(a1_38, a4) + U128.Mul(a2_38, a3);
        U128 h1 = U128.Mul(a0_2, a1) + U128.Mul(a2_38, a4) + U128.Mul(a3 * 19, a3);
        U128 h2 = U128.Mul(a0_2, a2) + U128.Mul(a1, a1) + U128.Mul(a3_38, a4);
        U128 h3 = U128.Mul(a0_2, a3) + U128.Mul(a1_2, a2) + U128.Mul(a4_19, a4);
        U128 h4 = U128.Mul(a0_2, a4) + U128.Mul(a1_2, a3) + U128.Mul(a2, a2);

        ulong c = h0.ShiftRight51(); ulong r0 = h0.Lo & Mask51;
        h1 = h1.Add(c); c = h1.ShiftRight51(); ulong r1 = h1.Lo & Mask51;
        h2 = h2.Add(c); c = h2.ShiftRight51(); ulong r2 = h2.Lo & Mask51;
        h3 = h3.Add(c); c = h3.ShiftRight51(); ulong r3 = h3.Lo & Mask51;
        h4 = h4.Add(c); c = h4.ShiftRight51(); ulong r4 = h4.Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#endif
    }

    /// <summary>
    /// Multiply field element by a24 = (486662 - 2) / 4 = 121665.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Multiply121665(ref Fe51 r, in Fe51 a)
    {
        const ulong A24 = 121665UL;
#if NET8_0_OR_GREATER
        ulong h0Hi = Math.BigMul(a.L0, A24, out ulong h0Lo);
        ulong h1Hi = Math.BigMul(a.L1, A24, out ulong h1Lo);
        ulong h2Hi = Math.BigMul(a.L2, A24, out ulong h2Lo);
        ulong h3Hi = Math.BigMul(a.L3, A24, out ulong h3Lo);
        ulong h4Hi = Math.BigMul(a.L4, A24, out ulong h4Lo);

        ulong c = (h0Lo >> 51) | (h0Hi << 13); ulong r0 = h0Lo & Mask51;
        h1Lo += c; h1Hi += h1Lo < c ? 1UL : 0UL; c = (h1Lo >> 51) | (h1Hi << 13); ulong r1 = h1Lo & Mask51;
        h2Lo += c; h2Hi += h2Lo < c ? 1UL : 0UL; c = (h2Lo >> 51) | (h2Hi << 13); ulong r2 = h2Lo & Mask51;
        h3Lo += c; h3Hi += h3Lo < c ? 1UL : 0UL; c = (h3Lo >> 51) | (h3Hi << 13); ulong r3 = h3Lo & Mask51;
        h4Lo += c; h4Hi += h4Lo < c ? 1UL : 0UL; c = (h4Lo >> 51) | (h4Hi << 13); ulong r4 = h4Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#else
        U128 h0 = U128.Mul(a.L0, A24);
        U128 h1 = U128.Mul(a.L1, A24);
        U128 h2 = U128.Mul(a.L2, A24);
        U128 h3 = U128.Mul(a.L3, A24);
        U128 h4 = U128.Mul(a.L4, A24);

        ulong c = h0.ShiftRight51(); ulong r0 = h0.Lo & Mask51;
        h1 = h1.Add(c); c = h1.ShiftRight51(); ulong r1 = h1.Lo & Mask51;
        h2 = h2.Add(c); c = h2.ShiftRight51(); ulong r2 = h2.Lo & Mask51;
        h3 = h3.Add(c); c = h3.ShiftRight51(); ulong r3 = h3.Lo & Mask51;
        h4 = h4.Add(c); c = h4.ShiftRight51(); ulong r4 = h4.Lo & Mask51;
        r0 += c * 19; c = r0 >> 51; r0 &= Mask51;
        r1 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3; r.L4 = r4;
#endif
    }

    /// <summary>
    /// Modular inverse using Fermat's little theorem (x^(2^255 - 21)).
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Recip(ref Fe51 y, in Fe51 x)
    {
        Fe51 z2 = default;
        Fe51 z9 = default;
        Fe51 z11 = default;
        Fe51 z2_5_0 = default;
        Fe51 z2_10_0 = default;
        Fe51 z2_20_0 = default;
        Fe51 z2_50_0 = default;
        Fe51 z2_100_0 = default;
        Fe51 t0 = default;
        Fe51 t1 = default;

        try
        {
            /* 2 */
            Square(ref z2, in x);
            /* 4 */
            Square(ref t1, in z2);
            /* 8 */
            Square(ref t0, in t1);
            /* 9 */
            Multiply(ref z9, in t0, in x);
            /* 11 */
            Multiply(ref z11, in z9, in z2);
            /* 22 */
            Square(ref t0, in z11);
            /* 2^5 - 2^0 = 31 */
            Multiply(ref z2_5_0, in t0, in z9);

            /* 2^6 - 2^1 */
            Square(ref t0, in z2_5_0);
            /* 2^7 - 2^2 */
            Square(ref t1, in t0);
            /* 2^8 - 2^3 */
            Square(ref t0, in t1);
            /* 2^9 - 2^4 */
            Square(ref t1, in t0);
            /* 2^10 - 2^5 */
            Square(ref t0, in t1);
            /* 2^10 - 2^0 */
            Multiply(ref z2_10_0, in t0, in z2_5_0);

            /* 2^11 - 2^1 */
            Square(ref t0, in z2_10_0);
            /* 2^12 - 2^2 */
            Square(ref t1, in t0);
            /* 2^20 - 2^10 */
            for (int i = 2; i < 10; i += 2) { Square(ref t0, in t1); Square(ref t1, in t0); }
            /* 2^20 - 2^0 */
            Multiply(ref z2_20_0, in t1, in z2_10_0);

            /* 2^21 - 2^1 */
            Square(ref t0, in z2_20_0);
            /* 2^22 - 2^2 */
            Square(ref t1, in t0);
            /* 2^40 - 2^20 */
            for (int i = 2; i < 20; i += 2) { Square(ref t0, in t1); Square(ref t1, in t0); }
            /* 2^40 - 2^0 */
            Multiply(ref t0, in t1, in z2_20_0);

            /* 2^41 - 2^1 */
            Square(ref t1, in t0);
            /* 2^42 - 2^2 */
            Square(ref t0, in t1);
            /* 2^50 - 2^10 */
            for (int i = 2; i < 10; i += 2) { Square(ref t1, in t0); Square(ref t0, in t1); }
            /* 2^50 - 2^0 */
            Multiply(ref z2_50_0, in t0, in z2_10_0);

            /* 2^51 - 2^1 */
            Square(ref t0, in z2_50_0);
            /* 2^52 - 2^2 */
            Square(ref t1, in t0);
            /* 2^100 - 2^50 */
            for (int i = 2; i < 50; i += 2) { Square(ref t0, in t1); Square(ref t1, in t0); }
            /* 2^100 - 2^0 */
            Multiply(ref z2_100_0, in t1, in z2_50_0);

            /* 2^101 - 2^1 */
            Square(ref t1, in z2_100_0);
            /* 2^102 - 2^2 */
            Square(ref t0, in t1);
            /* 2^200 - 2^100 */
            for (int i = 2; i < 100; i += 2) { Square(ref t1, in t0); Square(ref t0, in t1); }
            /* 2^200 - 2^0 */
            Multiply(ref t1, in t0, in z2_100_0);

            /* 2^201 - 2^1 */
            Square(ref t0, in t1);
            /* 2^202 - 2^2 */
            Square(ref t1, in t0);
            /* 2^250 - 2^50 */
            for (int i = 2; i < 50; i += 2) { Square(ref t0, in t1); Square(ref t1, in t0); }
            /* 2^250 - 2^0 */
            Multiply(ref t0, in t1, in z2_50_0);

            /* 2^251 - 2^1 */
            Square(ref t1, in t0);
            /* 2^252 - 2^2 */
            Square(ref t0, in t1);
            /* 2^253 - 2^3 */
            Square(ref t1, in t0);
            /* 2^254 - 2^4 */
            Square(ref t0, in t1);
            /* 2^255 - 2^5 */
            Square(ref t1, in t0);
            /* 2^255 - 21 */
            Multiply(ref y, in t1, in z11);
        }
        finally
        {
            z2.Clear();
            z9.Clear();
            z11.Clear();
            z2_5_0.Clear();
            z2_10_0.Clear();
            z2_20_0.Clear();
            z2_50_0.Clear();
            z2_100_0.Clear();
            t0.Clear();
            t1.Clear();
        }
    }
}
