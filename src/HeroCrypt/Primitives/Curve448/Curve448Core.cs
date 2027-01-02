using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Curve448;

/// <summary>
/// Core Curve448 implementation for RFC 7748 X448 key agreement.
/// </summary>
/// <remarks>
/// Implements a constant-time Montgomery ladder over the Goldilocks prime field
/// <c>GF(2^448 - 2^224 - 1)</c> with curve parameter <c>a24 = 39081</c>,
/// 56-byte keys, RFC 7748 scalar clamping, all-zero shared secret rejection,
/// and guaranteed zeroization of scalar and field limb temporaries.
/// </remarks>
internal sealed class Curve448Core
{
    /// <summary>
    /// Size of X448 private keys, public keys, and shared secrets in bytes (56 bytes per RFC 7748).
    /// </summary>
    internal const int KeySize = 56;

    private const ulong Mask56 = 0x00FF_FFFF_FFFF_FFFFUL;
    private const ulong A24 = 39081UL;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="Curve448Core"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public Curve448Core(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Field element modulo <c>p = 2^448 - 2^224 - 1</c> in 8 x 56-bit Goldilocks radix limbs.
    /// </summary>
    private struct Fe56
    {
        internal ulong L0, L1, L2, L3, L4, L5, L6, L7;

        internal static Fe56 One => new() { L0 = 1 };

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref L0, 0);
            Volatile.Write(ref L1, 0);
            Volatile.Write(ref L2, 0);
            Volatile.Write(ref L3, 0);
            Volatile.Write(ref L4, 0);
            Volatile.Write(ref L5, 0);
            Volatile.Write(ref L6, 0);
            Volatile.Write(ref L7, 0);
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

        /// <summary>Subtracts two 128-bit unsigned integers.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static U128 operator -(U128 a, U128 b)
        {
            var borrow = a.Lo < b.Lo ? 1UL : 0UL;
            var lo = a.Lo - b.Lo;
            var hi = a.Hi - b.Hi - borrow;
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
        internal ulong ShiftRight56() => (Lo >> 56) | (Hi << 8);
    }
#endif

    /// <summary>
    /// Generates a random 56-byte X448 private key clamped per RFC 7748.
    /// </summary>
    /// <returns>A 56-byte private key.</returns>
    public byte[] GeneratePrivateKey()
    {
        EffectivePolicy.ValidateKeyAgreement("X448");

        var privateKey = new byte[KeySize];
        SecureRandomNumberGenerator.Fill(privateKey);
        ClampPrivateKey(privateKey);
        return privateKey;
    }

    /// <summary>
    /// Derives the 56-byte X448 public key from a 56-byte private key.
    /// </summary>
    /// <param name="privateKey">The 56-byte private key.</param>
    /// <returns>The 56-byte public key.</returns>
    public byte[] DerivePublicKey(byte[] privateKey)
    {
        ArgumentHelper.ThrowIfNull(privateKey);
        return DerivePublicKey(privateKey.AsSpan());
    }

    /// <summary>
    /// Derives the 56-byte X448 public key from a 56-byte private key.
    /// </summary>
    /// <param name="privateKey">The 56-byte private key.</param>
    /// <returns>The 56-byte public key.</returns>
    public byte[] DerivePublicKey(ReadOnlySpan<byte> privateKey)
    {
        EffectivePolicy.ValidateKeyAgreement("X448");
        ValidateKeyLength(privateKey, nameof(privateKey), "Private key");

        var publicKey = new byte[KeySize];
        DerivePublicKeyUnvalidated(privateKey, publicKey);
        return publicKey;
    }

    /// <summary>
    /// Derives a 56-byte X448 public key into a caller-provided buffer without heap allocations.
    /// </summary>
    /// <param name="privateKey">The 56-byte private key.</param>
    /// <param name="destination">The destination buffer (at least 56 bytes).</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns><see langword="true"/> if the public key was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    public static bool TryDerivePublicKey(
        ReadOnlySpan<byte> privateKey,
        Span<byte> destination,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateKeyAgreement("X448");
        ValidateKeyLength(privateKey, nameof(privateKey), "Private key");

        if (destination.Length < KeySize)
        {
            return false;
        }

        DerivePublicKeyUnvalidated(privateKey, destination[..KeySize]);
        return true;
    }

    /// <summary>
    /// Performs RFC 7748 X448 Diffie-Hellman key agreement.
    /// </summary>
    /// <param name="privateKey">The local 56-byte private key.</param>
    /// <param name="publicKey">The remote 56-byte public key.</param>
    /// <returns>The 56-byte shared secret.</returns>
    /// <exception cref="CryptographicException">If key agreement produces an all-zero shared secret.</exception>
    public byte[] ComputeSharedSecret(byte[] privateKey, byte[] publicKey)
    {
        ArgumentHelper.ThrowIfNull(privateKey);
        ArgumentHelper.ThrowIfNull(publicKey);
        return ComputeSharedSecret(privateKey.AsSpan(), publicKey.AsSpan());
    }

    /// <summary>
    /// Performs RFC 7748 X448 Diffie-Hellman key agreement.
    /// </summary>
    /// <param name="privateKey">The local 56-byte private key.</param>
    /// <param name="publicKey">The remote 56-byte public key.</param>
    /// <returns>The 56-byte shared secret.</returns>
    /// <exception cref="CryptographicException">If key agreement produces an all-zero shared secret.</exception>
    public byte[] ComputeSharedSecret(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
    {
        EffectivePolicy.ValidateKeyAgreement("X448");
        ValidateKeyLength(privateKey, nameof(privateKey), "Private key");
        ValidateKeyLength(publicKey, nameof(publicKey), "Public key");

        var sharedSecret = new byte[KeySize];
        ScalarMult(privateKey, publicKey, sharedSecret);
        ValidateNonZeroSharedSecret(sharedSecret);
        return sharedSecret;
    }

    /// <summary>
    /// Performs RFC 7748 X448 key agreement into a caller-provided buffer without heap allocations.
    /// </summary>
    /// <param name="privateKey">The local 56-byte private key.</param>
    /// <param name="publicKey">The remote 56-byte public key.</param>
    /// <param name="destination">The destination buffer (at least 56 bytes).</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns><see langword="true"/> if the shared secret was written; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="CryptographicException">If key agreement produces an all-zero shared secret.</exception>
    public static bool TryComputeSharedSecret(
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> publicKey,
        Span<byte> destination,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateKeyAgreement("X448");
        ValidateKeyLength(privateKey, nameof(privateKey), "Private key");
        ValidateKeyLength(publicKey, nameof(publicKey), "Public key");

        if (destination.Length < KeySize)
        {
            return false;
        }

        var target = destination[..KeySize];
        ScalarMult(privateKey, publicKey, target);
        ValidateNonZeroSharedSecret(target);
        return true;
    }

    private static void DerivePublicKeyUnvalidated(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        Span<byte> basePoint = stackalloc byte[KeySize];
        basePoint.Clear();
        basePoint[0] = 5;
        ScalarMult(privateKey, basePoint, destination);
    }

    private static void ValidateKeyLength(ReadOnlySpan<byte> key, string paramName, string label)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"{label} must be {KeySize} bytes, but was {key.Length} bytes.", paramName);
        }
    }

    private static void ValidateNonZeroSharedSecret(Span<byte> sharedSecret)
    {
        var nonzero = 0;
        // RFC 7748 §6.2: inspect every byte in constant time before rejecting a low-order contribution.
        for (var i = 0; i < sharedSecret.Length; i++)
        {
            nonzero |= sharedSecret[i];
        }

        if (nonzero == 0)
        {
            SecureMemoryOperations.SecureClear(sharedSecret);
            throw new CryptographicException("X448 key agreement produced an all-zero shared secret.");
        }
    }

    /// <summary>
    /// Clamps a 56-byte scalar per RFC 7748 §5 (<c>k[0] &amp;= 252; k[55] |= 128;</c>).
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void ClampPrivateKey(Span<byte> scalar)
    {
        scalar[0] &= 252;
        scalar[55] |= 128;
    }

    /// <summary>
    /// Computes RFC 7748 X448 scalar multiplication <c>X448(k, u)</c> using a constant-time Montgomery ladder.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    internal static void ScalarMult(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> uCoordinate, Span<byte> result)
    {
        Span<byte> clampedScalar = stackalloc byte[KeySize];
        scalar.CopyTo(clampedScalar);
        ClampPrivateKey(clampedScalar);

        Fe56 x1 = default;
        Fe56 x2 = Fe56.One;
        Fe56 z2 = default;
        Fe56 x3 = default;
        Fe56 z3 = Fe56.One;

        Fe56 a = default;
        Fe56 aa = default;
        Fe56 b = default;
        Fe56 bb = default;
        Fe56 e = default;
        Fe56 c = default;
        Fe56 d = default;
        Fe56 da = default;
        Fe56 cb = default;
        Fe56 t1 = default;
        Fe56 t2 = default;
        Fe56 z2Inv = default;

        try
        {
            FeFromBytes(uCoordinate, out x1);
            x3 = x1;

            var swap = 0;
            for (var byteIndex = KeySize - 1; byteIndex >= 0; byteIndex--)
            {
                var currentByte = clampedScalar[byteIndex];
                for (var bitIndex = 7; bitIndex >= 0; bitIndex--)
                {
                    var kBit = (currentByte >> bitIndex) & 1;
                    swap ^= kBit;
                    FeCswap(ref x2, ref x3, swap);
                    FeCswap(ref z2, ref z3, swap);
                    swap = kBit;

                    // RFC 7748 §5 Montgomery ladder step
                    FeAdd(out a, in x2, in z2);
                    FeSqr(out aa, in a);
                    FeSub(out b, in x2, in z2);
                    FeSqr(out bb, in b);
                    FeSub(out e, in aa, in bb);
                    FeAdd(out c, in x3, in z3);
                    FeSub(out d, in x3, in z3);
                    FeMul(out da, in d, in a);
                    FeMul(out cb, in c, in b);

                    FeAdd(out t1, in da, in cb);
                    FeSqr(out x3, in t1);

                    FeSub(out t2, in da, in cb);
                    FeSqr(out t1, in t2);
                    FeMul(out z3, in x1, in t1);

                    FeMul(out x2, in aa, in bb);
                    FeMulA24(out t1, in e);
                    FeAdd(out t2, in aa, in t1);
                    FeMul(out z2, in e, in t2);
                }
            }

            FeCswap(ref x2, ref x3, swap);
            FeCswap(ref z2, ref z3, swap);

            FeInvert(out z2Inv, in z2);
            FeMul(out t1, in x2, in z2Inv);
            FeToBytes(in t1, result);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(clampedScalar);
            x1.Clear();
            x2.Clear();
            z2.Clear();
            x3.Clear();
            z3.Clear();
            a.Clear();
            aa.Clear();
            b.Clear();
            bb.Clear();
            e.Clear();
            c.Clear();
            d.Clear();
            da.Clear();
            cb.Clear();
            t1.Clear();
            t2.Clear();
            z2Inv.Clear();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void FeCswap(ref Fe56 a, ref Fe56 b, int swap)
    {
        var mask = unchecked(0UL - (ulong)(swap & 1));
        ulong t;
        t = mask & (a.L0 ^ b.L0); a.L0 ^= t; b.L0 ^= t;
        t = mask & (a.L1 ^ b.L1); a.L1 ^= t; b.L1 ^= t;
        t = mask & (a.L2 ^ b.L2); a.L2 ^= t; b.L2 ^= t;
        t = mask & (a.L3 ^ b.L3); a.L3 ^= t; b.L3 ^= t;
        t = mask & (a.L4 ^ b.L4); a.L4 ^= t; b.L4 ^= t;
        t = mask & (a.L5 ^ b.L5); a.L5 ^= t; b.L5 ^= t;
        t = mask & (a.L6 ^ b.L6); a.L6 ^= t; b.L6 ^= t;
        t = mask & (a.L7 ^ b.L7); a.L7 ^= t; b.L7 ^= t;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeAdd(out Fe56 r, in Fe56 a, in Fe56 b)
    {
        r.L0 = a.L0 + b.L0;
        r.L1 = a.L1 + b.L1;
        r.L2 = a.L2 + b.L2;
        r.L3 = a.L3 + b.L3;
        r.L4 = a.L4 + b.L4;
        r.L5 = a.L5 + b.L5;
        r.L6 = a.L6 + b.L6;
        r.L7 = a.L7 + b.L7;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeSub(out Fe56 r, in Fe56 a, in Fe56 b)
    {
        // Add 4*p so inputs < 4*p never underflow without branching.
        const ulong fourP = 0x03FF_FFFF_FFFF_FFFCUL;
        const ulong fourP4 = 0x03FF_FFFF_FFFF_FFF8UL;
        r.L0 = a.L0 + fourP - b.L0;
        r.L1 = a.L1 + fourP - b.L1;
        r.L2 = a.L2 + fourP - b.L2;
        r.L3 = a.L3 + fourP - b.L3;
        r.L4 = a.L4 + fourP4 - b.L4;
        r.L5 = a.L5 + fourP - b.L5;
        r.L6 = a.L6 + fourP - b.L6;
        r.L7 = a.L7 + fourP - b.L7;
        FeCarry(ref r);
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void MulAcc(ref ulong lo, ref ulong hi, ulong a, ulong b)
    {
        ulong pHi = Math.BigMul(a, b, out ulong pLo);
        lo += pLo;
        hi += pHi + (lo < pLo ? 1UL : 0UL);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Add128(ref ulong lo, ref ulong hi, ulong aLo, ulong aHi)
    {
        lo += aLo;
        hi += aHi + (lo < aLo ? 1UL : 0UL);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Sub128(ref ulong lo, ref ulong hi, ulong bLo, ulong bHi)
    {
        ulong borrow = lo < bLo ? 1UL : 0UL;
        lo -= bLo;
        hi -= bHi + borrow;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddCarry(ref ulong lo, ref ulong hi, ulong carry)
    {
        lo += carry;
        hi += lo < carry ? 1UL : 0UL;
    }
#endif

    private static void FeMulA24(out Fe56 r, in Fe56 a)
    {
#if NET8_0_OR_GREATER
        ulong hi = Math.BigMul(a.L0, A24, out ulong lo);
        ulong c = (lo >> 56) | (hi << 8); ulong r0 = lo & Mask56;

        hi = Math.BigMul(a.L1, A24, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r1 = lo & Mask56;

        hi = Math.BigMul(a.L2, A24, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r2 = lo & Mask56;

        hi = Math.BigMul(a.L3, A24, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r3 = lo & Mask56;

        hi = Math.BigMul(a.L4, A24, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r4 = lo & Mask56;

        hi = Math.BigMul(a.L5, A24, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r5 = lo & Mask56;

        hi = Math.BigMul(a.L6, A24, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r6 = lo & Mask56;

        hi = Math.BigMul(a.L7, A24, out lo); lo += c; hi += lo < c ? 1UL : 0UL;
        c = (lo >> 56) | (hi << 8); ulong r7 = lo & Mask56;

        r0 += c; r4 += c;
        c = r0 >> 56; r0 &= Mask56; r1 += c;
        c = r4 >> 56; r4 &= Mask56; r5 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3;
        r.L4 = r4; r.L5 = r5; r.L6 = r6; r.L7 = r7;
#else
        U128 h0 = U128.Mul(a.L0, A24);
        U128 h1 = U128.Mul(a.L1, A24);
        U128 h2 = U128.Mul(a.L2, A24);
        U128 h3 = U128.Mul(a.L3, A24);
        U128 h4 = U128.Mul(a.L4, A24);
        U128 h5 = U128.Mul(a.L5, A24);
        U128 h6 = U128.Mul(a.L6, A24);
        U128 h7 = U128.Mul(a.L7, A24);
        ReduceU128(out r, h0, h1, h2, h3, h4, h5, h6, h7);
#endif
    }

    private static void FeMul(out Fe56 r, in Fe56 a, in Fe56 b)
    {
#if NET8_0_OR_GREATER
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3;
        ulong a4 = a.L4, a5 = a.L5, a6 = a.L6, a7 = a.L7;
        ulong b0 = b.L0, b1 = b.L1, b2 = b.L2, b3 = b.L3;
        ulong b4 = b.L4, b5 = b.L5, b6 = b.L6, b7 = b.L7;

        ulong as0 = a0 + a4, as1 = a1 + a5, as2 = a2 + a6, as3 = a3 + a7;
        ulong bs0 = b0 + b4, bs1 = b1 + b5, bs2 = b2 + b6, bs3 = b3 + b7;

        ulong c00Hi = Math.BigMul(a0, b0, out ulong c00Lo);
        ulong c10Hi = Math.BigMul(a4, b4, out ulong c10Lo);
        ulong c20Hi = Math.BigMul(as0, bs0, out ulong c20Lo);
        ulong c04Hi = Math.BigMul(a1, b3, out ulong c04Lo);
        MulAcc(ref c04Lo, ref c04Hi, a2, b2);
        MulAcc(ref c04Lo, ref c04Hi, a3, b1);
        ulong c14Hi = Math.BigMul(a5, b7, out ulong c14Lo);
        MulAcc(ref c14Lo, ref c14Hi, a6, b6);
        MulAcc(ref c14Lo, ref c14Hi, a7, b5);
        ulong c24Hi = Math.BigMul(as1, bs3, out ulong c24Lo);
        MulAcc(ref c24Lo, ref c24Hi, as2, bs2);
        MulAcc(ref c24Lo, ref c24Hi, as3, bs1);

        ulong h4Lo = c24Lo, h4Hi = c24Hi;
        Sub128(ref h4Lo, ref h4Hi, c04Lo, c04Hi);
        ulong r0Lo = c00Lo, r0Hi = c00Hi;
        Add128(ref r0Lo, ref r0Hi, c10Lo, c10Hi);
        Add128(ref r0Lo, ref r0Hi, h4Lo, h4Hi);
        ulong d0 = r0Lo & Mask56;
        ulong c = (r0Lo >> 56) | (r0Hi << 8);

        ulong r4Lo = c14Lo, r4Hi = c14Hi;
        Add128(ref r4Lo, ref r4Hi, c24Lo, c24Hi);
        Add128(ref r4Lo, ref r4Hi, c20Lo, c20Hi);
        Sub128(ref r4Lo, ref r4Hi, c00Lo, c00Hi);

        ulong c01Hi = Math.BigMul(a0, b1, out ulong c01Lo);
        MulAcc(ref c01Lo, ref c01Hi, a1, b0);
        ulong c11Hi = Math.BigMul(a4, b5, out ulong c11Lo);
        MulAcc(ref c11Lo, ref c11Hi, a5, b4);
        ulong c21Hi = Math.BigMul(as0, bs1, out ulong c21Lo);
        MulAcc(ref c21Lo, ref c21Hi, as1, bs0);
        ulong c05Hi = Math.BigMul(a2, b3, out ulong c05Lo);
        MulAcc(ref c05Lo, ref c05Hi, a3, b2);
        ulong c15Hi = Math.BigMul(a6, b7, out ulong c15Lo);
        MulAcc(ref c15Lo, ref c15Hi, a7, b6);
        ulong c25Hi = Math.BigMul(as2, bs3, out ulong c25Lo);
        MulAcc(ref c25Lo, ref c25Hi, as3, bs2);

        ulong h5Lo = c25Lo, h5Hi = c25Hi;
        Sub128(ref h5Lo, ref h5Hi, c05Lo, c05Hi);
        ulong r1Lo = c01Lo, r1Hi = c01Hi;
        Add128(ref r1Lo, ref r1Hi, c11Lo, c11Hi);
        Add128(ref r1Lo, ref r1Hi, h5Lo, h5Hi);
        AddCarry(ref r1Lo, ref r1Hi, c);
        ulong d1 = r1Lo & Mask56;
        c = (r1Lo >> 56) | (r1Hi << 8);

        ulong r5Lo = c15Lo, r5Hi = c15Hi;
        Add128(ref r5Lo, ref r5Hi, c25Lo, c25Hi);
        Add128(ref r5Lo, ref r5Hi, c21Lo, c21Hi);
        Sub128(ref r5Lo, ref r5Hi, c01Lo, c01Hi);

        ulong c02Hi = Math.BigMul(a0, b2, out ulong c02Lo);
        MulAcc(ref c02Lo, ref c02Hi, a1, b1);
        MulAcc(ref c02Lo, ref c02Hi, a2, b0);
        ulong c12Hi = Math.BigMul(a4, b6, out ulong c12Lo);
        MulAcc(ref c12Lo, ref c12Hi, a5, b5);
        MulAcc(ref c12Lo, ref c12Hi, a6, b4);
        ulong c22Hi = Math.BigMul(as0, bs2, out ulong c22Lo);
        MulAcc(ref c22Lo, ref c22Hi, as1, bs1);
        MulAcc(ref c22Lo, ref c22Hi, as2, bs0);
        ulong c06Hi = Math.BigMul(a3, b3, out ulong c06Lo);
        ulong c16Hi = Math.BigMul(a7, b7, out ulong c16Lo);
        ulong c26Hi = Math.BigMul(as3, bs3, out ulong c26Lo);

        ulong h6Lo = c26Lo, h6Hi = c26Hi;
        Sub128(ref h6Lo, ref h6Hi, c06Lo, c06Hi);
        ulong r2Lo = c02Lo, r2Hi = c02Hi;
        Add128(ref r2Lo, ref r2Hi, c12Lo, c12Hi);
        Add128(ref r2Lo, ref r2Hi, h6Lo, h6Hi);
        AddCarry(ref r2Lo, ref r2Hi, c);
        ulong d2 = r2Lo & Mask56;
        c = (r2Lo >> 56) | (r2Hi << 8);

        ulong r6Lo = c16Lo, r6Hi = c16Hi;
        Add128(ref r6Lo, ref r6Hi, c26Lo, c26Hi);
        Add128(ref r6Lo, ref r6Hi, c22Lo, c22Hi);
        Sub128(ref r6Lo, ref r6Hi, c02Lo, c02Hi);

        ulong c03Hi = Math.BigMul(a0, b3, out ulong c03Lo);
        MulAcc(ref c03Lo, ref c03Hi, a1, b2);
        MulAcc(ref c03Lo, ref c03Hi, a2, b1);
        MulAcc(ref c03Lo, ref c03Hi, a3, b0);
        ulong c13Hi = Math.BigMul(a4, b7, out ulong c13Lo);
        MulAcc(ref c13Lo, ref c13Hi, a5, b6);
        MulAcc(ref c13Lo, ref c13Hi, a6, b5);
        MulAcc(ref c13Lo, ref c13Hi, a7, b4);
        ulong c23Hi = Math.BigMul(as0, bs3, out ulong c23Lo);
        MulAcc(ref c23Lo, ref c23Hi, as1, bs2);
        MulAcc(ref c23Lo, ref c23Hi, as2, bs1);
        MulAcc(ref c23Lo, ref c23Hi, as3, bs0);

        ulong r3Lo = c03Lo, r3Hi = c03Hi;
        Add128(ref r3Lo, ref r3Hi, c13Lo, c13Hi);
        AddCarry(ref r3Lo, ref r3Hi, c);
        ulong d3 = r3Lo & Mask56;
        c = (r3Lo >> 56) | (r3Hi << 8);

        ulong r7Lo = c23Lo, r7Hi = c23Hi;
        Sub128(ref r7Lo, ref r7Hi, c03Lo, c03Hi);

        AddCarry(ref r4Lo, ref r4Hi, c); ulong d4 = r4Lo & Mask56; c = (r4Lo >> 56) | (r4Hi << 8);
        AddCarry(ref r5Lo, ref r5Hi, c); ulong d5 = r5Lo & Mask56; c = (r5Lo >> 56) | (r5Hi << 8);
        AddCarry(ref r6Lo, ref r6Hi, c); ulong d6 = r6Lo & Mask56; c = (r6Lo >> 56) | (r6Hi << 8);
        AddCarry(ref r7Lo, ref r7Hi, c); ulong d7 = r7Lo & Mask56; c = (r7Lo >> 56) | (r7Hi << 8);

        d0 += c; d4 += c;
        c = d0 >> 56; d0 &= Mask56; d1 += c;
        c = d4 >> 56; d4 &= Mask56; d5 += c;

        r.L0 = d0; r.L1 = d1; r.L2 = d2; r.L3 = d3;
        r.L4 = d4; r.L5 = d5; r.L6 = d6; r.L7 = d7;
#else
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3;
        ulong a4 = a.L4, a5 = a.L5, a6 = a.L6, a7 = a.L7;
        ulong b0 = b.L0, b1 = b.L1, b2 = b.L2, b3 = b.L3;
        ulong b4 = b.L4, b5 = b.L5, b6 = b.L6, b7 = b.L7;

        ulong as0 = a0 + a4, as1 = a1 + a5, as2 = a2 + a6, as3 = a3 + a7;
        ulong bs0 = b0 + b4, bs1 = b1 + b5, bs2 = b2 + b6, bs3 = b3 + b7;

        U128 c03 = U128.Mul(a0, b3) + U128.Mul(a1, b2) + U128.Mul(a2, b1) + U128.Mul(a3, b0);
        U128 c13 = U128.Mul(a4, b7) + U128.Mul(a5, b6) + U128.Mul(a6, b5) + U128.Mul(a7, b4);
        U128 c23 = U128.Mul(as0, bs3) + U128.Mul(as1, bs2) + U128.Mul(as2, bs1) + U128.Mul(as3, bs0);
        U128 r3 = c03 + c13;
        U128 r7 = c23 - c03;

        U128 c00 = U128.Mul(a0, b0);
        U128 c10 = U128.Mul(a4, b4);
        U128 c20 = U128.Mul(as0, bs0);
        U128 c04 = U128.Mul(a1, b3) + U128.Mul(a2, b2) + U128.Mul(a3, b1);
        U128 c14 = U128.Mul(a5, b7) + U128.Mul(a6, b6) + U128.Mul(a7, b5);
        U128 c24 = U128.Mul(as1, bs3) + U128.Mul(as2, bs2) + U128.Mul(as3, bs1);
        U128 r0 = c00 + c10 + (c24 - c04);
        U128 r4 = c14 + c24 + (c20 - c00);

        U128 c01 = U128.Mul(a0, b1) + U128.Mul(a1, b0);
        U128 c11 = U128.Mul(a4, b5) + U128.Mul(a5, b4);
        U128 c21 = U128.Mul(as0, bs1) + U128.Mul(as1, bs0);
        U128 c05 = U128.Mul(a2, b3) + U128.Mul(a3, b2);
        U128 c15 = U128.Mul(a6, b7) + U128.Mul(a7, b6);
        U128 c25 = U128.Mul(as2, bs3) + U128.Mul(as3, bs2);
        U128 r1 = c01 + c11 + (c25 - c05);
        U128 r5 = c15 + c25 + (c21 - c01);

        U128 c02 = U128.Mul(a0, b2) + U128.Mul(a1, b1) + U128.Mul(a2, b0);
        U128 c12 = U128.Mul(a4, b6) + U128.Mul(a5, b5) + U128.Mul(a6, b4);
        U128 c22 = U128.Mul(as0, bs2) + U128.Mul(as1, bs1) + U128.Mul(as2, bs0);
        U128 c06 = U128.Mul(a3, b3);
        U128 c16 = U128.Mul(a7, b7);
        U128 c26 = U128.Mul(as3, bs3);
        U128 r2 = c02 + c12 + (c26 - c06);
        U128 r6 = c16 + c26 + (c22 - c02);

        ReduceU128(out r, r0, r1, r2, r3, r4, r5, r6, r7);
#endif
    }

    private static void FeSqr(out Fe56 r, in Fe56 a)
    {
#if NET8_0_OR_GREATER
        ulong a0 = a.L0, a1 = a.L1, a2 = a.L2, a3 = a.L3;
        ulong a4 = a.L4, a5 = a.L5, a6 = a.L6, a7 = a.L7;

        ulong as0 = a0 + a4, as1 = a1 + a5, as2 = a2 + a6, as3 = a3 + a7;

        ulong c00Hi = Math.BigMul(a0, a0, out ulong c00Lo);
        ulong c10Hi = Math.BigMul(a4, a4, out ulong c10Lo);
        ulong c20Hi = Math.BigMul(as0, as0, out ulong c20Lo);
        ulong c04Hi = Math.BigMul(a1 << 1, a3, out ulong c04Lo);
        MulAcc(ref c04Lo, ref c04Hi, a2, a2);
        ulong c14Hi = Math.BigMul(a5 << 1, a7, out ulong c14Lo);
        MulAcc(ref c14Lo, ref c14Hi, a6, a6);
        ulong c24Hi = Math.BigMul(as1 << 1, as3, out ulong c24Lo);
        MulAcc(ref c24Lo, ref c24Hi, as2, as2);

        ulong h4Lo = c24Lo, h4Hi = c24Hi;
        Sub128(ref h4Lo, ref h4Hi, c04Lo, c04Hi);
        ulong r0Lo = c00Lo, r0Hi = c00Hi;
        Add128(ref r0Lo, ref r0Hi, c10Lo, c10Hi);
        Add128(ref r0Lo, ref r0Hi, h4Lo, h4Hi);
        ulong d0 = r0Lo & Mask56;
        ulong c = (r0Lo >> 56) | (r0Hi << 8);

        ulong r4Lo = c14Lo, r4Hi = c14Hi;
        Add128(ref r4Lo, ref r4Hi, c24Lo, c24Hi);
        Add128(ref r4Lo, ref r4Hi, c20Lo, c20Hi);
        Sub128(ref r4Lo, ref r4Hi, c00Lo, c00Hi);

        ulong c01Hi = Math.BigMul(a0 << 1, a1, out ulong c01Lo);
        ulong c11Hi = Math.BigMul(a4 << 1, a5, out ulong c11Lo);
        ulong c21Hi = Math.BigMul(as0 << 1, as1, out ulong c21Lo);
        ulong c05Hi = Math.BigMul(a2 << 1, a3, out ulong c05Lo);
        ulong c15Hi = Math.BigMul(a6 << 1, a7, out ulong c15Lo);
        ulong c25Hi = Math.BigMul(as2 << 1, as3, out ulong c25Lo);

        ulong h5Lo = c25Lo, h5Hi = c25Hi;
        Sub128(ref h5Lo, ref h5Hi, c05Lo, c05Hi);
        ulong r1Lo = c01Lo, r1Hi = c01Hi;
        Add128(ref r1Lo, ref r1Hi, c11Lo, c11Hi);
        Add128(ref r1Lo, ref r1Hi, h5Lo, h5Hi);
        AddCarry(ref r1Lo, ref r1Hi, c);
        ulong d1 = r1Lo & Mask56;
        c = (r1Lo >> 56) | (r1Hi << 8);

        ulong r5Lo = c15Lo, r5Hi = c15Hi;
        Add128(ref r5Lo, ref r5Hi, c25Lo, c25Hi);
        Add128(ref r5Lo, ref r5Hi, c21Lo, c21Hi);
        Sub128(ref r5Lo, ref r5Hi, c01Lo, c01Hi);

        ulong c02Hi = Math.BigMul(a0 << 1, a2, out ulong c02Lo);
        MulAcc(ref c02Lo, ref c02Hi, a1, a1);
        ulong c12Hi = Math.BigMul(a4 << 1, a6, out ulong c12Lo);
        MulAcc(ref c12Lo, ref c12Hi, a5, a5);
        ulong c22Hi = Math.BigMul(as0 << 1, as2, out ulong c22Lo);
        MulAcc(ref c22Lo, ref c22Hi, as1, as1);
        ulong c06Hi = Math.BigMul(a3, a3, out ulong c06Lo);
        ulong c16Hi = Math.BigMul(a7, a7, out ulong c16Lo);
        ulong c26Hi = Math.BigMul(as3, as3, out ulong c26Lo);

        ulong h6Lo = c26Lo, h6Hi = c26Hi;
        Sub128(ref h6Lo, ref h6Hi, c06Lo, c06Hi);
        ulong r2Lo = c02Lo, r2Hi = c02Hi;
        Add128(ref r2Lo, ref r2Hi, c12Lo, c12Hi);
        Add128(ref r2Lo, ref r2Hi, h6Lo, h6Hi);
        AddCarry(ref r2Lo, ref r2Hi, c);
        ulong d2 = r2Lo & Mask56;
        c = (r2Lo >> 56) | (r2Hi << 8);

        ulong r6Lo = c16Lo, r6Hi = c16Hi;
        Add128(ref r6Lo, ref r6Hi, c26Lo, c26Hi);
        Add128(ref r6Lo, ref r6Hi, c22Lo, c22Hi);
        Sub128(ref r6Lo, ref r6Hi, c02Lo, c02Hi);

        ulong c03Hi = Math.BigMul(a0 << 1, a3, out ulong c03Lo);
        MulAcc(ref c03Lo, ref c03Hi, a1 << 1, a2);
        ulong c13Hi = Math.BigMul(a4 << 1, a7, out ulong c13Lo);
        MulAcc(ref c13Lo, ref c13Hi, a5 << 1, a6);
        ulong c23Hi = Math.BigMul(as0 << 1, as3, out ulong c23Lo);
        MulAcc(ref c23Lo, ref c23Hi, as1 << 1, as2);

        ulong r3Lo = c03Lo, r3Hi = c03Hi;
        Add128(ref r3Lo, ref r3Hi, c13Lo, c13Hi);
        AddCarry(ref r3Lo, ref r3Hi, c);
        ulong d3 = r3Lo & Mask56;
        c = (r3Lo >> 56) | (r3Hi << 8);

        ulong r7Lo = c23Lo, r7Hi = c23Hi;
        Sub128(ref r7Lo, ref r7Hi, c03Lo, c03Hi);

        AddCarry(ref r4Lo, ref r4Hi, c); ulong d4 = r4Lo & Mask56; c = (r4Lo >> 56) | (r4Hi << 8);
        AddCarry(ref r5Lo, ref r5Hi, c); ulong d5 = r5Lo & Mask56; c = (r5Lo >> 56) | (r5Hi << 8);
        AddCarry(ref r6Lo, ref r6Hi, c); ulong d6 = r6Lo & Mask56; c = (r6Lo >> 56) | (r6Hi << 8);
        AddCarry(ref r7Lo, ref r7Hi, c); ulong d7 = r7Lo & Mask56; c = (r7Lo >> 56) | (r7Hi << 8);

        d0 += c; d4 += c;
        c = d0 >> 56; d0 &= Mask56; d1 += c;
        c = d4 >> 56; d4 &= Mask56; d5 += c;

        r.L0 = d0; r.L1 = d1; r.L2 = d2; r.L3 = d3;
        r.L4 = d4; r.L5 = d5; r.L6 = d6; r.L7 = d7;
#else
        FeMul(out r, in a, in a);
#endif
    }

#if !NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReduceU128(
        out Fe56 r,
        U128 h0, U128 h1, U128 h2, U128 h3,
        U128 h4, U128 h5, U128 h6, U128 h7)
    {
        ulong c = h0.ShiftRight56(); ulong r0 = h0.Lo & Mask56;
        h1 = h1.Add(c); c = h1.ShiftRight56(); ulong r1 = h1.Lo & Mask56;
        h2 = h2.Add(c); c = h2.ShiftRight56(); ulong r2 = h2.Lo & Mask56;
        h3 = h3.Add(c); c = h3.ShiftRight56(); ulong r3 = h3.Lo & Mask56;
        h4 = h4.Add(c); c = h4.ShiftRight56(); ulong r4 = h4.Lo & Mask56;
        h5 = h5.Add(c); c = h5.ShiftRight56(); ulong r5 = h5.Lo & Mask56;
        h6 = h6.Add(c); c = h6.ShiftRight56(); ulong r6 = h6.Lo & Mask56;
        h7 = h7.Add(c); c = h7.ShiftRight56(); ulong r7 = h7.Lo & Mask56;

        r0 += c; r4 += c;
        c = r0 >> 56; r0 &= Mask56; r1 += c;
        c = r4 >> 56; r4 &= Mask56; r5 += c;

        r.L0 = r0; r.L1 = r1; r.L2 = r2; r.L3 = r3;
        r.L4 = r4; r.L5 = r5; r.L6 = r6; r.L7 = r7;
    }
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeCarry(ref Fe56 a)
    {
        ulong c;
        c = a.L0 >> 56; a.L0 &= Mask56; a.L1 += c;
        c = a.L1 >> 56; a.L1 &= Mask56; a.L2 += c;
        c = a.L2 >> 56; a.L2 &= Mask56; a.L3 += c;
        c = a.L3 >> 56; a.L3 &= Mask56; a.L4 += c;
        c = a.L4 >> 56; a.L4 &= Mask56; a.L5 += c;
        c = a.L5 >> 56; a.L5 &= Mask56; a.L6 += c;
        c = a.L6 >> 56; a.L6 &= Mask56; a.L7 += c;
        c = a.L7 >> 56; a.L7 &= Mask56; a.L0 += c; a.L4 += c;
    }

    private static void FeCanonicalize(ref Fe56 a)
    {
        FeCarry(ref a);
        FeCarry(ref a);
        FeCarry(ref a);

        long borrow = 0;
        long d0 = (long)a.L0 - (long)Mask56 - borrow; ulong s0 = (ulong)d0 & Mask56; borrow = (d0 >> 63) & 1;
        long d1 = (long)a.L1 - (long)Mask56 - borrow; ulong s1 = (ulong)d1 & Mask56; borrow = (d1 >> 63) & 1;
        long d2 = (long)a.L2 - (long)Mask56 - borrow; ulong s2 = (ulong)d2 & Mask56; borrow = (d2 >> 63) & 1;
        long d3 = (long)a.L3 - (long)Mask56 - borrow; ulong s3 = (ulong)d3 & Mask56; borrow = (d3 >> 63) & 1;
        long d4 = (long)a.L4 - (long)(Mask56 - 1) - borrow; ulong s4 = (ulong)d4 & Mask56; borrow = (d4 >> 63) & 1;
        long d5 = (long)a.L5 - (long)Mask56 - borrow; ulong s5 = (ulong)d5 & Mask56; borrow = (d5 >> 63) & 1;
        long d6 = (long)a.L6 - (long)Mask56 - borrow; ulong s6 = (ulong)d6 & Mask56; borrow = (d6 >> 63) & 1;
        long d7 = (long)a.L7 - (long)Mask56 - borrow; ulong s7 = (ulong)d7 & Mask56; borrow = (d7 >> 63) & 1;

        var mask = unchecked((ulong)(borrow - 1));
        a.L0 ^= mask & (a.L0 ^ s0);
        a.L1 ^= mask & (a.L1 ^ s1);
        a.L2 ^= mask & (a.L2 ^ s2);
        a.L3 ^= mask & (a.L3 ^ s3);
        a.L4 ^= mask & (a.L4 ^ s4);
        a.L5 ^= mask & (a.L5 ^ s5);
        a.L6 ^= mask & (a.L6 ^ s6);
        a.L7 ^= mask & (a.L7 ^ s7);
    }

    private static void FeSqrN(ref Fe56 a, int count)
    {
        for (var i = 0; i < count; i++)
        {
            FeSqr(out a, in a);
        }
    }

    /// <summary>
    /// Computes <c>z^(p - 2) = z^(-1) mod p</c> via <c>(z^((p - 3) / 4))^4 * z</c>.
    /// </summary>
    private static void FeInvert(out Fe56 result, in Fe56 z)
    {
        Fe56 z2 = default;
        Fe56 z3 = default;
        Fe56 z6 = default;
        Fe56 z9 = default;
        Fe56 z18 = default;
        Fe56 z36 = default;
        Fe56 z37 = default;
        Fe56 z74 = default;
        Fe56 z111 = default;
        Fe56 z222 = default;
        Fe56 z223 = default;
        Fe56 t = default;

        try
        {
            FeSqr(out t, in z);
            FeMul(out z2, in t, in z);

            FeSqr(out t, in z2);
            FeMul(out z3, in t, in z);

            t = z3;
            FeSqrN(ref t, 3);
            FeMul(out z6, in t, in z3);

            t = z6;
            FeSqrN(ref t, 3);
            FeMul(out z9, in t, in z3);

            t = z9;
            FeSqrN(ref t, 9);
            FeMul(out z18, in t, in z9);

            t = z18;
            FeSqrN(ref t, 18);
            FeMul(out z36, in t, in z18);

            FeSqr(out t, in z36);
            FeMul(out z37, in t, in z);

            t = z37;
            FeSqrN(ref t, 37);
            FeMul(out z74, in t, in z37);

            t = z74;
            FeSqrN(ref t, 37);
            FeMul(out z111, in t, in z37);

            t = z111;
            FeSqrN(ref t, 111);
            FeMul(out z222, in t, in z111);

            FeSqr(out t, in z222);
            FeMul(out z223, in t, in z);

            t = z223;
            FeSqrN(ref t, 223);
            FeMul(out t, in t, in z222);

            FeSqr(out t, in t);
            FeSqr(out t, in t);
            FeMul(out result, in t, in z);
        }
        finally
        {
            z2.Clear(); z3.Clear(); z6.Clear(); z9.Clear();
            z18.Clear(); z36.Clear(); z37.Clear(); z74.Clear();
            z111.Clear(); z222.Clear(); z223.Clear(); t.Clear();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeFromBytes(ReadOnlySpan<byte> b, out Fe56 fe)
    {
        fe.L0 = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(0, 8)) & Mask56;
        fe.L1 = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(7, 8)) & Mask56;
        fe.L2 = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(14, 8)) & Mask56;
        fe.L3 = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(21, 8)) & Mask56;
        fe.L4 = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(28, 8)) & Mask56;
        fe.L5 = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(35, 8)) & Mask56;
        fe.L6 = BinaryPrimitives.ReadUInt64LittleEndian(b.Slice(42, 8)) & Mask56;
        fe.L7 = b[49] | ((ulong)b[50] << 8) | ((ulong)b[51] << 16) | ((ulong)b[52] << 24)
            | ((ulong)b[53] << 32) | ((ulong)b[54] << 40) | ((ulong)b[55] << 48);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeToBytes(in Fe56 fe, Span<byte> bytes56)
    {
        var c = fe;
        FeCanonicalize(ref c);

        WriteLimb56(c.L0, bytes56.Slice(0, 7));
        WriteLimb56(c.L1, bytes56.Slice(7, 7));
        WriteLimb56(c.L2, bytes56.Slice(14, 7));
        WriteLimb56(c.L3, bytes56.Slice(21, 7));
        WriteLimb56(c.L4, bytes56.Slice(28, 7));
        WriteLimb56(c.L5, bytes56.Slice(35, 7));
        WriteLimb56(c.L6, bytes56.Slice(42, 7));
        WriteLimb56(c.L7, bytes56.Slice(49, 7));
        c.Clear();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteLimb56(ulong v, Span<byte> dst)
    {
        dst[0] = (byte)v;
        dst[1] = (byte)(v >> 8);
        dst[2] = (byte)(v >> 16);
        dst[3] = (byte)(v >> 24);
        dst[4] = (byte)(v >> 32);
        dst[5] = (byte)(v >> 40);
        dst[6] = (byte)(v >> 48);
    }
}
