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

    private const ulong Mask28 = 0x0FFFFFFFUL;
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
    /// Field element modulo <c>p = 2^448 - 2^224 - 1</c> in 16 x 28-bit radix limbs.
    /// </summary>
    private struct Fe448
    {
        internal ulong V0, V1, V2, V3, V4, V5, V6, V7;
        internal ulong V8, V9, V10, V11, V12, V13, V14, V15;

        internal Fe448(
            ulong v0, ulong v1, ulong v2, ulong v3, ulong v4, ulong v5, ulong v6, ulong v7,
            ulong v8, ulong v9, ulong v10, ulong v11, ulong v12, ulong v13, ulong v14, ulong v15)
        {
            V0 = v0; V1 = v1; V2 = v2; V3 = v3; V4 = v4; V5 = v5; V6 = v6; V7 = v7;
            V8 = v8; V9 = v9; V10 = v10; V11 = v11; V12 = v12; V13 = v13; V14 = v14; V15 = v15;
        }

        internal static Fe448 One => new(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

        internal readonly void CopyTo(Span<ulong> destination)
        {
            destination[0] = V0; destination[1] = V1; destination[2] = V2; destination[3] = V3;
            destination[4] = V4; destination[5] = V5; destination[6] = V6; destination[7] = V7;
            destination[8] = V8; destination[9] = V9; destination[10] = V10; destination[11] = V11;
            destination[12] = V12; destination[13] = V13; destination[14] = V14; destination[15] = V15;
        }

        internal static Fe448 FromSpan(ReadOnlySpan<ulong> limbs) => new(
            limbs[0], limbs[1], limbs[2], limbs[3], limbs[4], limbs[5], limbs[6], limbs[7],
            limbs[8], limbs[9], limbs[10], limbs[11], limbs[12], limbs[13], limbs[14], limbs[15]);

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref V0, 0);
            Volatile.Write(ref V1, 0);
            Volatile.Write(ref V2, 0);
            Volatile.Write(ref V3, 0);
            Volatile.Write(ref V4, 0);
            Volatile.Write(ref V5, 0);
            Volatile.Write(ref V6, 0);
            Volatile.Write(ref V7, 0);
            Volatile.Write(ref V8, 0);
            Volatile.Write(ref V9, 0);
            Volatile.Write(ref V10, 0);
            Volatile.Write(ref V11, 0);
            Volatile.Write(ref V12, 0);
            Volatile.Write(ref V13, 0);
            Volatile.Write(ref V14, 0);
            Volatile.Write(ref V15, 0);
            Thread.MemoryBarrier();
        }
    }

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

        Fe448 x1 = default;
        Fe448 x2 = Fe448.One;
        Fe448 z2 = default;
        Fe448 x3 = default;
        Fe448 z3 = Fe448.One;

        Fe448 a = default;
        Fe448 aa = default;
        Fe448 b = default;
        Fe448 bb = default;
        Fe448 e = default;
        Fe448 c = default;
        Fe448 d = default;
        Fe448 da = default;
        Fe448 cb = default;
        Fe448 t1 = default;
        Fe448 t2 = default;
        Fe448 z2Inv = default;

        try
        {
            FeFromBytes(uCoordinate, out x1);
            FeReduce(ref x1);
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
    private static void FeCswap(ref Fe448 a, ref Fe448 b, int swap)
    {
        var mask = unchecked(0UL - (ulong)(swap & 1));
        ulong t;
        t = mask & (a.V0 ^ b.V0); a.V0 ^= t; b.V0 ^= t;
        t = mask & (a.V1 ^ b.V1); a.V1 ^= t; b.V1 ^= t;
        t = mask & (a.V2 ^ b.V2); a.V2 ^= t; b.V2 ^= t;
        t = mask & (a.V3 ^ b.V3); a.V3 ^= t; b.V3 ^= t;
        t = mask & (a.V4 ^ b.V4); a.V4 ^= t; b.V4 ^= t;
        t = mask & (a.V5 ^ b.V5); a.V5 ^= t; b.V5 ^= t;
        t = mask & (a.V6 ^ b.V6); a.V6 ^= t; b.V6 ^= t;
        t = mask & (a.V7 ^ b.V7); a.V7 ^= t; b.V7 ^= t;
        t = mask & (a.V8 ^ b.V8); a.V8 ^= t; b.V8 ^= t;
        t = mask & (a.V9 ^ b.V9); a.V9 ^= t; b.V9 ^= t;
        t = mask & (a.V10 ^ b.V10); a.V10 ^= t; b.V10 ^= t;
        t = mask & (a.V11 ^ b.V11); a.V11 ^= t; b.V11 ^= t;
        t = mask & (a.V12 ^ b.V12); a.V12 ^= t; b.V12 ^= t;
        t = mask & (a.V13 ^ b.V13); a.V13 ^= t; b.V13 ^= t;
        t = mask & (a.V14 ^ b.V14); a.V14 ^= t; b.V14 ^= t;
        t = mask & (a.V15 ^ b.V15); a.V15 ^= t; b.V15 ^= t;
    }

    private static void FeAdd(out Fe448 r, in Fe448 a, in Fe448 b)
    {
        r = new Fe448(
            a.V0 + b.V0, a.V1 + b.V1, a.V2 + b.V2, a.V3 + b.V3,
            a.V4 + b.V4, a.V5 + b.V5, a.V6 + b.V6, a.V7 + b.V7,
            a.V8 + b.V8, a.V9 + b.V9, a.V10 + b.V10, a.V11 + b.V11,
            a.V12 + b.V12, a.V13 + b.V13, a.V14 + b.V14, a.V15 + b.V15);
        FeReduce(ref r);
    }

    private static void FeSub(out Fe448 r, in Fe448 a, in Fe448 b)
    {
        // Add 2*p so every limb stays non-negative without branching.
        const ulong twoP = 0x1FFFFFFEUL;
        const ulong twoP8 = 0x1FFFFFFCUL;
        r = new Fe448(
            a.V0 + twoP - b.V0, a.V1 + twoP - b.V1, a.V2 + twoP - b.V2, a.V3 + twoP - b.V3,
            a.V4 + twoP - b.V4, a.V5 + twoP - b.V5, a.V6 + twoP - b.V6, a.V7 + twoP - b.V7,
            a.V8 + twoP8 - b.V8, a.V9 + twoP - b.V9, a.V10 + twoP - b.V10, a.V11 + twoP - b.V11,
            a.V12 + twoP - b.V12, a.V13 + twoP - b.V13, a.V14 + twoP - b.V14, a.V15 + twoP - b.V15);
        FeReduce(ref r);
    }

    private static void FeMulA24(out Fe448 r, in Fe448 a)
    {
        r = new Fe448(
            a.V0 * A24, a.V1 * A24, a.V2 * A24, a.V3 * A24,
            a.V4 * A24, a.V5 * A24, a.V6 * A24, a.V7 * A24,
            a.V8 * A24, a.V9 * A24, a.V10 * A24, a.V11 * A24,
            a.V12 * A24, a.V13 * A24, a.V14 * A24, a.V15 * A24);
        FeReduce(ref r);
    }

    private static void FeMul(out Fe448 r, in Fe448 a, in Fe448 b)
    {
        Span<ulong> sa = stackalloc ulong[16];
        Span<ulong> sb = stackalloc ulong[16];
        Span<ulong> sumA = stackalloc ulong[8];
        Span<ulong> sumB = stackalloc ulong[8];
        Span<ulong> c0 = stackalloc ulong[15];
        Span<ulong> c1 = stackalloc ulong[15];
        Span<ulong> c2 = stackalloc ulong[15];
        Span<ulong> res = stackalloc ulong[16];

        try
        {
            a.CopyTo(sa);
            b.CopyTo(sb);

            for (var i = 0; i < 8; i++)
            {
                sumA[i] = sa[i] + sa[i + 8];
                sumB[i] = sb[i] + sb[i + 8];
            }

            // Karatsuba over 224-bit halves: phi = 2^224, phi^2 = phi + 1 (mod p)
            for (var i = 0; i < 8; i++)
            {
                var a0 = sa[i];
                var a1 = sa[i + 8];
                var aS = sumA[i];
                for (var j = 0; j < 8; j++)
                {
                    c0[i + j] += a0 * sb[j];
                    c1[i + j] += a1 * sb[j + 8];
                    c2[i + j] += aS * sumB[j];
                }
            }

            for (var i = 0; i < 7; i++)
            {
                var hLo = c2[i] - c0[i];
                var hHi = c2[i + 8] - c0[i + 8];
                res[i] = c0[i] + c1[i] + hHi;
                res[i + 8] = c0[i + 8] + c1[i + 8] + hLo + hHi;
            }

            res[7] = c0[7] + c1[7];
            res[15] = c2[7] - c0[7];

            r = Fe448.FromSpan(res);
            FeReduce(ref r);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(sa);
            SecureMemoryOperations.SecureClear(sb);
            SecureMemoryOperations.SecureClear(sumA);
            SecureMemoryOperations.SecureClear(sumB);
            SecureMemoryOperations.SecureClear(c0);
            SecureMemoryOperations.SecureClear(c1);
            SecureMemoryOperations.SecureClear(c2);
            SecureMemoryOperations.SecureClear(res);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void FeSqr(out Fe448 r, in Fe448 a) => FeMul(out r, in a, in a);

    private static void FeSqrN(ref Fe448 a, int count)
    {
        for (var i = 0; i < count; i++)
        {
            FeSqr(out a, in a);
        }
    }

    private static void FeReduce(ref Fe448 a)
    {
        for (var pass = 0; pass < 3; pass++)
        {
            ulong c;
            c = a.V0 >> 28; a.V0 &= Mask28; a.V1 += c;
            c = a.V1 >> 28; a.V1 &= Mask28; a.V2 += c;
            c = a.V2 >> 28; a.V2 &= Mask28; a.V3 += c;
            c = a.V3 >> 28; a.V3 &= Mask28; a.V4 += c;
            c = a.V4 >> 28; a.V4 &= Mask28; a.V5 += c;
            c = a.V5 >> 28; a.V5 &= Mask28; a.V6 += c;
            c = a.V6 >> 28; a.V6 &= Mask28; a.V7 += c;
            c = a.V7 >> 28; a.V7 &= Mask28; a.V8 += c;
            c = a.V8 >> 28; a.V8 &= Mask28; a.V9 += c;
            c = a.V9 >> 28; a.V9 &= Mask28; a.V10 += c;
            c = a.V10 >> 28; a.V10 &= Mask28; a.V11 += c;
            c = a.V11 >> 28; a.V11 &= Mask28; a.V12 += c;
            c = a.V12 >> 28; a.V12 &= Mask28; a.V13 += c;
            c = a.V13 >> 28; a.V13 &= Mask28; a.V14 += c;
            c = a.V14 >> 28; a.V14 &= Mask28; a.V15 += c;
            c = a.V15 >> 28; a.V15 &= Mask28; a.V0 += c; a.V8 += c;
        }
    }

    private static void FeCanonicalize(ref Fe448 a)
    {
        FeReduce(ref a);

        Span<ulong> limbs = stackalloc ulong[16];
        Span<ulong> sub = stackalloc ulong[16];
        try
        {
            a.CopyTo(limbs);

            long borrow = 0;
            for (var i = 0; i < 16; i++)
            {
                var pi = i == 8 ? 0x0FFFFFFEUL : 0x0FFFFFFFUL;
                var diff = (long)limbs[i] - (long)pi - borrow;
                sub[i] = (ulong)diff & Mask28;
                borrow = (diff >> 63) & 1;
            }

            var mask = unchecked((ulong)(borrow - 1));
            for (var i = 0; i < 16; i++)
            {
                limbs[i] ^= mask & (limbs[i] ^ sub[i]);
            }

            a = Fe448.FromSpan(limbs);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(limbs);
            SecureMemoryOperations.SecureClear(sub);
        }
    }

    /// <summary>
    /// Computes <c>z^(p - 2) = z^(-1) mod p</c> via <c>(z^((p - 3) / 4))^4 * z</c>.
    /// </summary>
    private static void FeInvert(out Fe448 result, in Fe448 z)
    {
        Fe448 z2 = default;
        Fe448 z3 = default;
        Fe448 z6 = default;
        Fe448 z9 = default;
        Fe448 z18 = default;
        Fe448 z36 = default;
        Fe448 z37 = default;
        Fe448 z74 = default;
        Fe448 z111 = default;
        Fe448 z222 = default;
        Fe448 z223 = default;
        Fe448 t = default;

        try
        {
            FeSqr(out t, in z);
            FeMul(out z2, in t, in z);       // 2^2 - 1

            FeSqr(out t, in z2);
            FeMul(out z3, in t, in z);       // 2^3 - 1

            t = z3;
            FeSqrN(ref t, 3);
            FeMul(out z6, in t, in z3);      // 2^6 - 1

            t = z6;
            FeSqrN(ref t, 3);
            FeMul(out z9, in t, in z3);      // 2^9 - 1

            t = z9;
            FeSqrN(ref t, 9);
            FeMul(out z18, in t, in z9);     // 2^18 - 1

            t = z18;
            FeSqrN(ref t, 18);
            FeMul(out z36, in t, in z18);    // 2^36 - 1

            FeSqr(out t, in z36);
            FeMul(out z37, in t, in z);      // 2^37 - 1

            t = z37;
            FeSqrN(ref t, 37);
            FeMul(out z74, in t, in z37);    // 2^74 - 1

            t = z74;
            FeSqrN(ref t, 37);
            FeMul(out z111, in t, in z37);   // 2^111 - 1

            t = z111;
            FeSqrN(ref t, 111);
            FeMul(out z222, in t, in z111);  // 2^222 - 1

            FeSqr(out t, in z222);
            FeMul(out z223, in t, in z);     // 2^223 - 1

            t = z223;
            FeSqrN(ref t, 223);
            FeMul(out t, in t, in z222);     // (p - 3) / 4

            FeSqr(out t, in t);
            FeSqr(out t, in t);
            FeMul(out result, in t, in z);   // p - 2
        }
        finally
        {
            z2.Clear(); z3.Clear(); z6.Clear(); z9.Clear();
            z18.Clear(); z36.Clear(); z37.Clear(); z74.Clear();
            z111.Clear(); z222.Clear(); z223.Clear(); t.Clear();
        }
    }

    private static void FeFromBytes(ReadOnlySpan<byte> bytes56, out Fe448 fe)
    {
        Span<ulong> limbs = stackalloc ulong[16];
        try
        {
            for (var i = 0; i < 8; i++)
            {
                var off = i * 7;
                ulong b0 = bytes56[off];
                ulong b1 = bytes56[off + 1];
                ulong b2 = bytes56[off + 2];
                ulong b3 = bytes56[off + 3];
                ulong b4 = bytes56[off + 4];
                ulong b5 = bytes56[off + 5];
                ulong b6 = bytes56[off + 6];

                limbs[2 * i] = b0 | (b1 << 8) | (b2 << 16) | ((b3 & 0x0FUL) << 24);
                limbs[(2 * i) + 1] = (b3 >> 4) | (b4 << 4) | (b5 << 12) | (b6 << 20);
            }

            fe = Fe448.FromSpan(limbs);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(limbs);
        }
    }

    private static void FeToBytes(in Fe448 fe, Span<byte> bytes56)
    {
        Fe448 canonical = fe;
        Span<ulong> limbs = stackalloc ulong[16];
        try
        {
            FeCanonicalize(ref canonical);
            canonical.CopyTo(limbs);

            for (var i = 0; i < 8; i++)
            {
                var lo = limbs[2 * i];
                var hi = limbs[(2 * i) + 1];
                var off = i * 7;

                bytes56[off] = (byte)lo;
                bytes56[off + 1] = (byte)(lo >> 8);
                bytes56[off + 2] = (byte)(lo >> 16);
                bytes56[off + 3] = (byte)((lo >> 24) | ((hi & 0x0FUL) << 4));
                bytes56[off + 4] = (byte)(hi >> 4);
                bytes56[off + 5] = (byte)(hi >> 12);
                bytes56[off + 6] = (byte)(hi >> 20);
            }
        }
        finally
        {
            canonical.Clear();
            SecureMemoryOperations.SecureClear(limbs);
        }
    }
}
