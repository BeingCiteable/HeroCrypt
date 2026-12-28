using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using HeroCrypt.Operations;

namespace HeroCrypt.Primitives.Common;

/// <summary>
/// Stack-only, zero-allocation FIPS 186-4 NIST prime curve point validation for P-256, P-384, and P-521.
/// </summary>
/// <remarks>
/// Verifies <c>0 &lt;= x &lt; p</c>, <c>0 &lt;= y &lt; p</c>, <c>(x, y) != (0, 0)</c>, and the short Weierstrass
/// curve equation <c>y^2 === x^3 - 3x + b (mod p)</c> using fixed-width <see cref="ulong"/> limbs on the stack
/// without <c>BigInteger</c> or heap allocations.
/// </remarks>
internal static class NistCurveMath
{
    // P-256 (secp256r1 / prime256v1): 4 x 64-bit little-endian limbs
    // p = 2^256 - 2^224 + 2^192 + 2^96 - 1
    // -p[0]^-1 mod 2^64 = 1
    private const ulong P256N0Inv = 1UL;

    private static readonly ulong[] P256P =
    [
        0xFFFFFFFFFFFFFFFFUL,
        0x00000000FFFFFFFFUL,
        0x0000000000000000UL,
        0xFFFFFFFF00000001UL
    ];

    // R^2 mod p where R = 2^256
    private static readonly ulong[] P256R2 =
    [
        0x0000000000000003UL,
        0xFFFFFFFBFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFEUL,
        0x00000004FFFFFFFDUL
    ];

    // b * R mod p
    private static readonly ulong[] P256BM =
    [
        0xD89CDF6229C4BDDFUL,
        0xACF005CD78843090UL,
        0xE5A220ABF7212ED6UL,
        0xDC30061D04874834UL
    ];

    // P-384 (secp384r1): 6 x 64-bit little-endian limbs
    // p = 2^384 - 2^128 - 2^96 + 2^32 - 1
    // -p[0]^-1 mod 2^64 = 0x0000000100000001
    private const ulong P384N0Inv = 0x0000000100000001UL;

    private static readonly ulong[] P384P =
    [
        0x00000000FFFFFFFFUL,
        0xFFFFFFFF00000000UL,
        0xFFFFFFFFFFFFFFFEUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL
    ];

    // R^2 mod p where R = 2^384
    private static readonly ulong[] P384R2 =
    [
        0xFFFFFFFE00000001UL,
        0x0000000200000000UL,
        0xFFFFFFFE00000000UL,
        0x0000000200000000UL,
        0x0000000000000001UL,
        0x0000000000000000UL
    ];

    // b * R mod p
    private static readonly ulong[] P384BM =
    [
        0x081188719D412DCCUL,
        0xF729ADD87A4C32ECUL,
        0x77F2209B1920022EUL,
        0xE3374BEE94938AE2UL,
        0xB62B21F41F022094UL,
        0xCD08114B604FBFF9UL
    ];

    // P-521 (secp521r1): 9 x 64-bit little-endian limbs, Mersenne prime p = 2^521 - 1
    private static readonly ulong[] P521P =
    [
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0x00000000000001FFUL
    ];

    private static readonly ulong[] P521B =
    [
        0xEF451FD46B503F00UL,
        0x3573DF883D2C34F1UL,
        0x1652C0BD3BB1BF07UL,
        0x56193951EC7E937BUL,
        0xB8B489918EF109E1UL,
        0xA2DA725B99B315F3UL,
        0x929A21A0B68540EEUL,
        0x953EB9618E1C9A1FUL,
        0x0000000000000051UL
    ];

    /// <summary>
    /// Returns <see langword="true"/> if <paramref name="x"/> and <paramref name="y"/> form a valid
    /// affine point on the specified NIST prime curve; otherwise <see langword="false"/>.
    /// </summary>
    public static bool IsPointOnCurve(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, int curveSizeBits)
    {
        return curveSizeBits switch
        {
            256 => x.Length == 32 && y.Length == 32 && IsOnCurveMontgomery(x, y, P256P, P256R2, P256BM, P256N0Inv),
            384 => x.Length == 48 && y.Length == 48 && IsOnCurveMontgomery(x, y, P384P, P384R2, P384BM, P384N0Inv),
            521 => x.Length == 66 && y.Length == 66 && IsOnCurveP521(x, y),
            _ => throw new ArgumentException(
                $"Unsupported NIST curve size: {curveSizeBits}. Supported sizes are 256, 384, and 521 bits.",
                nameof(curveSizeBits))
        };
    }

    /// <summary>
    /// Validates that <paramref name="x"/> and <paramref name="y"/> form a valid affine point on the specified
    /// NIST prime curve, throwing <see cref="KeyFormatException"/> with
    /// <see cref="KeyValidationFailureReason.NonCanonicalPoint"/> if validation fails.
    /// </summary>
    public static void ValidatePointOnCurve(ReadOnlySpan<byte> x, ReadOnlySpan<byte> y, int curveSizeBits)
    {
        if (!IsPointOnCurve(x, y, curveSizeBits))
        {
            throw new KeyFormatException(
                KeyValidationFailureReason.NonCanonicalPoint,
                $"ECDSA public key point is not a valid affine point on NIST curve P-{curveSizeBits}.");
        }
    }

    private static bool IsOnCurveMontgomery(
        ReadOnlySpan<byte> xBytes,
        ReadOnlySpan<byte> yBytes,
        ReadOnlySpan<ulong> p,
        ReadOnlySpan<ulong> r2,
        ReadOnlySpan<ulong> bMont,
        ulong n0Inv)
    {
        var n = p.Length; // 4 for P-256, 6 for P-384
        Span<ulong> x = stackalloc ulong[n];
        Span<ulong> y = stackalloc ulong[n];

        ReadBigEndianLimbs(xBytes, x);
        ReadBigEndianLimbs(yBytes, y);

        if (Compare(x, p) >= 0 || Compare(y, p) >= 0)
        {
            return false;
        }

        if (IsZero(x) && IsZero(y))
        {
            return false;
        }

        // Convert x, y into Montgomery domain: xM = x * R mod p, yM = y * R mod p
        Span<ulong> xM = stackalloc ulong[n];
        Span<ulong> yM = stackalloc ulong[n];
        Span<ulong> lhs = stackalloc ulong[n];
        Span<ulong> x2M = stackalloc ulong[n];
        Span<ulong> x3M = stackalloc ulong[n];
        Span<ulong> twoXM = stackalloc ulong[n];
        Span<ulong> threeXM = stackalloc ulong[n];
        Span<ulong> rhs = stackalloc ulong[n];

        MontMul(x, r2, p, n0Inv, xM);
        MontMul(y, r2, p, n0Inv, yM);

        // lhs = (y^2) * R mod p
        MontMul(yM, yM, p, n0Inv, lhs);

        // x3M = (x^3) * R mod p
        MontMul(xM, xM, p, n0Inv, x2M);
        MontMul(x2M, xM, p, n0Inv, x3M);

        // 3 * xM mod p
        ModAdd(xM, xM, p, twoXM);
        ModAdd(twoXM, xM, p, threeXM);

        // rhs = (x^3 - 3x + b) * R mod p
        ModSub(x3M, threeXM, p, rhs);
        ModAdd(rhs, bMont, p, rhs);

        return EqualsLimbs(lhs, rhs);
    }

    private static bool IsOnCurveP521(ReadOnlySpan<byte> xBytes, ReadOnlySpan<byte> yBytes)
    {
        const int n = 9;
        ReadOnlySpan<ulong> p = P521P;
        ReadOnlySpan<ulong> b = P521B;

        Span<ulong> x = stackalloc ulong[n];
        Span<ulong> y = stackalloc ulong[n];

        ReadBigEndianLimbsP521(xBytes, x);
        ReadBigEndianLimbsP521(yBytes, y);

        if (Compare(x, p) >= 0 || Compare(y, p) >= 0)
        {
            return false;
        }

        if (IsZero(x) && IsZero(y))
        {
            return false;
        }

        Span<ulong> lhs = stackalloc ulong[n];
        Span<ulong> x2 = stackalloc ulong[n];
        Span<ulong> x3 = stackalloc ulong[n];
        Span<ulong> twoX = stackalloc ulong[n];
        Span<ulong> threeX = stackalloc ulong[n];
        Span<ulong> rhs = stackalloc ulong[n];

        MulModP521(y, y, lhs);
        MulModP521(x, x, x2);
        MulModP521(x2, x, x3);

        ModAdd(x, x, p, twoX);
        ModAdd(twoX, x, p, threeX);

        ModSub(x3, threeX, p, rhs);
        ModAdd(rhs, b, p, rhs);

        return EqualsLimbs(lhs, rhs);
    }

    private static void ReadBigEndianLimbs(ReadOnlySpan<byte> bigEndian, Span<ulong> destination)
    {
        var n = destination.Length;
        for (var i = 0; i < n; i++)
        {
            var offset = (n - 1 - i) * 8;
            destination[i] = BinaryPrimitives.ReadUInt64BigEndian(bigEndian.Slice(offset, 8));
        }
    }

    private static void ReadBigEndianLimbsP521(ReadOnlySpan<byte> bigEndian66, Span<ulong> destination9)
    {
        destination9[8] = BinaryPrimitives.ReadUInt16BigEndian(bigEndian66.Slice(0, 2));
        for (var i = 0; i < 8; i++)
        {
            var offset = 2 + ((7 - i) * 8);
            destination9[i] = BinaryPrimitives.ReadUInt64BigEndian(bigEndian66.Slice(offset, 8));
        }
    }

    /// <summary>
    /// CIOS Montgomery multiplication: computes <c>a * b * R^-1 mod p</c> for <c>n in {4, 6}</c>.
    /// </summary>
    private static void MontMul(
        ReadOnlySpan<ulong> a,
        ReadOnlySpan<ulong> b,
        ReadOnlySpan<ulong> p,
        ulong n0Inv,
        Span<ulong> result)
    {
        var n = p.Length;
        Span<ulong> t = stackalloc ulong[n + 2];
        t.Clear();

        for (var i = 0; i < n; i++)
        {
            var ai = a[i];
            ulong c = 0;
            for (var j = 0; j < n; j++)
            {
                var pLo = Mul64(ai, b[j], out var pHi);
                var s1 = unchecked(t[j] + pLo);
                var c1 = s1 < t[j] ? 1UL : 0UL;
                var s2 = unchecked(s1 + c);
                var c2 = s2 < s1 ? 1UL : 0UL;
                t[j] = s2;
                c = pHi + c1 + c2;
            }

            var sN = unchecked(t[n] + c);
            var cN = sN < t[n] ? 1UL : 0UL;
            t[n] = sN;
            t[n + 1] = cN;

            var m = unchecked(t[0] * n0Inv);
            var mLo0 = Mul64(m, p[0], out var mHi0);
            var mS0 = unchecked(t[0] + mLo0);
            var carry = mHi0 + (mS0 < t[0] ? 1UL : 0UL);

            for (var j = 1; j < n; j++)
            {
                var pLo = Mul64(m, p[j], out var pHi);
                var s1 = unchecked(t[j] + pLo);
                var c1 = s1 < t[j] ? 1UL : 0UL;
                var s2 = unchecked(s1 + carry);
                var c2 = s2 < s1 ? 1UL : 0UL;
                t[j - 1] = s2;
                carry = pHi + c1 + c2;
            }

            var sEnd = unchecked(t[n] + carry);
            var cEnd = sEnd < t[n] ? 1UL : 0UL;
            t[n - 1] = sEnd;
            t[n] = unchecked(t[n + 1] + cEnd);
            t[n + 1] = 0;
        }

        if (t[n] != 0 || Compare(t.Slice(0, n), p) >= 0)
        {
            SubInPlace(t.Slice(0, n), p);
        }

        t.Slice(0, n).CopyTo(result);
    }

    /// <summary>
    /// Computes <c>(a * b) mod (2^521 - 1)</c> using direct Mersenne prime reduction.
    /// </summary>
    private static void MulModP521(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b, Span<ulong> result)
    {
        const int n = 9;
        Span<ulong> prod = stackalloc ulong[18];
        prod.Clear();

        for (var i = 0; i < n; i++)
        {
            var ai = a[i];
            ulong carry = 0;
            for (var j = 0; j < n; j++)
            {
                var pLo = Mul64(ai, b[j], out var pHi);
                var s1 = unchecked(prod[i + j] + pLo);
                var c1 = s1 < prod[i + j] ? 1UL : 0UL;
                var s2 = unchecked(s1 + carry);
                var c2 = s2 < s1 ? 1UL : 0UL;
                prod[i + j] = s2;
                carry = pHi + c1 + c2;
            }

            prod[i + n] = carry;
        }

        // Split prod = lo + hi * 2^521 where 521 = 8 * 64 + 9
        // Since a, b < 2^521 - 1, prod < 2^1042 so prod[17] == 0 and prod[16] <= 0x3FFFF.
        ulong addCarry = 0;
        for (var k = 0; k < 8; k++)
        {
            var lo = prod[k];
            var hi = (prod[k + 8] >> 9) | (prod[k + 9] << 55);
            var s1 = unchecked(lo + hi);
            var c1 = s1 < lo ? 1UL : 0UL;
            var s2 = unchecked(s1 + addCarry);
            var c2 = s2 < s1 ? 1UL : 0UL;
            result[k] = s2;
            addCarry = c1 + c2;
        }

        var lo8 = prod[8] & 0x1FFUL;
        var hi8 = prod[16] >> 9;
        var top = lo8 + hi8 + addCarry;

        // Fold any overflow above bit 521 back into bit 0 (2^521 === 1 mod p)
        var foldCarry = top >> 9;
        result[8] = top & 0x1FFUL;

        if (foldCarry != 0)
        {
            for (var k = 0; k < n && foldCarry != 0; k++)
            {
                var s = unchecked(result[k] + foldCarry);
                foldCarry = s < result[k] ? 1UL : 0UL;
                result[k] = s;
            }
        }

        if (Compare(result, P521P) >= 0)
        {
            SubInPlace(result, P521P);
        }
    }

    private static void ModAdd(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b, ReadOnlySpan<ulong> p, Span<ulong> destination)
    {
        var n = p.Length;
        ulong carry = 0;
        for (var i = 0; i < n; i++)
        {
            var s1 = unchecked(a[i] + b[i]);
            var c1 = s1 < a[i] ? 1UL : 0UL;
            var s2 = unchecked(s1 + carry);
            var c2 = s2 < s1 ? 1UL : 0UL;
            destination[i] = s2;
            carry = c1 + c2;
        }

        if (carry != 0 || Compare(destination, p) >= 0)
        {
            SubInPlace(destination, p);
        }
    }

    private static void ModSub(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b, ReadOnlySpan<ulong> p, Span<ulong> destination)
    {
        var n = p.Length;
        ulong borrow = 0;
        for (var i = 0; i < n; i++)
        {
            var d1 = unchecked(a[i] - b[i]);
            var b1 = a[i] < b[i] ? 1UL : 0UL;
            var d2 = unchecked(d1 - borrow);
            var b2 = d1 < borrow ? 1UL : 0UL;
            destination[i] = d2;
            borrow = b1 + b2;
        }

        if (borrow != 0)
        {
            ulong carry = 0;
            for (var i = 0; i < n; i++)
            {
                var s1 = unchecked(destination[i] + p[i]);
                var c1 = s1 < destination[i] ? 1UL : 0UL;
                var s2 = unchecked(s1 + carry);
                var c2 = s2 < s1 ? 1UL : 0UL;
                destination[i] = s2;
                carry = c1 + c2;
            }
        }
    }

    private static void SubInPlace(Span<ulong> a, ReadOnlySpan<ulong> b)
    {
        ulong borrow = 0;
        for (var i = 0; i < a.Length; i++)
        {
            var d1 = unchecked(a[i] - b[i]);
            var b1 = a[i] < b[i] ? 1UL : 0UL;
            var d2 = unchecked(d1 - borrow);
            var b2 = d1 < borrow ? 1UL : 0UL;
            a[i] = d2;
            borrow = b1 + b2;
        }
    }

    private static int Compare(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b)
    {
        for (var i = a.Length - 1; i >= 0; i--)
        {
            if (a[i] != b[i])
            {
                return a[i] > b[i] ? 1 : -1;
            }
        }

        return 0;
    }

    private static bool IsZero(ReadOnlySpan<ulong> limbs)
    {
        ulong acc = 0;
        for (var i = 0; i < limbs.Length; i++)
        {
            acc |= limbs[i];
        }

        return acc == 0;
    }

    private static bool EqualsLimbs(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b)
    {
        ulong diff = 0;
        for (var i = 0; i < a.Length; i++)
        {
            diff |= a[i] ^ b[i];
        }

        return diff == 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Mul64(ulong a, ulong b, out ulong hi)
    {
#if NET8_0_OR_GREATER
        hi = Math.BigMul(a, b, out var lo);
        return lo;
#else
        var aLo = (uint)a;
        var aHi = a >> 32;
        var bLo = (uint)b;
        var bHi = b >> 32;

        var p0 = (ulong)aLo * bLo;
        var p1 = aLo * bHi;
        var p2 = aHi * bLo;
        var p3 = aHi * bHi;

        var mid = (p0 >> 32) + (uint)p1 + (uint)p2;
        hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
        return (mid << 32) | (uint)p0;
#endif
    }
}
