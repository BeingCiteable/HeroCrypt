using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using HeroCrypt.Operations;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Common;

/// <summary>
/// Stack-only, zero-allocation FIPS 186-4 NIST prime curve point validation (P-256, P-384, P-521)
/// and constant-time projective scalar multiplication / ECDH (P-256, P-384).
/// </summary>
/// <remarks>
/// <para>
/// Point validation verifies <c>0 &lt;= x &lt; p</c>, <c>0 &lt;= y &lt; p</c>, <c>(x, y) != (0, 0)</c>,
/// and the short Weierstrass curve equation <c>y^2 === x^3 - 3x + b (mod p)</c>.
/// </para>
/// <para>
/// Constant-time scalar multiplication uses branchless Montgomery field arithmetic, Renes-Costello-Batina
/// (ePrint 2015/1060) complete homogeneous projective formulas for <c>a = -3</c>, and a constant-time
/// Montgomery ladder with <see cref="SecureMemoryOperations.SecureClear(Span{ulong})"/> zeroization of
/// all scalar and intermediate limb buffers.
/// </para>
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

    // R mod p where R = 2^256
    private static readonly ulong[] P256OneM =
    [
        0x0000000000000001UL,
        0xFFFFFFFF00000000UL,
        0xFFFFFFFFFFFFFFFFUL,
        0x00000000FFFFFFFEUL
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

    // Group order n (little-endian limbs)
    private static readonly ulong[] P256Order =
    [
        0xF3B9CAC2FC632551UL,
        0xBCE6FAADA7179E84UL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFF00000000UL
    ];

    // Base generator point G = (Gx, Gy) (little-endian limbs)
    private static readonly ulong[] P256Gx =
    [
        0xF4A13945D898C296UL,
        0x77037D812DEB33A0UL,
        0xF8BCE6E563A440F2UL,
        0x6B17D1F2E12C4247UL
    ];

    private static readonly ulong[] P256Gy =
    [
        0xCBB6406837BF51F5UL,
        0x2BCE33576B315ECEUL,
        0x8EE7EB4A7C0F9E16UL,
        0x4FE342E2FE1A7F9BUL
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

    // R mod p where R = 2^384
    private static readonly ulong[] P384OneM =
    [
        0xFFFFFFFF00000001UL,
        0x00000000FFFFFFFFUL,
        0x0000000000000001UL,
        0x0000000000000000UL,
        0x0000000000000000UL,
        0x0000000000000000UL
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

    // Group order n (little-endian limbs)
    private static readonly ulong[] P384Order =
    [
        0xECEC196ACCC52973UL,
        0x581A0DB248B0A77AUL,
        0xC7634D81F4372DDFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL,
        0xFFFFFFFFFFFFFFFFUL
    ];

    // Base generator point G = (Gx, Gy) (little-endian limbs)
    private static readonly ulong[] P384Gx =
    [
        0x3A545E3872760AB7UL,
        0x5502F25DBF55296CUL,
        0x59F741E082542A38UL,
        0x6E1D3B628BA79B98UL,
        0x8EB1C71EF320AD74UL,
        0xAA87CA22BE8B0537UL
    ];

    private static readonly ulong[] P384Gy =
    [
        0x7A431D7C90EA0E5FUL,
        0x0A60B1CE1D7E819DUL,
        0xE9DA3113B5F0B8C0UL,
        0xF8F41DBD289A147CUL,
        0x5D9E98BF9292DC29UL,
        0x3617DE4A96262C6FUL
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

    /// <summary>
    /// Returns <see langword="true"/> if <paramref name="scalar"/> is a valid big-endian private scalar
    /// satisfying <c>1 &lt;= scalar &lt; n</c> for NIST P-256 or P-384.
    /// </summary>
    public static bool IsValidPrivateScalar(ReadOnlySpan<byte> scalar, int curveSizeBits)
    {
        ReadOnlySpan<ulong> order;
        int n;
        switch (curveSizeBits)
        {
            case 256:
                if (scalar.Length != 32) return false;
                order = P256Order;
                n = 4;
                break;
            case 384:
                if (scalar.Length != 48) return false;
                order = P384Order;
                n = 6;
                break;
            default:
                throw new ArgumentException(
                    $"Unsupported NIST curve size for scalar validation: {curveSizeBits}. Supported sizes are 256 and 384 bits.",
                    nameof(curveSizeBits));
        }

        Span<ulong> limbs = stackalloc ulong[n];
        try
        {
            ReadBigEndianLimbs(scalar, limbs);
            return !IsZero(limbs) && IsLessThan(limbs, order);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(limbs);
        }
    }

    /// <summary>
    /// Computes the uncompressed SEC1 public key (<c>0x04 || X || Y</c>) from a big-endian private scalar
    /// for NIST P-256 or P-384 using constant-time projective scalar multiplication.
    /// </summary>
    public static bool TryDerivePublicKey(
        ReadOnlySpan<byte> privateScalar,
        Span<byte> uncompressedPublicKey,
        int curveSizeBits)
    {
        switch (curveSizeBits)
        {
            case 256:
                if (privateScalar.Length != 32 || uncompressedPublicKey.Length < 65)
                {
                    return false;
                }

                return TryScalarMultiplyBase(
                    privateScalar,
                    P256Gx,
                    P256Gy,
                    P256P,
                    P256Order,
                    P256OneM,
                    P256R2,
                    P256BM,
                    P256N0Inv,
                    uncompressedPublicKey);

            case 384:
                if (privateScalar.Length != 48 || uncompressedPublicKey.Length < 97)
                {
                    return false;
                }

                return TryScalarMultiplyBase(
                    privateScalar,
                    P384Gx,
                    P384Gy,
                    P384P,
                    P384Order,
                    P384OneM,
                    P384R2,
                    P384BM,
                    P384N0Inv,
                    uncompressedPublicKey);

            default:
                throw new ArgumentException(
                    $"Unsupported NIST curve size for public key derivation: {curveSizeBits}. Supported sizes are 256 and 384 bits.",
                    nameof(curveSizeBits));
        }
    }

    /// <summary>
    /// Computes the raw ECDH shared secret (big-endian X coordinate of <c>privateScalar * peerPublicKey</c>)
    /// for NIST P-256 or P-384 using constant-time projective scalar multiplication.
    /// Validates that <paramref name="privateScalar"/> is in <c>[1, n - 1]</c> and that
    /// <paramref name="peerUncompressedPublicKey"/> is a valid affine point on the curve.
    /// </summary>
    public static bool TryComputeSharedSecret(
        ReadOnlySpan<byte> privateScalar,
        ReadOnlySpan<byte> peerUncompressedPublicKey,
        Span<byte> sharedSecret,
        int curveSizeBits)
    {
        switch (curveSizeBits)
        {
            case 256:
                if (privateScalar.Length != 32 || peerUncompressedPublicKey.Length != 65 ||
                    peerUncompressedPublicKey[0] != 0x04 || sharedSecret.Length < 32)
                {
                    return false;
                }

                return TryComputeSharedSecretCore(
                    privateScalar,
                    peerUncompressedPublicKey.Slice(1, 32),
                    peerUncompressedPublicKey.Slice(33, 32),
                    P256P,
                    P256Order,
                    P256OneM,
                    P256R2,
                    P256BM,
                    P256N0Inv,
                    sharedSecret.Slice(0, 32));

            case 384:
                if (privateScalar.Length != 48 || peerUncompressedPublicKey.Length != 97 ||
                    peerUncompressedPublicKey[0] != 0x04 || sharedSecret.Length < 48)
                {
                    return false;
                }

                return TryComputeSharedSecretCore(
                    privateScalar,
                    peerUncompressedPublicKey.Slice(1, 48),
                    peerUncompressedPublicKey.Slice(49, 48),
                    P384P,
                    P384Order,
                    P384OneM,
                    P384R2,
                    P384BM,
                    P384N0Inv,
                    sharedSecret.Slice(0, 48));

            default:
                throw new ArgumentException(
                    $"Unsupported NIST curve size for ECDH: {curveSizeBits}. Supported sizes are 256 and 384 bits.",
                    nameof(curveSizeBits));
        }
    }

    private static bool TryScalarMultiplyBase(
        ReadOnlySpan<byte> scalarBytes,
        ReadOnlySpan<ulong> gx,
        ReadOnlySpan<ulong> gy,
        ReadOnlySpan<ulong> p,
        ReadOnlySpan<ulong> order,
        ReadOnlySpan<ulong> oneM,
        ReadOnlySpan<ulong> r2,
        ReadOnlySpan<ulong> bMont,
        ulong n0Inv,
        Span<byte> uncompressedOut)
    {
        var n = p.Length;
        var coordLen = n * 8;
        Span<ulong> scalar = stackalloc ulong[n];
        Span<ulong> outX = stackalloc ulong[n];
        Span<ulong> outY = stackalloc ulong[n];

        try
        {
            ReadBigEndianLimbs(scalarBytes, scalar);
            if (IsZero(scalar) || !IsLessThan(scalar, order))
            {
                return false;
            }

            if (!TryScalarMultiplyAffine(scalar, gx, gy, p, oneM, r2, bMont, n0Inv, outX, outY))
            {
                return false;
            }

            uncompressedOut[0] = 0x04;
            WriteBigEndianLimbs(outX, uncompressedOut.Slice(1, coordLen));
            WriteBigEndianLimbs(outY, uncompressedOut.Slice(1 + coordLen, coordLen));
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(scalar);
            SecureMemoryOperations.SecureClear(outX);
            SecureMemoryOperations.SecureClear(outY);
        }
    }

    private static bool TryComputeSharedSecretCore(
        ReadOnlySpan<byte> scalarBytes,
        ReadOnlySpan<byte> peerXBytes,
        ReadOnlySpan<byte> peerYBytes,
        ReadOnlySpan<ulong> p,
        ReadOnlySpan<ulong> order,
        ReadOnlySpan<ulong> oneM,
        ReadOnlySpan<ulong> r2,
        ReadOnlySpan<ulong> bMont,
        ulong n0Inv,
        Span<byte> sharedSecretOut)
    {
        if (!IsOnCurveMontgomery(peerXBytes, peerYBytes, p, r2, bMont, n0Inv))
        {
            return false;
        }

        var n = p.Length;
        Span<ulong> scalar = stackalloc ulong[n];
        Span<ulong> px = stackalloc ulong[n];
        Span<ulong> py = stackalloc ulong[n];
        Span<ulong> outX = stackalloc ulong[n];
        Span<ulong> outY = stackalloc ulong[n];

        try
        {
            ReadBigEndianLimbs(scalarBytes, scalar);
            if (IsZero(scalar) || !IsLessThan(scalar, order))
            {
                return false;
            }

            ReadBigEndianLimbs(peerXBytes, px);
            ReadBigEndianLimbs(peerYBytes, py);

            if (!TryScalarMultiplyAffine(scalar, px, py, p, oneM, r2, bMont, n0Inv, outX, outY))
            {
                return false;
            }

            WriteBigEndianLimbs(outX, sharedSecretOut);
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(scalar);
            SecureMemoryOperations.SecureClear(px);
            SecureMemoryOperations.SecureClear(py);
            SecureMemoryOperations.SecureClear(outX);
            SecureMemoryOperations.SecureClear(outY);
        }
    }

    /// <summary>
    /// Constant-time Montgomery ladder scalar multiplication <c>(outX, outY) = scalar * (px, py)</c>
    /// using Renes-Costello-Batina complete projective formulas for <c>a = -3</c>.
    /// </summary>
    private static bool TryScalarMultiplyAffine(
        ReadOnlySpan<ulong> scalar,
        ReadOnlySpan<ulong> px,
        ReadOnlySpan<ulong> py,
        ReadOnlySpan<ulong> p,
        ReadOnlySpan<ulong> oneM,
        ReadOnlySpan<ulong> r2,
        ReadOnlySpan<ulong> bMont,
        ulong n0Inv,
        Span<ulong> outX,
        Span<ulong> outY)
    {
        var n = p.Length;

        // R0 = O = (0 : 1M : 0), R1 = P = (pxM : pyM : 1M)
        Span<ulong> r0X = stackalloc ulong[n];
        Span<ulong> r0Y = stackalloc ulong[n];
        Span<ulong> r0Z = stackalloc ulong[n];
        Span<ulong> r1X = stackalloc ulong[n];
        Span<ulong> r1Y = stackalloc ulong[n];
        Span<ulong> r1Z = stackalloc ulong[n];
        Span<ulong> zInvM = stackalloc ulong[n];
        Span<ulong> one = stackalloc ulong[n];
        Span<ulong> scratch = stackalloc ulong[13 * n];

        try
        {
            r0X.Clear();
            oneM.CopyTo(r0Y);
            r0Z.Clear();

            MontMul(px, r2, p, n0Inv, r1X);
            MontMul(py, r2, p, n0Inv, r1Y);
            oneM.CopyTo(r1Z);

            // Constant-time MSB-to-LSB Montgomery ladder over all 64 * n bits
            for (var limbIdx = n - 1; limbIdx >= 0; limbIdx--)
            {
                var word = scalar[limbIdx];
                for (var bit = 63; bit >= 0; bit--)
                {
                    var mask = 0UL - ((word >> bit) & 1UL);
                    CondSwap(r0X, r1X, mask);
                    CondSwap(r0Y, r1Y, mask);
                    CondSwap(r0Z, r1Z, mask);

                    AddComplete(r0X, r0Y, r0Z, r1X, r1Y, r1Z, r1X, r1Y, r1Z, bMont, p, n0Inv, scratch);
                    DoubleComplete(r0X, r0Y, r0Z, r0X, r0Y, r0Z, bMont, p, n0Inv, scratch);

                    CondSwap(r0X, r1X, mask);
                    CondSwap(r0Y, r1Y, mask);
                    CondSwap(r0Z, r1Z, mask);
                }
            }

            if (IsZero(r0Z))
            {
                return false;
            }

            // Convert projective (X : Y : Z) back to affine (X * Z^-1, Y * Z^-1)
            MontInv(r0Z, p, oneM, n0Inv, zInvM, scratch);

            var xM = scratch.Slice(0, n);
            var yM = scratch.Slice(n, n);
            MontMul(r0X, zInvM, p, n0Inv, xM);
            MontMul(r0Y, zInvM, p, n0Inv, yM);

            one.Clear();
            one[0] = 1UL;
            MontMul(xM, one, p, n0Inv, outX);
            MontMul(yM, one, p, n0Inv, outY);
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(r0X);
            SecureMemoryOperations.SecureClear(r0Y);
            SecureMemoryOperations.SecureClear(r0Z);
            SecureMemoryOperations.SecureClear(r1X);
            SecureMemoryOperations.SecureClear(r1Y);
            SecureMemoryOperations.SecureClear(r1Z);
            SecureMemoryOperations.SecureClear(zInvM);
            SecureMemoryOperations.SecureClear(one);
            SecureMemoryOperations.SecureClear(scratch);
        }
    }

    /// <summary>
    /// Renes-Costello-Batina (ePrint 2015/1060, Algorithm 4) complete homogeneous projective point addition
    /// for prime-order short Weierstrass curves with <c>a = -3</c>.
    /// Safe when output spans alias input spans.
    /// </summary>
    private static void AddComplete(
        ReadOnlySpan<ulong> x1,
        ReadOnlySpan<ulong> y1,
        ReadOnlySpan<ulong> z1,
        ReadOnlySpan<ulong> x2,
        ReadOnlySpan<ulong> y2,
        ReadOnlySpan<ulong> z2,
        Span<ulong> outX,
        Span<ulong> outY,
        Span<ulong> outZ,
        ReadOnlySpan<ulong> bMont,
        ReadOnlySpan<ulong> p,
        ulong n0Inv,
        Span<ulong> scratch)
    {
        var n = p.Length;
        var t0 = scratch.Slice(0 * n, n);
        var t1 = scratch.Slice(1 * n, n);
        var t2 = scratch.Slice(2 * n, n);
        var t3 = scratch.Slice(3 * n, n);
        var t4 = scratch.Slice(4 * n, n);
        var t5 = scratch.Slice(5 * n, n);
        var pVal = scratch.Slice(6 * n, n);
        var qVal = scratch.Slice(7 * n, n);
        var wVal = scratch.Slice(8 * n, n);
        var vVal = scratch.Slice(9 * n, n);
        var x3 = scratch.Slice(10 * n, n);
        var y3 = scratch.Slice(11 * n, n);
        var z3 = scratch.Slice(12 * n, n);

        // A = X1*X2, B = Y1*Y2, C = Z1*Z2
        MontMul(x1, x2, p, n0Inv, t0);
        MontMul(y1, y2, p, n0Inv, t1);
        MontMul(z1, z2, p, n0Inv, t2);

        // D = X1*Y2 + X2*Y1
        ModAdd(x1, y1, p, t3);
        ModAdd(x2, y2, p, t4);
        MontMul(t3, t4, p, n0Inv, t3);
        ModAdd(t0, t1, p, t4);
        ModSub(t3, t4, p, t3);

        // E = Y1*Z2 + Y2*Z1
        ModAdd(y1, z1, p, t4);
        ModAdd(y2, z2, p, t5);
        MontMul(t4, t5, p, n0Inv, t4);
        ModAdd(t1, t2, p, t5);
        ModSub(t4, t5, p, t4);

        // F = X1*Z2 + X2*Z1
        ModAdd(x1, z1, p, t5);
        ModAdd(x2, z2, p, x3);
        MontMul(t5, x3, p, n0Inv, t5);
        ModAdd(t0, t2, p, x3);
        ModSub(t5, x3, p, t5);

        // U = 3*(F - b*C), P = B + U, Q = B - U
        MontMul(bMont, t2, p, n0Inv, x3);
        ModSub(t5, x3, p, x3);
        ModAdd(x3, x3, p, y3);
        ModAdd(x3, y3, p, x3);
        ModAdd(t1, x3, p, pVal);
        ModSub(t1, x3, p, qVal);

        // W = 3*(b*F - 3*C - A)
        MontMul(bMont, t5, p, n0Inv, wVal);
        ModAdd(t2, t2, p, y3);
        ModAdd(y3, t2, p, t2);
        ModSub(wVal, t2, p, wVal);
        ModSub(wVal, t0, p, wVal);
        ModAdd(wVal, wVal, p, y3);
        ModAdd(wVal, y3, p, wVal);

        // V = 3*A - 3*C
        ModAdd(t0, t0, p, y3);
        ModAdd(t0, y3, p, t0);
        ModSub(t0, t2, p, vVal);

        // X3 = D*P - E*W
        MontMul(t3, pVal, p, n0Inv, x3);
        MontMul(t4, wVal, p, n0Inv, y3);
        ModSub(x3, y3, p, outX);

        // Y3 = V*W + Q*P
        MontMul(vVal, wVal, p, n0Inv, y3);
        MontMul(qVal, pVal, p, n0Inv, z3);
        ModAdd(y3, z3, p, outY);

        // Z3 = E*Q + D*V
        MontMul(t4, qVal, p, n0Inv, z3);
        MontMul(t3, vVal, p, n0Inv, x3);
        ModAdd(z3, x3, p, outZ);
    }

    /// <summary>
    /// Renes-Costello-Batina (ePrint 2015/1060, Algorithm 6) complete homogeneous projective point doubling
    /// for prime-order short Weierstrass curves with <c>a = -3</c>.
    /// Safe when output spans alias input spans.
    /// </summary>
    private static void DoubleComplete(
        ReadOnlySpan<ulong> x1,
        ReadOnlySpan<ulong> y1,
        ReadOnlySpan<ulong> z1,
        Span<ulong> outX,
        Span<ulong> outY,
        Span<ulong> outZ,
        ReadOnlySpan<ulong> bMont,
        ReadOnlySpan<ulong> p,
        ulong n0Inv,
        Span<ulong> scratch)
    {
        var n = p.Length;
        var t0 = scratch.Slice(0 * n, n);
        var t1 = scratch.Slice(1 * n, n);
        var t2 = scratch.Slice(2 * n, n);
        var t3 = scratch.Slice(3 * n, n);
        var x3 = scratch.Slice(4 * n, n);
        var y3 = scratch.Slice(5 * n, n);
        var z3 = scratch.Slice(6 * n, n);

        MontMul(x1, x1, p, n0Inv, t0);
        MontMul(y1, y1, p, n0Inv, t1);
        MontMul(z1, z1, p, n0Inv, t2);

        MontMul(x1, y1, p, n0Inv, t3);
        ModAdd(t3, t3, p, t3);

        MontMul(x1, z1, p, n0Inv, z3);
        ModAdd(z3, z3, p, z3);

        MontMul(bMont, t2, p, n0Inv, y3);
        ModSub(y3, z3, p, y3);
        ModAdd(y3, y3, p, x3);
        ModAdd(x3, y3, p, y3);

        ModSub(t1, y3, p, x3);
        ModAdd(t1, y3, p, y3);
        MontMul(x3, y3, p, n0Inv, y3);
        MontMul(x3, t3, p, n0Inv, x3);

        ModAdd(t2, t2, p, t3);
        ModAdd(t2, t3, p, t2);

        MontMul(bMont, z3, p, n0Inv, z3);
        ModSub(z3, t2, p, z3);
        ModSub(z3, t0, p, z3);
        ModAdd(z3, z3, p, t3);
        ModAdd(z3, t3, p, z3);

        ModAdd(t0, t0, p, t3);
        ModAdd(t0, t3, p, t0);
        ModSub(t0, t2, p, t0);
        MontMul(t0, z3, p, n0Inv, t0);
        ModAdd(y3, t0, p, y3);

        MontMul(y1, z1, p, n0Inv, t0);
        ModAdd(t0, t0, p, t0);
        MontMul(t0, z3, p, n0Inv, z3);
        ModSub(x3, z3, p, x3);

        MontMul(t0, t1, p, n0Inv, z3);
        ModAdd(z3, z3, p, z3);
        ModAdd(z3, z3, p, z3);

        x3.CopyTo(outX);
        y3.CopyTo(outY);
        z3.CopyTo(outZ);
    }

    /// <summary>
    /// Computes <c>z^-1 = z^(p - 2) mod p</c> in Montgomery domain using fixed public-exponent square-and-multiply.
    /// </summary>
    private static void MontInv(
        ReadOnlySpan<ulong> zM,
        ReadOnlySpan<ulong> p,
        ReadOnlySpan<ulong> oneM,
        ulong n0Inv,
        Span<ulong> destination,
        Span<ulong> scratch)
    {
        var n = p.Length;
        var acc = scratch.Slice(0, n);
        var tmp = scratch.Slice(n, n);
        oneM.CopyTo(acc);

        for (var limbIdx = n - 1; limbIdx >= 0; limbIdx--)
        {
            var expWord = limbIdx == 0 ? p[0] - 2UL : p[limbIdx];
            for (var bit = 63; bit >= 0; bit--)
            {
                MontMul(acc, acc, p, n0Inv, tmp);
                tmp.CopyTo(acc);

                if (((expWord >> bit) & 1UL) != 0)
                {
                    MontMul(acc, zM, p, n0Inv, tmp);
                    tmp.CopyTo(acc);
                }
            }
        }

        acc.CopyTo(destination);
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

        if (!IsLessThan(x, p) || !IsLessThan(y, p))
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

        if (!IsLessThan(x, p) || !IsLessThan(y, p))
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

    private static void WriteBigEndianLimbs(ReadOnlySpan<ulong> limbs, Span<byte> destination)
    {
        var n = limbs.Length;
        for (var i = 0; i < n; i++)
        {
            var offset = (n - 1 - i) * 8;
            BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(offset, 8), limbs[i]);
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
    /// Constant-time CIOS Montgomery multiplication: computes <c>a * b * R^-1 mod p</c> for <c>n in {4, 6}</c>.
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
        Span<ulong> reduced = stackalloc ulong[n];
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

        // Branchless conditional subtraction of p: subtract iff t[n] != 0 or t[0..n-1] >= p
        var borrow = SubWithBorrow(t.Slice(0, n), p, reduced);
        var topNonZero = (t[n] | unchecked(0UL - t[n])) >> 63;
        var useReducedMask = unchecked(0UL - (topNonZero | (borrow ^ 1UL)));
        for (var i = 0; i < n; i++)
        {
            result[i] = (reduced[i] & useReducedMask) | (t[i] & ~useReducedMask);
        }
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

        if (!IsLessThan(result, P521P))
        {
            Span<ulong> reduced = stackalloc ulong[n];
            _ = SubWithBorrow(result, P521P, reduced);
            reduced.CopyTo(result);
        }
    }

    /// <summary>
    /// Constant-time modular addition: <c>destination = (a + b) mod p</c>.
    /// </summary>
    private static void ModAdd(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b, ReadOnlySpan<ulong> p, Span<ulong> destination)
    {
        var n = p.Length;
        Span<ulong> sum = stackalloc ulong[n];
        Span<ulong> diff = stackalloc ulong[n];

        ulong carry = 0;
        for (var i = 0; i < n; i++)
        {
            var s1 = unchecked(a[i] + b[i]);
            var c1 = s1 < a[i] ? 1UL : 0UL;
            var s2 = unchecked(s1 + carry);
            var c2 = s2 < s1 ? 1UL : 0UL;
            sum[i] = s2;
            carry = c1 + c2;
        }

        var borrow = SubWithBorrow(sum, p, diff);
        var useDiffMask = unchecked(0UL - (carry | (borrow ^ 1UL)));
        for (var i = 0; i < n; i++)
        {
            destination[i] = (diff[i] & useDiffMask) | (sum[i] & ~useDiffMask);
        }
    }

    /// <summary>
    /// Constant-time modular subtraction: <c>destination = (a - b) mod p</c>.
    /// </summary>
    private static void ModSub(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b, ReadOnlySpan<ulong> p, Span<ulong> destination)
    {
        var n = p.Length;
        Span<ulong> diff = stackalloc ulong[n];
        Span<ulong> added = stackalloc ulong[n];

        var borrow = SubWithBorrow(a, b, diff);

        ulong carry = 0;
        for (var i = 0; i < n; i++)
        {
            var s1 = unchecked(diff[i] + p[i]);
            var c1 = s1 < diff[i] ? 1UL : 0UL;
            var s2 = unchecked(s1 + carry);
            var c2 = s2 < s1 ? 1UL : 0UL;
            added[i] = s2;
            carry = c1 + c2;
        }

        var useAddedMask = unchecked(0UL - borrow);
        for (var i = 0; i < n; i++)
        {
            destination[i] = (added[i] & useAddedMask) | (diff[i] & ~useAddedMask);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong SubWithBorrow(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b, Span<ulong> destination)
    {
        ulong borrow = 0;
        for (var i = 0; i < destination.Length; i++)
        {
            var d1 = unchecked(a[i] - b[i]);
            var b1 = a[i] < b[i] ? 1UL : 0UL;
            var d2 = unchecked(d1 - borrow);
            var b2 = d1 < borrow ? 1UL : 0UL;
            destination[i] = d2;
            borrow = b1 + b2;
        }

        return borrow;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsLessThan(ReadOnlySpan<ulong> a, ReadOnlySpan<ulong> b)
    {
        ulong borrow = 0;
        for (var i = 0; i < a.Length; i++)
        {
            var d1 = unchecked(a[i] - b[i]);
            var b1 = a[i] < b[i] ? 1UL : 0UL;
            var d2 = unchecked(d1 - borrow);
            var b2 = d1 < borrow ? 1UL : 0UL;
            _ = d2;
            borrow = b1 + b2;
        }

        return borrow != 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CondSwap(Span<ulong> a, Span<ulong> b, ulong mask)
    {
        for (var i = 0; i < a.Length; i++)
        {
            var diff = (a[i] ^ b[i]) & mask;
            a[i] ^= diff;
            b[i] ^= diff;
        }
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
