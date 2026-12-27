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

    // Radix-2^25.5 constants
    private const long P25 = 33554431;  // 2^25 - 1
    private const long P26 = 67108863;  // 2^26 - 1

    /// <summary>
    /// Initializes a new instance of the Curve25519Core class
    /// </summary>
    /// <param name="policy">Security policy options. If null, default policy will be used.</param>
    public Curve25519Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Field element using radix-2^25.5 representation (10 limbs, alternating 26 and 25 bits).
    /// </summary>
    private struct Long10
    {
        internal long N0, N1, N2, N3, N4, N5, N6, N7, N8, N9;

        /// <summary>
        /// Clears all limb values to zero using volatile writes.
        /// </summary>
        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref N0, 0);
            Volatile.Write(ref N1, 0);
            Volatile.Write(ref N2, 0);
            Volatile.Write(ref N3, 0);
            Volatile.Write(ref N4, 0);
            Volatile.Write(ref N5, 0);
            Volatile.Write(ref N6, 0);
            Volatile.Write(ref N7, 0);
            Volatile.Write(ref N8, 0);
            Volatile.Write(ref N9, 0);
            Thread.MemoryBarrier();
        }
    }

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

        Long10 dx = default;
        Long10 t1 = default;
        Long10 t2 = default;
        Long10 t3 = default;
        Long10 t4 = default;
        Long10 x0 = default;
        Long10 x1 = default;
        Long10 z0 = default;
        Long10 z1 = default;

        try
        {
            // Unpack the base point
            Unpack(out dx, point);

            // 0G = point-at-infinity
            x0.N0 = 1;
            // z0 is already zero

            // 1G = G
            x1 = dx;
            z1.N0 = 1;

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
    private static void CSwap(ref Long10 a, ref Long10 b, int swap)
    {
        long mask = -swap;
        long t;
        t = mask & (a.N0 ^ b.N0); a.N0 ^= t; b.N0 ^= t;
        t = mask & (a.N1 ^ b.N1); a.N1 ^= t; b.N1 ^= t;
        t = mask & (a.N2 ^ b.N2); a.N2 ^= t; b.N2 ^= t;
        t = mask & (a.N3 ^ b.N3); a.N3 ^= t; b.N3 ^= t;
        t = mask & (a.N4 ^ b.N4); a.N4 ^= t; b.N4 ^= t;
        t = mask & (a.N5 ^ b.N5); a.N5 ^= t; b.N5 ^= t;
        t = mask & (a.N6 ^ b.N6); a.N6 ^= t; b.N6 ^= t;
        t = mask & (a.N7 ^ b.N7); a.N7 ^= t; b.N7 ^= t;
        t = mask & (a.N8 ^ b.N8); a.N8 ^= t; b.N8 ^= t;
        t = mask & (a.N9 ^ b.N9); a.N9 ^= t; b.N9 ^= t;
    }

    /// <summary>
    /// Prepare for Montgomery operations: t1 = a+b, t2 = a-b
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void MontPrep(ref Long10 t1, ref Long10 t2, in Long10 ax, in Long10 az)
    {
        Add(ref t1, in ax, in az);
        Sub(ref t2, in ax, in az);
    }

    /// <summary>
    /// Montgomery point addition: A = P + Q
    /// where X(A) = ax/az, X(P) = (t1+t2)/(t1-t2), X(Q) = (t3+t4)/(t3-t4), X(P-Q) = dx
    /// Clobbers t1 and t2, preserves t3 and t4
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void MontAdd(ref Long10 t1, ref Long10 t2, in Long10 t3, in Long10 t4, ref Long10 ax, ref Long10 az, in Long10 dx)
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
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void MontDbl(ref Long10 t1, ref Long10 t2, in Long10 t3, in Long10 t4, ref Long10 bx, ref Long10 bz)
    {
        Square(ref t1, in t3);
        Square(ref t2, in t4);
        Multiply(ref bx, in t1, in t2);
        Sub(ref t2, in t1, in t2);
        MultiplySmall(ref bz, in t2, 121665);
        Add(ref t1, in t1, in bz);
        Multiply(ref bz, in t1, in t2);
    }

    /// <summary>
    /// Unpacks 32 bytes (little-endian) into Long10 radix-2^25.5 representation
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Unpack(out Long10 x, ReadOnlySpan<byte> m)
    {
        x = default;
        x.N0 = (m[0] & 0xFF) | ((m[1] & 0xFF) << 8) | ((m[2] & 0xFF) << 16) | ((m[3] & 0xFF & 3) << 24);
        x.N1 = ((m[3] & 0xFF & ~3) >> 2) | ((m[4] & 0xFF) << 6) | ((m[5] & 0xFF) << 14) | ((m[6] & 0xFF & 7) << 22);
        x.N2 = ((m[6] & 0xFF & ~7) >> 3) | ((m[7] & 0xFF) << 5) | ((m[8] & 0xFF) << 13) | ((m[9] & 0xFF & 31) << 21);
        x.N3 = ((m[9] & 0xFF & ~31) >> 5) | ((m[10] & 0xFF) << 3) | ((m[11] & 0xFF) << 11) | ((m[12] & 0xFF & 63) << 19);
        x.N4 = ((m[12] & 0xFF & ~63) >> 6) | ((m[13] & 0xFF) << 2) | ((m[14] & 0xFF) << 10) | ((m[15] & 0xFF) << 18);
        x.N5 = (m[16] & 0xFF) | ((m[17] & 0xFF) << 8) | ((m[18] & 0xFF) << 16) | ((m[19] & 0xFF & 1) << 24);
        x.N6 = ((m[19] & 0xFF & ~1) >> 1) | ((m[20] & 0xFF) << 7) | ((m[21] & 0xFF) << 15) | ((m[22] & 0xFF & 7) << 23);
        x.N7 = ((m[22] & 0xFF & ~7) >> 3) | ((m[23] & 0xFF) << 5) | ((m[24] & 0xFF) << 13) | ((m[25] & 0xFF & 15) << 21);
        x.N8 = ((m[25] & 0xFF & ~15) >> 4) | ((m[26] & 0xFF) << 4) | ((m[27] & 0xFF) << 12) | ((m[28] & 0xFF & 63) << 20);
        // RFC 7748 section 5: X25519 ignores the most significant input bit.
        x.N9 = ((m[28] & 0xFF & ~63) >> 6) | ((m[29] & 0xFF) << 2) | ((m[30] & 0xFF) << 10) | ((m[31] & 0x7F) << 18);
    }

    /// <summary>
    /// Packs Long10 radix-2^25.5 representation into 32 bytes (little-endian)
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Pack(in Long10 x, Span<byte> m)
    {
        int ld = (IsOverflow(in x) ? 1 : 0) - (x.N9 < 0 ? 1 : 0);
        long ud = ld * -(P25 + 1);
        ld *= 19;
        long t = ld + x.N0 + (x.N1 << 26);
        m[0] = (byte)t; m[1] = (byte)(t >> 8); m[2] = (byte)(t >> 16); m[3] = (byte)(t >> 24);
        t = (t >> 32) + (x.N2 << 19);
        m[4] = (byte)t; m[5] = (byte)(t >> 8); m[6] = (byte)(t >> 16); m[7] = (byte)(t >> 24);
        t = (t >> 32) + (x.N3 << 13);
        m[8] = (byte)t; m[9] = (byte)(t >> 8); m[10] = (byte)(t >> 16); m[11] = (byte)(t >> 24);
        t = (t >> 32) + (x.N4 << 6);
        m[12] = (byte)t; m[13] = (byte)(t >> 8); m[14] = (byte)(t >> 16); m[15] = (byte)(t >> 24);
        t = (t >> 32) + x.N5 + (x.N6 << 25);
        m[16] = (byte)t; m[17] = (byte)(t >> 8); m[18] = (byte)(t >> 16); m[19] = (byte)(t >> 24);
        t = (t >> 32) + (x.N7 << 19);
        m[20] = (byte)t; m[21] = (byte)(t >> 8); m[22] = (byte)(t >> 16); m[23] = (byte)(t >> 24);
        t = (t >> 32) + (x.N8 << 12);
        m[24] = (byte)t; m[25] = (byte)(t >> 8); m[26] = (byte)(t >> 16); m[27] = (byte)(t >> 24);
        t = (t >> 32) + ((x.N9 + ud) << 6);
        m[28] = (byte)t; m[29] = (byte)(t >> 8); m[30] = (byte)(t >> 16); m[31] = (byte)(t >> 24);
    }

    /// <summary>
    /// Checks if reduced form >= 2^255-19
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool IsOverflow(in Long10 x)
    {
        return (
            x.N0 > P26 - 19 &&
            ((x.N1 & x.N3 & x.N5 & x.N7 & x.N9) == P25) &&
            ((x.N2 & x.N4 & x.N6 & x.N8) == P26)
        ) || (x.N9 > P25);
    }

    /// <summary>
    /// Field addition
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Add(ref Long10 xy, in Long10 x, in Long10 y)
    {
        xy.N0 = x.N0 + y.N0;
        xy.N1 = x.N1 + y.N1;
        xy.N2 = x.N2 + y.N2;
        xy.N3 = x.N3 + y.N3;
        xy.N4 = x.N4 + y.N4;
        xy.N5 = x.N5 + y.N5;
        xy.N6 = x.N6 + y.N6;
        xy.N7 = x.N7 + y.N7;
        xy.N8 = x.N8 + y.N8;
        xy.N9 = x.N9 + y.N9;
    }

    /// <summary>
    /// Field subtraction
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Sub(ref Long10 xy, in Long10 x, in Long10 y)
    {
        xy.N0 = x.N0 - y.N0;
        xy.N1 = x.N1 - y.N1;
        xy.N2 = x.N2 - y.N2;
        xy.N3 = x.N3 - y.N3;
        xy.N4 = x.N4 - y.N4;
        xy.N5 = x.N5 - y.N5;
        xy.N6 = x.N6 - y.N6;
        xy.N7 = x.N7 - y.N7;
        xy.N8 = x.N8 - y.N8;
        xy.N9 = x.N9 - y.N9;
    }

    /// <summary>
    /// Field multiplication
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Multiply(ref Long10 xy, in Long10 x, in Long10 y)
    {
        long x0 = x.N0; long x1 = x.N1; long x2 = x.N2; long x3 = x.N3; long x4 = x.N4;
        long x5 = x.N5; long x6 = x.N6; long x7 = x.N7; long x8 = x.N8; long x9 = x.N9;
        long y0 = y.N0; long y1 = y.N1; long y2 = y.N2; long y3 = y.N3; long y4 = y.N4;
        long y5 = y.N5; long y6 = y.N6; long y7 = y.N7; long y8 = y.N8; long y9 = y.N9;
        long t;

        t = (x0 * y8) + (x2 * y6) + (x4 * y4) + (x6 * y2) + (x8 * y0) + (2 * ((x1 * y7) + (x3 * y5) + (x5 * y3) + (x7 * y1))) + (38 * (x9 * y9));
        xy.N8 = t & P26;
        t = (t >> 26) + (x0 * y9) + (x1 * y8) + (x2 * y7) + (x3 * y6) + (x4 * y5) + (x5 * y4) + (x6 * y3) + (x7 * y2) + (x8 * y1) + (x9 * y0);
        xy.N9 = t & P25;
        t = (x0 * y0) + (19 * ((t >> 25) + (x2 * y8) + (x4 * y6) + (x6 * y4) + (x8 * y2))) + (38 * ((x1 * y9) + (x3 * y7) + (x5 * y5) + (x7 * y3) + (x9 * y1)));
        xy.N0 = t & P26;
        t = (t >> 26) + (x0 * y1) + (x1 * y0) + (19 * ((x2 * y9) + (x3 * y8) + (x4 * y7) + (x5 * y6) + (x6 * y5) + (x7 * y4) + (x8 * y3) + (x9 * y2)));
        xy.N1 = t & P25;
        t = (t >> 25) + (x0 * y2) + (x2 * y0) + (19 * ((x4 * y8) + (x6 * y6) + (x8 * y4))) + (2 * (x1 * y1)) + (38 * ((x3 * y9) + (x5 * y7) + (x7 * y5) + (x9 * y3)));
        xy.N2 = t & P26;
        t = (t >> 26) + (x0 * y3) + (x1 * y2) + (x2 * y1) + (x3 * y0) + (19 * ((x4 * y9) + (x5 * y8) + (x6 * y7) + (x7 * y6) + (x8 * y5) + (x9 * y4)));
        xy.N3 = t & P25;
        t = (t >> 25) + (x0 * y4) + (x2 * y2) + (x4 * y0) + (19 * ((x6 * y8) + (x8 * y6))) + (2 * ((x1 * y3) + (x3 * y1))) + (38 * ((x5 * y9) + (x7 * y7) + (x9 * y5)));
        xy.N4 = t & P26;
        t = (t >> 26) + (x0 * y5) + (x1 * y4) + (x2 * y3) + (x3 * y2) + (x4 * y1) + (x5 * y0) + (19 * ((x6 * y9) + (x7 * y8) + (x8 * y7) + (x9 * y6)));
        xy.N5 = t & P25;
        t = (t >> 25) + (x0 * y6) + (x2 * y4) + (x4 * y2) + (x6 * y0) + (19 * (x8 * y8)) + (2 * ((x1 * y5) + (x3 * y3) + (x5 * y1))) + (38 * ((x7 * y9) + (x9 * y7)));
        xy.N6 = t & P26;
        t = (t >> 26) + (x0 * y7) + (x1 * y6) + (x2 * y5) + (x3 * y4) + (x4 * y3) + (x5 * y2) + (x6 * y1) + (x7 * y0) + (19 * ((x8 * y9) + (x9 * y8)));
        xy.N7 = t & P25;
        t = (t >> 25) + xy.N8;
        xy.N8 = t & P26;
        xy.N9 += t >> 26;
    }

    /// <summary>
    /// Field squaring
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Square(ref Long10 xsq, in Long10 x)
    {
        long x0 = x.N0; long x1 = x.N1; long x2 = x.N2; long x3 = x.N3; long x4 = x.N4;
        long x5 = x.N5; long x6 = x.N6; long x7 = x.N7; long x8 = x.N8; long x9 = x.N9;
        long t;

        t = (x4 * x4) + (2 * ((x0 * x8) + (x2 * x6))) + (38 * (x9 * x9)) + (4 * ((x1 * x7) + (x3 * x5)));
        xsq.N8 = t & P26;
        t = (t >> 26) + (2 * ((x0 * x9) + (x1 * x8) + (x2 * x7) + (x3 * x6) + (x4 * x5)));
        xsq.N9 = t & P25;
        t = (19 * (t >> 25)) + (x0 * x0) + (38 * ((x2 * x8) + (x4 * x6) + (x5 * x5))) + (76 * ((x1 * x9) + (x3 * x7)));
        xsq.N0 = t & P26;
        t = (t >> 26) + (2 * (x0 * x1)) + (38 * ((x2 * x9) + (x3 * x8) + (x4 * x7) + (x5 * x6)));
        xsq.N1 = t & P25;
        t = (t >> 25) + (19 * (x6 * x6)) + (2 * ((x0 * x2) + (x1 * x1))) + (38 * (x4 * x8)) + (76 * ((x3 * x9) + (x5 * x7)));
        xsq.N2 = t & P26;
        t = (t >> 26) + (2 * ((x0 * x3) + (x1 * x2))) + (38 * ((x4 * x9) + (x5 * x8) + (x6 * x7)));
        xsq.N3 = t & P25;
        t = (t >> 25) + (x2 * x2) + (2 * (x0 * x4)) + (38 * ((x6 * x8) + (x7 * x7))) + (4 * (x1 * x3)) + (76 * (x5 * x9));
        xsq.N4 = t & P26;
        t = (t >> 26) + (2 * ((x0 * x5) + (x1 * x4) + (x2 * x3))) + (38 * ((x6 * x9) + (x7 * x8)));
        xsq.N5 = t & P25;
        t = (t >> 25) + (19 * (x8 * x8)) + (2 * ((x0 * x6) + (x2 * x4) + (x3 * x3))) + (4 * (x1 * x5)) + (76 * (x7 * x9));
        xsq.N6 = t & P26;
        t = (t >> 26) + (2 * ((x0 * x7) + (x1 * x6) + (x2 * x5) + (x3 * x4))) + (38 * (x8 * x9));
        xsq.N7 = t & P25;
        t = (t >> 25) + xsq.N8;
        xsq.N8 = t & P26;
        xsq.N9 += t >> 26;
    }

    /// <summary>
    /// Multiply by small constant
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void MultiplySmall(ref Long10 xy, in Long10 x, long y)
    {
        long t;
        t = x.N8 * y;
        xy.N8 = t & P26;
        t = (t >> 26) + (x.N9 * y);
        xy.N9 = t & P25;
        t = (19 * (t >> 25)) + (x.N0 * y);
        xy.N0 = t & P26;
        t = (t >> 26) + (x.N1 * y);
        xy.N1 = t & P25;
        t = (t >> 25) + (x.N2 * y);
        xy.N2 = t & P26;
        t = (t >> 26) + (x.N3 * y);
        xy.N3 = t & P25;
        t = (t >> 25) + (x.N4 * y);
        xy.N4 = t & P26;
        t = (t >> 26) + (x.N5 * y);
        xy.N5 = t & P25;
        t = (t >> 25) + (x.N6 * y);
        xy.N6 = t & P26;
        t = (t >> 26) + (x.N7 * y);
        xy.N7 = t & P25;
        t = (t >> 25) + xy.N8;
        xy.N8 = t & P26;
        xy.N9 += t >> 26;
    }

    /// <summary>
    /// Modular inverse using Fermat's little theorem
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void Recip(ref Long10 y, in Long10 x)
    {
        Long10 z2 = default;
        Long10 z9 = default;
        Long10 z11 = default;
        Long10 z2_5_0 = default;
        Long10 z2_10_0 = default;
        Long10 z2_20_0 = default;
        Long10 z2_50_0 = default;
        Long10 z2_100_0 = default;
        Long10 t0 = default;
        Long10 t1 = default;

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
