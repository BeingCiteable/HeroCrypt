using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Secp256k1;

/// <summary>
/// Managed SEC 2 secp256k1 key and RFC 6979 deterministic ECDSA operations.
/// </summary>
/// <remarks>
/// Point multiplication and signing (<see cref="TryDerivePublicKey"/>, <see cref="TrySign"/>)
/// use branchless fixed-iteration Montgomery ladders with complete homogeneous projective
/// formulas over fixed-width 8x32-bit stack-allocated field and scalar limbs, plus stack-only
/// RFC 6979 HMAC-SHA256 (<c>HMACSHA256.TryHashData</c> on .NET 8+), achieving zero heap
/// allocations (0 B/op) for both public-key derivation and deterministic ECDSA signing.
/// Sensitive stack buffers are cleared in <c>finally</c> blocks.
/// </remarks>
internal sealed class Secp256k1Core
{
    /// <summary>The size of a secp256k1 private key in bytes.</summary>
    public const int PRIVATE_KEY_SIZE = 32;
    /// <summary>The size of an uncompressed secp256k1 public key in bytes.</summary>
    public const int UNCOMPRESSED_PUBLIC_KEY_SIZE = 65;
    /// <summary>The size of a compressed secp256k1 public key in bytes.</summary>
    public const int COMPRESSED_PUBLIC_KEY_SIZE = 33;
    /// <summary>The size of a compact ECDSA signature in bytes.</summary>
    public const int SIGNATURE_SIZE = 64;

    // Field prime p = 2^256 - 2^32 - 977
    private const uint P0 = 0xFFFFFC2Fu;
    private const uint P1 = 0xFFFFFFFEu;
    private const uint P2 = 0xFFFFFFFFu;
    private const uint P3 = 0xFFFFFFFFu;
    private const uint P4 = 0xFFFFFFFFu;
    private const uint P5 = 0xFFFFFFFFu;
    private const uint P6 = 0xFFFFFFFFu;
    private const uint P7 = 0xFFFFFFFFu;

    // Curve order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    private const uint N0 = 0xD0364141u;
    private const uint N1 = 0xBFD25E8Cu;
    private const uint N2 = 0xAF48A03Bu;
    private const uint N3 = 0xBAAEDCE6u;
    private const uint N4 = 0xFFFFFFFEu;
    private const uint N5 = 0xFFFFFFFFu;
    private const uint N6 = 0xFFFFFFFFu;
    private const uint N7 = 0xFFFFFFFFu;

    // 2^256 - n = 0x000000000000000000000000000000014551231950B75FC4402DA1732FC9BEBF
    private const uint NC0 = 0x2FC9BEBFu;
    private const uint NC1 = 0x402DA173u;
    private const uint NC2 = 0x50B75FC4u;
    private const uint NC3 = 0x45512319u;
    private const uint NC4 = 0x00000001u;

    // Half order floor(n / 2) = 7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
    private const uint H0 = 0x681B20A0u;
    private const uint H1 = 0xDFE92F46u;
    private const uint H2 = 0x57A4501Du;
    private const uint H3 = 0x5D576E73u;
    private const uint H4 = 0xFFFFFFFFu;
    private const uint H5 = 0xFFFFFFFFu;
    private const uint H6 = 0xFFFFFFFFu;
    private const uint H7 = 0x7FFFFFFFu;

    private readonly SecurityPolicyOptions policy;

    /// <summary>Creates secp256k1 operations under the specified security policy.</summary>
    /// <param name="policy">The policy to enforce, or the current policy when omitted.</param>
    public Secp256k1Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>Generates a private key and its uncompressed public key.</summary>
    /// <returns>A secp256k1 key pair.</returns>
    public (byte[] privateKey, byte[] publicKey) GenerateKeyPair()
    {
        policy.ValidateSignature("SECP256K1");
        var privateKey = new byte[PRIVATE_KEY_SIZE];
        do
        {
            SecureRandomNumberGenerator.Fill(privateKey);
        } while (!IsValidPrivateKey(privateKey));

        return (privateKey, DerivePublicKey(privateKey));
    }

    /// <summary>Derives a public key from a valid private key.</summary>
    /// <param name="privateKey">The 32-byte private key.</param>
    /// <param name="compressed">Whether to return the compressed encoding.</param>
    /// <returns>The encoded public key.</returns>
    public byte[] DerivePublicKey(byte[] privateKey, bool compressed = false)
    {
        ArgumentHelper.ThrowIfNull(privateKey);
        var output = new byte[compressed ? COMPRESSED_PUBLIC_KEY_SIZE : UNCOMPRESSED_PUBLIC_KEY_SIZE];
        TryDerivePublicKey(privateKey, output, out _, compressed);
        return output;
    }

    /// <summary>
    /// Attempts to derive a secp256k1 public key from a 32-byte private key into <paramref name="destination"/>
    /// with zero heap allocations.
    /// </summary>
    /// <param name="privateKey">The 32-byte big-endian private key scalar (1 &lt;= d &lt; n).</param>
    /// <param name="destination">The buffer to receive the encoded public key (33 bytes compressed or 65 bytes uncompressed).</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives the number of bytes written; otherwise, 0.</param>
    /// <param name="compressed">Whether to write the 33-byte SEC1 compressed point (default <see langword="true"/>) or 65-byte uncompressed point.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public bool TryDerivePublicKey(
        ReadOnlySpan<byte> privateKey,
        Span<byte> destination,
        out int bytesWritten,
        bool compressed = true)
    {
        policy.ValidateSignature("SECP256K1");
        ValidatePrivateKey(privateKey);

        var requiredLength = compressed ? COMPRESSED_PUBLIC_KEY_SIZE : UNCOMPRESSED_PUBLIC_KEY_SIZE;
        if (destination.Length < requiredLength)
        {
            bytesWritten = 0;
            return false;
        }

        if (!TryMultiplyGeneratorAffine(privateKey, out var x, out var y))
        {
            bytesWritten = 0;
            return false;
        }

        try
        {
            if (compressed)
            {
                destination[0] = (y.V0 & 1u) == 0u ? (byte)0x02 : (byte)0x03;
                U256ToBigEndian(x, destination.Slice(1, 32));
            }
            else
            {
                destination[0] = 0x04;
                U256ToBigEndian(x, destination.Slice(1, 32));
                U256ToBigEndian(y, destination.Slice(33, 32));
            }

            bytesWritten = requiredLength;
            return true;
        }
        finally
        {
            x.Clear();
            y.Clear();
        }
    }

    /// <summary>Signs a 32-byte message hash with deterministic ECDSA and low-S normalization.</summary>
    /// <param name="messageHash">The hash to sign.</param>
    /// <param name="privateKey">The signing private key.</param>
    /// <returns>The 64-byte r-and-s signature.</returns>
    public byte[] Sign(byte[] messageHash, byte[] privateKey)
    {
        ArgumentHelper.ThrowIfNull(messageHash);
        ArgumentHelper.ThrowIfNull(privateKey);
        var signature = new byte[SIGNATURE_SIZE];
        TrySign(messageHash, privateKey, signature, out _);
        return signature;
    }

    /// <summary>
    /// Attempts to sign a 32-byte message hash using RFC 6979 deterministic ECDSA with Bitcoin-style
    /// low-S normalization directly into <paramref name="signature"/> with zero heap allocations on .NET 8+.
    /// </summary>
    /// <param name="messageHash">The 32-byte message hash to sign.</param>
    /// <param name="privateKey">The 32-byte signing private key.</param>
    /// <param name="signature">The buffer to receive the 64-byte compact <c>r || s</c> signature.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 64; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="signature"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public bool TrySign(
        ReadOnlySpan<byte> messageHash,
        ReadOnlySpan<byte> privateKey,
        Span<byte> signature,
        out int bytesWritten)
    {
        policy.ValidateSignature("SECP256K1");
        ValidateMessageHash(messageHash);
        ValidatePrivateKey(privateKey);

        if (signature.Length < SIGNATURE_SIZE)
        {
            bytesWritten = 0;
            return false;
        }

        var d = U256FromBigEndian(privateKey);
        var h = ScalarReduceOnce(U256FromBigEndian(messageHash));

        Span<byte> k = stackalloc byte[32];
        Span<byte> v = stackalloc byte[32];
        Span<byte> tmp = stackalloc byte[32];
        Span<byte> reducedHash = stackalloc byte[32];
        Span<byte> seed = stackalloc byte[97];
        Span<byte> rejectInput = stackalloc byte[33];
        U256 nonce = default;
        U256 invNonce = default;
        U256 r = default;
        U256 s = default;
        U256 px = default;
        U256 py = default;

        try
        {
            // RFC 6979 Section 3.2 deterministic HMAC-SHA256 initialization
            k.Clear();
            v.Fill(0x01);
            U256ToBigEndian(h, reducedHash);

            v.CopyTo(seed[..32]);
            seed[32] = 0x00;
            privateKey.CopyTo(seed.Slice(33, 32));
            reducedHash.CopyTo(seed.Slice(65, 32));

            ComputeHmacSha256(k, seed, tmp);
            tmp.CopyTo(k);
            ComputeHmacSha256(k, v, tmp);
            tmp.CopyTo(v);

            v.CopyTo(seed[..32]);
            seed[32] = 0x01;

            ComputeHmacSha256(k, seed, tmp);
            tmp.CopyTo(k);
            ComputeHmacSha256(k, v, tmp);
            tmp.CopyTo(v);

            while (true)
            {
                ComputeHmacSha256(k, v, tmp);
                tmp.CopyTo(v);

                nonce = U256FromBigEndian(v);
                if (!U256IsZero(nonce) && IsLessThanOrder(nonce))
                {
                    if (TryMultiplyGeneratorAffine(v, out px, out py))
                    {
                        r = ScalarReduceOnce(px);
                        if (!U256IsZero(r))
                        {
                            // s = nonce^-1 * (h + r * d) mod n
                            var rd = ScalarModMul(r, d);
                            var hPlusRd = ScalarModAdd(h, rd);
                            rd.Clear();
                            invNonce = ScalarModInv(nonce);
                            s = ScalarModMul(invNonce, hPlusRd);
                            hPlusRd.Clear();

                            if (!U256IsZero(s))
                            {
                                // Preserve Bitcoin-style low-S normalization (1 <= s <= floor(n/2))
                                if (IsGreaterThanHalfOrder(s))
                                {
                                    s = ScalarNegate(s);
                                }

                                U256ToBigEndian(r, signature[..32]);
                                U256ToBigEndian(s, signature.Slice(32, 32));
                                bytesWritten = SIGNATURE_SIZE;
                                return true;
                            }
                        }
                    }
                }

                // RFC 6979 Section 3.2.h.3 rejection step
                v.CopyTo(rejectInput[..32]);
                rejectInput[32] = 0x00;
                ComputeHmacSha256(k, rejectInput, tmp);
                tmp.CopyTo(k);
                ComputeHmacSha256(k, v, tmp);
                tmp.CopyTo(v);
            }
        }
        finally
        {
            d.Clear();
            h.Clear();
            nonce.Clear();
            invNonce.Clear();
            r.Clear();
            s.Clear();
            px.Clear();
            py.Clear();
            SecureMemoryOperations.SecureClear(k);
            SecureMemoryOperations.SecureClear(v);
            SecureMemoryOperations.SecureClear(tmp);
            SecureMemoryOperations.SecureClear(reducedHash);
            SecureMemoryOperations.SecureClear(seed);
            SecureMemoryOperations.SecureClear(rejectInput);
        }
    }

    /// <summary>Verifies a compact ECDSA signature against a public key.</summary>
    /// <param name="messageHash">The 32-byte signed hash.</param>
    /// <param name="signature">The 64-byte r-and-s signature.</param>
    /// <param name="publicKey">The compressed or uncompressed public key.</param>
    /// <returns>True when the signature is valid.</returns>
    public bool Verify(byte[] messageHash, byte[] signature, byte[] publicKey)
    {
        policy.ValidateSignature("SECP256K1");
        ValidateMessageHash(messageHash);
        ArgumentHelper.ThrowIfNull(signature);
        if (signature.Length != SIGNATURE_SIZE)
        {
            throw new ArgumentException("Signature must be 64 bytes", nameof(signature));
        }
        ArgumentHelper.ThrowIfNull(publicKey);
        if (publicKey.Length is not COMPRESSED_PUBLIC_KEY_SIZE and not UNCOMPRESSED_PUBLIC_KEY_SIZE)
        {
            return false;
        }

        if (!Secp256k1Math.TryDecode(publicKey, out var point))
        {
            return false;
        }

        var r = Secp256k1Math.ReadScalar(signature.AsSpan(0, 32));
        var s = Secp256k1Math.ReadScalar(signature.AsSpan(32, 32));
        var order = Secp256k1Math.Order;
        // Reject zero, out-of-range, and high-S malleable signatures (enforce low-S: 1 <= s <= n/2).
        if (r.Sign <= 0 || s.Sign <= 0 || r >= order || s > Secp256k1Math.HalfOrder) return false;
        var inverse = BigInteger.ModPow(s, order - 2, order);
        var u1 = Secp256k1Math.Mod(Secp256k1Math.ReadScalar(messageHash) * inverse, order);
        var u2 = Secp256k1Math.Mod(r * inverse, order);
        var result = Secp256k1Math.ToAffine(Secp256k1Math.Add(
            Secp256k1Math.Multiply(Secp256k1Math.Generator, u1), Secp256k1Math.Multiply(point, u2)));
        return !result.IsInfinity && result.X % order == r;
    }

    /// <summary>Converts an uncompressed public key to compressed form.</summary>
    /// <param name="uncompressedKey">The uncompressed public key.</param>
    /// <returns>The compressed public key.</returns>
    public byte[] CompressPublicKey(byte[] uncompressedKey)
    {
        ArgumentHelper.ThrowIfNull(uncompressedKey);
        if (uncompressedKey.Length != UNCOMPRESSED_PUBLIC_KEY_SIZE || uncompressedKey[0] != 0x04)
        {
            throw new ArgumentException("Invalid uncompressed public key", nameof(uncompressedKey));
        }

        return Secp256k1Math.Encode(Secp256k1Math.Decode(uncompressedKey), compressed: true);
    }

    /// <summary>Converts a compressed public key to uncompressed form.</summary>
    /// <param name="compressedKey">The compressed public key.</param>
    /// <returns>The uncompressed public key.</returns>
    public byte[] DecompressPublicKey(byte[] compressedKey)
    {
        ArgumentHelper.ThrowIfNull(compressedKey);
        if (compressedKey.Length != COMPRESSED_PUBLIC_KEY_SIZE || compressedKey[0] is not 0x02 and not 0x03)
        {
            throw new ArgumentException("Invalid compressed public key", nameof(compressedKey));
        }

        return Secp256k1Math.Encode(Secp256k1Math.Decode(compressedKey), compressed: false);
    }

    private static bool IsValidPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != PRIVATE_KEY_SIZE)
        {
            return false;
        }

        var scalar = U256FromBigEndian(privateKey);
        var valid = !U256IsZero(scalar) && IsLessThanOrder(scalar);
        scalar.Clear();
        return valid;
    }

    private static void ValidatePrivateKey(ReadOnlySpan<byte> privateKey)
    {
        if (privateKey.Length != PRIVATE_KEY_SIZE)
        {
            throw new ArgumentException("Private key must be 32 bytes", nameof(privateKey));
        }

        if (!IsValidPrivateKey(privateKey))
        {
            throw new ArgumentException("Invalid private key", nameof(privateKey));
        }
    }

    private static void ValidateMessageHash(ReadOnlySpan<byte> messageHash)
    {
        if (messageHash.Length != 32)
        {
            throw new ArgumentException("Message hash must be 32 bytes", nameof(messageHash));
        }
    }

    private static void ComputeHmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, Span<byte> destination)
    {
#if NET8_0_OR_GREATER
        HMACSHA256.TryHashData(key, input, destination, out _);
#else
        var keyArr = key.ToArray();
        var inputArr = input.ToArray();
        byte[]? mac = null;
        try
        {
            using var hmac = new HMACSHA256(keyArr);
            mac = hmac.ComputeHash(inputArr);
            mac.CopyTo(destination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArr);
            SecureMemoryOperations.SecureClear(inputArr);
            if (mac is not null)
            {
                SecureMemoryOperations.SecureClear(mac);
            }
        }
#endif
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Zero-Allocation Fixed-Width 256-Bit Field, Projective Point, & Scalar Math
    // ─────────────────────────────────────────────────────────────────────────

    private struct U256
    {
        internal uint V0, V1, V2, V3, V4, V5, V6, V7;

        internal static U256 One => new() { V0 = 1u };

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
            Thread.MemoryBarrier();
        }
    }

    private struct ProjPoint
    {
        internal U256 X, Y, Z;

        internal static ProjPoint Infinity => new() { Y = U256.One };

        internal static ProjPoint Generator => new()
        {
            X = new U256
            {
                V7 = 0x79BE667Eu,
                V6 = 0xF9DCBBACu,
                V5 = 0x55A06295u,
                V4 = 0xCE870B07u,
                V3 = 0x029BFCDBu,
                V2 = 0x2DCE28D9u,
                V1 = 0x59F2815Bu,
                V0 = 0x16F81798u
            },
            Y = new U256
            {
                V7 = 0x483ADA77u,
                V6 = 0x26A3C465u,
                V5 = 0x5DA4FBFCu,
                V4 = 0x0E1108A8u,
                V3 = 0xFD17B448u,
                V2 = 0xA6855419u,
                V1 = 0x9C47D08Fu,
                V0 = 0xFB10D4B8u
            },
            Z = U256.One
        };

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            X.Clear();
            Y.Clear();
            Z.Clear();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool TryMultiplyGeneratorAffine(ReadOnlySpan<byte> scalarBigEndian, out U256 outX, out U256 outY)
    {
        var r0 = ProjPoint.Infinity;
        var r1 = ProjPoint.Generator;
        U256 invZ = default;

        try
        {
            uint swap = 0;
            for (var byteIdx = 0; byteIdx < 32; byteIdx++)
            {
                uint b = scalarBigEndian[byteIdx];
                for (var bitIdx = 7; bitIdx >= 0; bitIdx--)
                {
                    var bit = (b >> bitIdx) & 1u;
                    swap ^= bit;
                    CSwap(ref r0, ref r1, swap);
                    swap = bit;

                    r1 = AddComplete(r0, r1);
                    r0 = DoubleComplete(r0);
                }
            }

            CSwap(ref r0, ref r1, swap);

            if (U256IsZero(r0.Z))
            {
                outX = default;
                outY = default;
                return false;
            }

            invZ = FeInv(r0.Z);
            outX = FeMul(r0.X, invZ);
            outY = FeMul(r0.Y, invZ);
            return true;
        }
        finally
        {
            invZ.Clear();
            r0.Clear();
            r1.Clear();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static ProjPoint AddComplete(ProjPoint p, ProjPoint q)
    {
        var t0 = FeMul(p.X, q.X);
        var t1 = FeMul(p.Y, q.Y);
        var t2 = FeMul(p.Z, q.Z);
        var t3 = FeAdd(p.X, p.Y);
        var t4 = FeAdd(q.X, q.Y);
        t3 = FeMul(t3, t4);
        t4 = FeAdd(t0, t1);
        t3 = FeSub(t3, t4);
        t4 = FeAdd(p.Y, p.Z);
        var x3 = FeAdd(q.Y, q.Z);
        t4 = FeMul(t4, x3);
        x3 = FeAdd(t1, t2);
        t4 = FeSub(t4, x3);
        x3 = FeAdd(p.X, p.Z);
        var y3 = FeAdd(q.X, q.Z);
        x3 = FeMul(x3, y3);
        y3 = FeAdd(t0, t2);
        y3 = FeSub(x3, y3);
        x3 = FeAdd(t0, t0);
        t0 = FeAdd(x3, t0);
        t2 = FeMulSmall(t2, 21u);
        var z3 = FeAdd(t1, t2);
        t1 = FeSub(t1, t2);
        y3 = FeMulSmall(y3, 21u);
        x3 = FeMul(t4, y3);
        t2 = FeMul(t3, t1);
        x3 = FeSub(t2, x3);
        y3 = FeMul(y3, t0);
        t1 = FeMul(t1, z3);
        y3 = FeAdd(t1, y3);
        t0 = FeMul(t0, t3);
        z3 = FeMul(z3, t4);
        z3 = FeAdd(z3, t0);
        return new ProjPoint { X = x3, Y = y3, Z = z3 };
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static ProjPoint DoubleComplete(ProjPoint p)
    {
        var t0 = FeMul(p.Y, p.Y);
        var z3 = FeAdd(t0, t0);
        z3 = FeAdd(z3, z3);
        z3 = FeAdd(z3, z3);
        var t1 = FeMul(p.Y, p.Z);
        var t2 = FeMul(p.Z, p.Z);
        t2 = FeMulSmall(t2, 21u);
        var x3 = FeMul(t2, z3);
        var y3 = FeAdd(t0, t2);
        z3 = FeMul(t1, z3);
        t1 = FeAdd(t2, t2);
        t2 = FeAdd(t1, t2);
        t0 = FeSub(t0, t2);
        y3 = FeMul(t0, y3);
        y3 = FeAdd(x3, y3);
        t1 = FeMul(p.X, p.Y);
        x3 = FeMul(t0, t1);
        x3 = FeAdd(x3, x3);
        return new ProjPoint { X = x3, Y = y3, Z = z3 };
    }

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void CSwap(ref ProjPoint a, ref ProjPoint b, uint swap)
    {
        var mask = 0u - swap;
        CSwapU256(ref a.X, ref b.X, mask);
        CSwapU256(ref a.Y, ref b.Y, mask);
        CSwapU256(ref a.Z, ref b.Z, mask);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CSwapU256(ref U256 a, ref U256 b, uint mask)
    {
        uint t;
        t = mask & (a.V0 ^ b.V0); a.V0 ^= t; b.V0 ^= t;
        t = mask & (a.V1 ^ b.V1); a.V1 ^= t; b.V1 ^= t;
        t = mask & (a.V2 ^ b.V2); a.V2 ^= t; b.V2 ^= t;
        t = mask & (a.V3 ^ b.V3); a.V3 ^= t; b.V3 ^= t;
        t = mask & (a.V4 ^ b.V4); a.V4 ^= t; b.V4 ^= t;
        t = mask & (a.V5 ^ b.V5); a.V5 ^= t; b.V5 ^= t;
        t = mask & (a.V6 ^ b.V6); a.V6 ^= t; b.V6 ^= t;
        t = mask & (a.V7 ^ b.V7); a.V7 ^= t; b.V7 ^= t;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool U256IsZero(in U256 a) =>
        (a.V0 | a.V1 | a.V2 | a.V3 | a.V4 | a.V5 | a.V6 | a.V7) == 0u;

    private static U256 U256FromBigEndian(ReadOnlySpan<byte> b) =>
        new()
        {
            V7 = ReadU32BE(b, 0),
            V6 = ReadU32BE(b, 4),
            V5 = ReadU32BE(b, 8),
            V4 = ReadU32BE(b, 12),
            V3 = ReadU32BE(b, 16),
            V2 = ReadU32BE(b, 20),
            V1 = ReadU32BE(b, 24),
            V0 = ReadU32BE(b, 28)
        };

    private static void U256ToBigEndian(in U256 a, Span<byte> b)
    {
        WriteU32BE(b, 0, a.V7);
        WriteU32BE(b, 4, a.V6);
        WriteU32BE(b, 8, a.V5);
        WriteU32BE(b, 12, a.V4);
        WriteU32BE(b, 16, a.V3);
        WriteU32BE(b, 20, a.V2);
        WriteU32BE(b, 24, a.V1);
        WriteU32BE(b, 28, a.V0);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ToSpan(in U256 a, Span<uint> dst)
    {
        dst[0] = a.V0; dst[1] = a.V1; dst[2] = a.V2; dst[3] = a.V3;
        dst[4] = a.V4; dst[5] = a.V5; dst[6] = a.V6; dst[7] = a.V7;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static U256 FromSpan(ReadOnlySpan<uint> src) =>
        new()
        {
            V0 = src[0],
            V1 = src[1],
            V2 = src[2],
            V3 = src[3],
            V4 = src[4],
            V5 = src[5],
            V6 = src[6],
            V7 = src[7]
        };

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ReadU32BE(ReadOnlySpan<byte> b, int offset) =>
        ((uint)b[offset] << 24) | ((uint)b[offset + 1] << 16) | ((uint)b[offset + 2] << 8) | b[offset + 3];

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteU32BE(Span<byte> b, int offset, uint v)
    {
        b[offset] = (byte)(v >> 24);
        b[offset + 1] = (byte)(v >> 16);
        b[offset + 2] = (byte)(v >> 8);
        b[offset + 3] = (byte)v;
    }

    // ─── Field mod p ─────────────────────────────────────────────────────────

    private static U256 FeAdd(in U256 a, in U256 b)
    {
        var s = (ulong)a.V0 + b.V0; var r0 = (uint)s;
        s = (s >> 32) + a.V1 + b.V1; var r1 = (uint)s;
        s = (s >> 32) + a.V2 + b.V2; var r2 = (uint)s;
        s = (s >> 32) + a.V3 + b.V3; var r3 = (uint)s;
        s = (s >> 32) + a.V4 + b.V4; var r4 = (uint)s;
        s = (s >> 32) + a.V5 + b.V5; var r5 = (uint)s;
        s = (s >> 32) + a.V6 + b.V6; var r6 = (uint)s;
        s = (s >> 32) + a.V7 + b.V7; var r7 = (uint)s;
        var carry = (uint)(s >> 32);
        return FeReduceOnce(r0, r1, r2, r3, r4, r5, r6, r7, carry);
    }

    private static U256 FeSub(in U256 a, in U256 b)
    {
        var d = (long)a.V0 - b.V0; var r0 = (uint)d;
        d = (d >> 32) + a.V1 - b.V1; var r1 = (uint)d;
        d = (d >> 32) + a.V2 - b.V2; var r2 = (uint)d;
        d = (d >> 32) + a.V3 - b.V3; var r3 = (uint)d;
        d = (d >> 32) + a.V4 - b.V4; var r4 = (uint)d;
        d = (d >> 32) + a.V5 - b.V5; var r5 = (uint)d;
        d = (d >> 32) + a.V6 - b.V6; var r6 = (uint)d;
        d = (d >> 32) + a.V7 - b.V7; var r7 = (uint)d;
        var borrow = (uint)((d >> 32) & 1L);

        var mask = 0u - borrow;
        var s = (ulong)r0 + (P0 & mask); r0 = (uint)s;
        s = (s >> 32) + r1 + (P1 & mask); r1 = (uint)s;
        s = (s >> 32) + r2 + (P2 & mask); r2 = (uint)s;
        s = (s >> 32) + r3 + (P3 & mask); r3 = (uint)s;
        s = (s >> 32) + r4 + (P4 & mask); r4 = (uint)s;
        s = (s >> 32) + r5 + (P5 & mask); r5 = (uint)s;
        s = (s >> 32) + r6 + (P6 & mask); r6 = (uint)s;
        s = (s >> 32) + r7 + (P7 & mask); r7 = (uint)s;
        return new U256 { V0 = r0, V1 = r1, V2 = r2, V3 = r3, V4 = r4, V5 = r5, V6 = r6, V7 = r7 };
    }

    private static U256 FeMulSmall(in U256 a, uint k)
    {
        var p = (ulong)a.V0 * k; var r0 = (uint)p;
        p = (p >> 32) + ((ulong)a.V1 * k); var r1 = (uint)p;
        p = (p >> 32) + ((ulong)a.V2 * k); var r2 = (uint)p;
        p = (p >> 32) + ((ulong)a.V3 * k); var r3 = (uint)p;
        p = (p >> 32) + ((ulong)a.V4 * k); var r4 = (uint)p;
        p = (p >> 32) + ((ulong)a.V5 * k); var r5 = (uint)p;
        p = (p >> 32) + ((ulong)a.V6 * k); var r6 = (uint)p;
        p = (p >> 32) + ((ulong)a.V7 * k); var r7 = (uint)p;
        var hi = p >> 32;

        var c = r0 + (hi * 977UL); r0 = (uint)c;
        c = (c >> 32) + r1 + hi; r1 = (uint)c;
        c = (c >> 32) + r2; r2 = (uint)c;
        c = (c >> 32) + r3; r3 = (uint)c;
        c = (c >> 32) + r4; r4 = (uint)c;
        c = (c >> 32) + r5; r5 = (uint)c;
        c = (c >> 32) + r6; r6 = (uint)c;
        c = (c >> 32) + r7; r7 = (uint)c;
        return FeReduceOnce(r0, r1, r2, r3, r4, r5, r6, r7, (uint)(c >> 32));
    }

    private static U256 FeMul(in U256 a, in U256 b)
    {
        Span<uint> av = stackalloc uint[8];
        Span<uint> bv = stackalloc uint[8];
        Span<uint> prod = stackalloc uint[16];
        Span<uint> r = stackalloc uint[9];
        try
        {
            ToSpan(a, av);
            ToSpan(b, bv);

            for (var i = 0; i < 8; i++)
            {
                ulong carry = 0;
                ulong ai = av[i];
                for (var j = 0; j < 8; j++)
                {
                    var cur = prod[i + j] + (ai * bv[j]) + carry;
                    prod[i + j] = (uint)cur;
                    carry = cur >> 32;
                }
                prod[i + 8] = (uint)carry;
            }

            ulong c = 0;
            for (var i = 0; i < 8; i++)
            {
                var cur = prod[i] + (prod[i + 8] * 977UL) + c;
                r[i] = (uint)cur;
                c = cur >> 32;
            }
            r[8] = (uint)c;

            ulong c2 = 0;
            for (var i = 0; i < 8; i++)
            {
                var cur = r[i + 1] + (ulong)prod[i + 8] + c2;
                r[i + 1] = (uint)cur;
                c2 = cur >> 32;
            }
            var r9 = (uint)c2;

            var k0 = r[8] * 977UL;
            var k1 = r9 * 977UL;
            c = r[0] + k0; r[0] = (uint)c;
            c = (c >> 32) + r[1] + k1 + r[8]; r[1] = (uint)c;
            c = (c >> 32) + r[2] + r9; r[2] = (uint)c;
            c = (c >> 32) + r[3]; r[3] = (uint)c;
            c = (c >> 32) + r[4]; r[4] = (uint)c;
            c = (c >> 32) + r[5]; r[5] = (uint)c;
            c = (c >> 32) + r[6]; r[6] = (uint)c;
            c = (c >> 32) + r[7]; r[7] = (uint)c;

            return FeReduceOnce(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], (uint)(c >> 32));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(av);
            SecureMemoryOperations.SecureClear(bv);
            SecureMemoryOperations.SecureClear(prod);
            SecureMemoryOperations.SecureClear(r);
        }
    }

    private static U256 FeInv(in U256 a)
    {
        var result = U256.One;
        var baseVal = a;
        Span<uint> exp =
        [
            0xFFFFFC2Du,
            0xFFFFFFFEu,
            0xFFFFFFFFu,
            0xFFFFFFFFu,
            0xFFFFFFFFu,
            0xFFFFFFFFu,
            0xFFFFFFFFu,
            0xFFFFFFFFu
        ];

        for (var i = 7; i >= 0; i--)
        {
            var word = exp[i];
            for (var bit = 31; bit >= 0; bit--)
            {
                result = FeMul(result, result);
                if (((word >> bit) & 1u) != 0)
                {
                    result = FeMul(result, baseVal);
                }
            }
        }
        return result;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static U256 FeReduceOnce(uint r0, uint r1, uint r2, uint r3, uint r4, uint r5, uint r6, uint r7, uint carry)
    {
        ulong fold = carry;
        var s = r0 + (fold * 977UL); r0 = (uint)s;
        s = (s >> 32) + r1 + fold; r1 = (uint)s;
        s = (s >> 32) + r2; r2 = (uint)s;
        s = (s >> 32) + r3; r3 = (uint)s;
        s = (s >> 32) + r4; r4 = (uint)s;
        s = (s >> 32) + r5; r5 = (uint)s;
        s = (s >> 32) + r6; r6 = (uint)s;
        s = (s >> 32) + r7; r7 = (uint)s;

        var d = (long)r0 - P0; var t0 = (uint)d;
        d = (d >> 32) + r1 - P1; var t1 = (uint)d;
        d = (d >> 32) + r2 - P2; var t2 = (uint)d;
        d = (d >> 32) + r3 - P3; var t3 = (uint)d;
        d = (d >> 32) + r4 - P4; var t4 = (uint)d;
        d = (d >> 32) + r5 - P5; var t5 = (uint)d;
        d = (d >> 32) + r6 - P6; var t6 = (uint)d;
        d = (d >> 32) + r7 - P7; var t7 = (uint)d;
        var borrow = (uint)((d >> 32) & 1L);
        var useSub = (s >> 32) != 0 ? 1u : (1u - borrow);
        var mask = 0u - useSub;
        var invMask = ~mask;
        return new U256
        {
            V0 = (t0 & mask) | (r0 & invMask),
            V1 = (t1 & mask) | (r1 & invMask),
            V2 = (t2 & mask) | (r2 & invMask),
            V3 = (t3 & mask) | (r3 & invMask),
            V4 = (t4 & mask) | (r4 & invMask),
            V5 = (t5 & mask) | (r5 & invMask),
            V6 = (t6 & mask) | (r6 & invMask),
            V7 = (t7 & mask) | (r7 & invMask)
        };
    }

    // ─── Scalar mod n ────────────────────────────────────────────────────────

    private static bool IsLessThanOrder(in U256 a)
    {
        var d = (long)a.V0 - N0;
        d = (d >> 32) + a.V1 - N1;
        d = (d >> 32) + a.V2 - N2;
        d = (d >> 32) + a.V3 - N3;
        d = (d >> 32) + a.V4 - N4;
        d = (d >> 32) + a.V5 - N5;
        d = (d >> 32) + a.V6 - N6;
        d = (d >> 32) + a.V7 - N7;
        return ((d >> 32) & 1L) != 0L;
    }

    private static bool IsGreaterThanHalfOrder(in U256 a)
    {
        // a > HalfOrder iff HalfOrder - a borrows
        var d = (long)H0 - a.V0;
        d = (d >> 32) + H1 - a.V1;
        d = (d >> 32) + H2 - a.V2;
        d = (d >> 32) + H3 - a.V3;
        d = (d >> 32) + H4 - a.V4;
        d = (d >> 32) + H5 - a.V5;
        d = (d >> 32) + H6 - a.V6;
        d = (d >> 32) + H7 - a.V7;
        return ((d >> 32) & 1L) != 0L;
    }

    private static U256 ScalarReduceOnce(in U256 a)
    {
        var d = (long)a.V0 - N0; var t0 = (uint)d;
        d = (d >> 32) + a.V1 - N1; var t1 = (uint)d;
        d = (d >> 32) + a.V2 - N2; var t2 = (uint)d;
        d = (d >> 32) + a.V3 - N3; var t3 = (uint)d;
        d = (d >> 32) + a.V4 - N4; var t4 = (uint)d;
        d = (d >> 32) + a.V5 - N5; var t5 = (uint)d;
        d = (d >> 32) + a.V6 - N6; var t6 = (uint)d;
        d = (d >> 32) + a.V7 - N7; var t7 = (uint)d;
        var borrow = (uint)((d >> 32) & 1L);
        var mask = 0u - (1u - borrow);
        var invMask = ~mask;
        return new U256
        {
            V0 = (t0 & mask) | (a.V0 & invMask),
            V1 = (t1 & mask) | (a.V1 & invMask),
            V2 = (t2 & mask) | (a.V2 & invMask),
            V3 = (t3 & mask) | (a.V3 & invMask),
            V4 = (t4 & mask) | (a.V4 & invMask),
            V5 = (t5 & mask) | (a.V5 & invMask),
            V6 = (t6 & mask) | (a.V6 & invMask),
            V7 = (t7 & mask) | (a.V7 & invMask)
        };
    }

    private static U256 ScalarNegate(in U256 a)
    {
        // n - a (for 0 < a < n)
        var d = (long)N0 - a.V0; var r0 = (uint)d;
        d = (d >> 32) + N1 - a.V1; var r1 = (uint)d;
        d = (d >> 32) + N2 - a.V2; var r2 = (uint)d;
        d = (d >> 32) + N3 - a.V3; var r3 = (uint)d;
        d = (d >> 32) + N4 - a.V4; var r4 = (uint)d;
        d = (d >> 32) + N5 - a.V5; var r5 = (uint)d;
        d = (d >> 32) + N6 - a.V6; var r6 = (uint)d;
        d = (d >> 32) + N7 - a.V7; var r7 = (uint)d;
        return new U256 { V0 = r0, V1 = r1, V2 = r2, V3 = r3, V4 = r4, V5 = r5, V6 = r6, V7 = r7 };
    }

    private static U256 ScalarModAdd(in U256 a, in U256 b)
    {
        var s = (ulong)a.V0 + b.V0; var r0 = (uint)s;
        s = (s >> 32) + a.V1 + b.V1; var r1 = (uint)s;
        s = (s >> 32) + a.V2 + b.V2; var r2 = (uint)s;
        s = (s >> 32) + a.V3 + b.V3; var r3 = (uint)s;
        s = (s >> 32) + a.V4 + b.V4; var r4 = (uint)s;
        s = (s >> 32) + a.V5 + b.V5; var r5 = (uint)s;
        s = (s >> 32) + a.V6 + b.V6; var r6 = (uint)s;
        s = (s >> 32) + a.V7 + b.V7; var r7 = (uint)s;
        var carry = (uint)(s >> 32);

        // If carry == 1, add C = 2^256 - n (cannot overflow since a, b < n => a + b - 2^256 + C = a + b - n < n)
        var mask = 0u - carry;
        var c = (ulong)r0 + (NC0 & mask); r0 = (uint)c;
        c = (c >> 32) + r1 + (NC1 & mask); r1 = (uint)c;
        c = (c >> 32) + r2 + (NC2 & mask); r2 = (uint)c;
        c = (c >> 32) + r3 + (NC3 & mask); r3 = (uint)c;
        c = (c >> 32) + r4 + (NC4 & mask); r4 = (uint)c;
        c = (c >> 32) + r5; r5 = (uint)c;
        c = (c >> 32) + r6; r6 = (uint)c;
        c = (c >> 32) + r7; r7 = (uint)c;

        return ScalarReduceOnce(new U256 { V0 = r0, V1 = r1, V2 = r2, V3 = r3, V4 = r4, V5 = r5, V6 = r6, V7 = r7 });
    }

    private static U256 ScalarModMul(in U256 a, in U256 b)
    {
        Span<uint> av = stackalloc uint[8];
        Span<uint> bv = stackalloc uint[8];
        Span<uint> prod = stackalloc uint[16];
        Span<uint> t1 = stackalloc uint[13];
        Span<uint> t2 = stackalloc uint[10];
        Span<uint> cLimbs = stackalloc uint[5];
        try
        {
            ToSpan(a, av);
            ToSpan(b, bv);
            cLimbs[0] = NC0;
            cLimbs[1] = NC1;
            cLimbs[2] = NC2;
            cLimbs[3] = NC3;
            cLimbs[4] = NC4;

            // Schoolbook 8x8 -> 16 limbs
            for (var i = 0; i < 8; i++)
            {
                ulong carry = 0;
                ulong ai = av[i];
                for (var j = 0; j < 8; j++)
                {
                    var cur = prod[i + j] + (ai * bv[j]) + carry;
                    prod[i + j] = (uint)cur;
                    carry = cur >> 32;
                }
                prod[i + 8] = (uint)carry;
            }

            // First fold: t1 = prod[0..7] + prod[8..15] * C
            for (var i = 0; i < 8; i++)
            {
                t1[i] = prod[i];
            }

            for (var i = 0; i < 8; i++)
            {
                ulong hi = prod[i + 8];
                ulong carry = 0;
                for (var j = 0; j < 5; j++)
                {
                    var cur = t1[i + j] + (hi * cLimbs[j]) + carry;
                    t1[i + j] = (uint)cur;
                    carry = cur >> 32;
                }

                var k = i + 5;
                while (carry != 0 && k < 13)
                {
                    var cur = t1[k] + carry;
                    t1[k] = (uint)cur;
                    carry = cur >> 32;
                    k++;
                }
            }

            // Second fold: t2 = t1[0..7] + t1[8..12] * C
            for (var i = 0; i < 8; i++)
            {
                t2[i] = t1[i];
            }

            for (var i = 0; i < 5; i++)
            {
                ulong hi = t1[i + 8];
                ulong carry = 0;
                for (var j = 0; j < 5; j++)
                {
                    var cur = t2[i + j] + (hi * cLimbs[j]) + carry;
                    t2[i + j] = (uint)cur;
                    carry = cur >> 32;
                }

                var k = i + 5;
                while (carry != 0 && k < 10)
                {
                    var cur = t2[k] + carry;
                    t2[k] = (uint)cur;
                    carry = cur >> 32;
                    k++;
                }
            }

            // Third fold: t2[8] <= 2, fold t2[8] * C into t2[0..7]
            ulong highFold = t2[8];
            ulong c3 = 0;
            for (var j = 0; j < 5; j++)
            {
                var cur = t2[j] + (highFold * cLimbs[j]) + c3;
                t2[j] = (uint)cur;
                c3 = cur >> 32;
            }
            for (var j = 5; j < 8; j++)
            {
                var cur = t2[j] + c3;
                t2[j] = (uint)cur;
                c3 = cur >> 32;
            }

            if (c3 != 0)
            {
                ulong c4 = 0;
                for (var j = 0; j < 5; j++)
                {
                    var cur = t2[j] + (c3 * cLimbs[j]) + c4;
                    t2[j] = (uint)cur;
                    c4 = cur >> 32;
                }
                for (var j = 5; j < 8; j++)
                {
                    var cur = t2[j] + c4;
                    t2[j] = (uint)cur;
                    c4 = cur >> 32;
                }
            }

            return ScalarReduceOnce(FromSpan(t2));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(av);
            SecureMemoryOperations.SecureClear(bv);
            SecureMemoryOperations.SecureClear(prod);
            SecureMemoryOperations.SecureClear(t1);
            SecureMemoryOperations.SecureClear(t2);
        }
    }

    private static U256 ScalarModInv(in U256 a)
    {
        // Fermat inversion: a^(n - 2) mod n
        var result = U256.One;
        var baseVal = a;
        Span<uint> exp =
        [
            N0 - 2u,
            N1,
            N2,
            N3,
            N4,
            N5,
            N6,
            N7
        ];

        for (var i = 7; i >= 0; i--)
        {
            var word = exp[i];
            for (var bit = 31; bit >= 0; bit--)
            {
                result = ScalarModMul(result, result);
                if (((word >> bit) & 1u) != 0)
                {
                    result = ScalarModMul(result, baseVal);
                }
            }
        }
        return result;
    }
}
