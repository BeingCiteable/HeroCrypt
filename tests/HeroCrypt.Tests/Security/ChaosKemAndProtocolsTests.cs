using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Curve25519;
using HeroCrypt.Primitives.Curve448;
using HeroCrypt.Primitives.Ecies;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Hpke;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Protocols.DoubleRatchet;
using HeroCrypt.Protocols.SecretSharing;

namespace HeroCrypt.Tests.Security;

/// <summary>
/// Deterministic chaos and fuzzing security tests hammering all HeroCrypt KEM/DH/hybrid schemes
/// (X25519, X448, NIST P-256/P-384 ECDH, ML-KEM, X-Wing, HPKE, ECIES) and protocol state machines
/// (FROST RFC 9591, Shamir Secret Sharing, Double Ratchet).
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
public sealed class ChaosKemAndProtocolsTests
{
    private const int DefaultSeed = 0x5EED_1502;
    private const int DefaultScale = 1;
    private const int MaxScale = 50;
    private const byte FailureSentinel = 0xA5;

    // Known RFC 7748 / Wycheproof X25519 low-order and non-canonical (>= p) public keys that MUST yield all-zero SS
    private static readonly byte[][] X25519LowOrderPublicKeys =
    [
        // 0
        new byte[32],
        // 1
        [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
        [0xE0, 0xEB, 0x7A, 0x7C, 0x3B, 0x41, 0xB8, 0xAE, 0x16, 0x56, 0xE3, 0xFA, 0xF1, 0x9F, 0xC4, 0x6A, 0xDA, 0x09, 0x8D, 0xEB, 0x9C, 0x32, 0xB1, 0xFD, 0x86, 0x62, 0x05, 0x16, 0x5F, 0x49, 0xB8, 0x00],
        // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
        [0x5F, 0x9C, 0x95, 0xBC, 0xA3, 0x50, 0x8C, 0x24, 0xB1, 0xD0, 0xB1, 0x55, 0x9C, 0x83, 0xEF, 0x5B, 0x04, 0x44, 0x5C, 0xC4, 0x58, 0x1C, 0x8E, 0x86, 0xD8, 0x22, 0x4E, 0xDD, 0xD0, 0x9F, 0x11, 0x57],
        // p - 1 = 2^255 - 20
        [0xEC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
        // p = 2^255 - 19 (reduces to 0)
        [0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
        // p + 1 = 2^255 - 18 (reduces to 1)
        [0xEE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F],
        // 0 with high bit set (2^255 -> masked to 0)
        [0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80],
        // 1 with high bit set (masked to 1)
        [0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80],
        // p - 1 with high bit set
        [0xEC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        // p with high bit set
        [0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        // p + 1 with high bit set
        [0xEE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    ];

    // NIST P-256 field prime p (big-endian)
    private static readonly byte[] P256PrimeBe =
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    ];

    // NIST P-256 group order n (big-endian)
    private static readonly byte[] P256OrderBe =
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ];

    // NIST P-384 field prime p (big-endian)
    private static readonly byte[] P384PrimeBe =
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF
    ];

    // NIST P-384 group order n (big-endian)
    private static readonly byte[] P384OrderBe =
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
        0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A,
        0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73
    ];

    // Ed25519 subgroup order L (little-endian) for FROST non-canonical scalar tests
    private static readonly byte[] Ed25519OrderLe =
    [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
        0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    ];

    private static int GetSeed()
    {
        var raw = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SEED");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return DefaultSeed;
        }

        raw = raw.Trim();
        if (raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(raw.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var hexSeed))
        {
            return hexSeed;
        }

        return int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var decSeed)
            ? decSeed
            : DefaultSeed;
    }

    private static int GetScale()
    {
        var raw = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SCALE");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return DefaultScale;
        }

        return int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var scale)
            ? Math.Clamp(scale, DefaultScale, MaxScale)
            : DefaultScale;
    }

    private static byte[] RandomBytes(Random rng, int length)
    {
        if (length == 0)
        {
            return [];
        }

        var buffer = new byte[length];
        rng.NextBytes(buffer);
        return buffer;
    }

    private static byte[] FlipSingleBit(Random rng, ReadOnlySpan<byte> source)
    {
        var copy = source.ToArray();
        var byteIndex = rng.Next(copy.Length);
        var bitMask = (byte)(1 << rng.Next(8));
        copy[byteIndex] ^= bitMask;
        return copy;
    }

    private static bool IsAllZero(ReadOnlySpan<byte> data)
    {
        var acc = 0;
        for (var i = 0; i < data.Length; i++)
        {
            acc |= data[i];
        }

        return acc == 0;
    }

    private static void AssertNoCrashException(Exception ex, int seed, int scale, string context)
    {
        var forbidden = ex is NullReferenceException
            or IndexOutOfRangeException
            or DivideByZeroException
            or InvalidCastException
            or OutOfMemoryException
            or OverflowException
            or ArithmeticException;

        Assert.False(
            forbidden,
            $"[{context}] CRASH EXCEPTION (seed=0x{seed:X8}, scale={scale}): {ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}");

        var allowed = ex is ArgumentException or CryptographicException or FormatException or InvalidOperationException;
        Assert.True(
            allowed,
            $"[{context}] UNEXPECTED EXCEPTION (seed=0x{seed:X8}, scale={scale}): {ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}");
    }

    private static void AssertThrowsCleanly(Action action, int seed, int scale, string context)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            AssertNoCrashException(ex, seed, scale, context);
            return;
        }

        Assert.Fail($"[{context}] Expected exception but operation succeeded (seed=0x{seed:X8}, scale={scale}).");
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class DhAndCurveChaosTests
    {
        [Fact]
        public void KemDh_Curve25519_LowOrderNonCanonicalAndRandomKeys_RejectZeroAndNeverCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x3001);
            var core = new Curve25519Core();

            var sk = core.GeneratePrivateKey();
            var pk = core.DerivePublicKey(sk);

            // Low-order & non-canonical keys reducing to low-order points MUST throw CryptographicException and zeroize buffer
            for (var idx = 0; idx < X25519LowOrderPublicKeys.Length; idx++)
            {
                var badPk = X25519LowOrderPublicKeys[idx];
                Assert.Throws<CryptographicException>(() => core.ComputeSharedSecret(sk, badPk));

                var dest = new byte[32];
                Array.Fill(dest, FailureSentinel);
                Assert.Throws<CryptographicException>(() => Curve25519Core.TryComputeSharedSecret(sk, badPk, dest));
                Assert.True(IsAllZero(dest), $"[X25519] Destination not zeroized on low-order key #{idx} (seed=0x{seed:X8}, scale={scale}).");
            }

            // Non-canonical p + 9 reduces cleanly mod (2^255 - 19) to base point 9 (RFC 7748) and matches pk
            byte[] nonCanonicalBase =
            [
                0xF6, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F
            ];
            var reducedSs = core.ComputeSharedSecret(sk, nonCanonicalBase);
            Assert.Equal(pk, reducedSs);

            // Wrong key lengths
            foreach (var badLen in new[] { 0, 1, 31, 33, 64 })
            {
                var wrongLen = RandomBytes(rng, badLen);
                Assert.Throws<ArgumentException>(() => core.ComputeSharedSecret(sk, wrongLen));
                Assert.Throws<ArgumentException>(() => core.ComputeSharedSecret(wrongLen, pk));
            }

            // Random public key fuzzing: never crashes, every accepted shared secret is strictly non-zero
            for (var i = 0; i < 80 * scale; i++)
            {
                var randPk = RandomBytes(rng, 32);
                try
                {
                    var ss = core.ComputeSharedSecret(sk, randPk);
                    Assert.Equal(32, ss.Length);
                    Assert.False(IsAllZero(ss), $"[X25519] Returned all-zero shared secret on random pk iter={i} (seed=0x{seed:X8}, scale={scale}).");
                }
                catch (Exception ex)
                {
                    AssertNoCrashException(ex, seed, scale, $"X25519/rand-{i}");
                }
            }
        }

        [Fact]
        public void KemDh_Curve448_LowOrderNonCanonicalAndRandomKeys_RejectZeroAndNeverCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x3002);
            var core = new Curve448Core();

            var sk = core.GeneratePrivateKey();
            var pk = core.DerivePublicKey(sk);

            // Build X448 p = 2^448 - 2^224 - 1 (56 bytes LE: bytes 0..27 = 0xFF, byte 28 = 0xFE, bytes 29..55 = 0xFF)
            var p448 = new byte[56];
            Array.Fill(p448, (byte)0xFF);
            p448[28] = 0xFE;

            var pMinus1 = (byte[])p448.Clone();
            pMinus1[0] = 0xFE;

            // p + 1 = 2^448 - 2^224 (bytes 0..27 = 0x00, byte 28 = 0xFF, bytes 29..55 = 0xFF)
            var pPlus1 = new byte[56];
            for (var b = 28; b < 56; b++)
            {
                pPlus1[b] = 0xFF;
            }

            var one = new byte[56];
            one[0] = 0x01;

            var allFf = new byte[56];
            Array.Fill(allFf, (byte)0xFF);

            // Low-order points (0, 1, p-1, p, p+1) MUST be rejected with CryptographicException & zeroized destination
            byte[][] lowOrderKeys = [new byte[56], one, pMinus1, p448, pPlus1];
            for (var idx = 0; idx < lowOrderKeys.Length; idx++)
            {
                var badPk = lowOrderKeys[idx];
                Assert.Throws<CryptographicException>(() => core.ComputeSharedSecret(sk, badPk));

                var dest = new byte[56];
                Array.Fill(dest, FailureSentinel);
                Assert.Throws<CryptographicException>(() => Curve448Core.TryComputeSharedSecret(sk, badPk, dest));
                Assert.True(IsAllZero(dest), $"[X448] Destination not zeroized on low-order key #{idx} (seed=0x{seed:X8}, scale={scale}).");
            }

            // All-0xFF reduces to 2^224 (non-low-order) — must not crash and must return non-zero secret
            var ffSs = core.ComputeSharedSecret(sk, allFf);
            Assert.False(IsAllZero(ffSs), $"[X448] All-FF yielded zero secret (seed=0x{seed:X8}, scale={scale}).");

            // Wrong lengths
            foreach (var badLen in new[] { 0, 1, 32, 55, 57, 64 })
            {
                var wrongLen = RandomBytes(rng, badLen);
                Assert.Throws<ArgumentException>(() => core.ComputeSharedSecret(sk, wrongLen));
                Assert.Throws<ArgumentException>(() => core.ComputeSharedSecret(wrongLen, pk));
            }

            // Random public key fuzzing
            for (var i = 0; i < 12 * scale; i++)
            {
                var randPk = RandomBytes(rng, 56);
                try
                {
                    var ss = core.ComputeSharedSecret(sk, randPk);
                    Assert.Equal(56, ss.Length);
                    Assert.False(IsAllZero(ss), $"[X448] Returned all-zero shared secret on random pk iter={i} (seed=0x{seed:X8}, scale={scale}).");
                }
                catch (Exception ex)
                {
                    AssertNoCrashException(ex, seed, scale, $"X448/rand-{i}");
                }
            }
        }

        [Fact]
        public void KemDh_NistCurveMath_P256AndP384_RejectInvalidPointsAndScalars()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x3003);

            var specs = new[]
            {
            (Bits: 256, CoordLen: 32, Prime: P256PrimeBe, Order: P256OrderBe),
            (Bits: 384, CoordLen: 48, Prime: P384PrimeBe, Order: P384OrderBe)
        };

            var validPubs = new byte[specs.Length][];

            for (var s = 0; s < specs.Length; s++)
            {
                var (bits, coordLen, prime, order) = specs[s];
                var pubLen = 1 + (2 * coordLen);

                // Generate two valid scalars & verify round-trip ECDH agreement
                var skA = GenerateValidScalar(rng, coordLen, bits);
                var skB = GenerateValidScalar(rng, coordLen, bits);
                var pkA = new byte[pubLen];
                var pkB = new byte[pubLen];
                Assert.True(NistCurveMath.TryDerivePublicKey(skA, pkA, bits));
                Assert.True(NistCurveMath.TryDerivePublicKey(skB, pkB, bits));
                validPubs[s] = pkA;

                var ssA = new byte[coordLen];
                var ssB = new byte[coordLen];
                Assert.True(NistCurveMath.TryComputeSharedSecret(skA, pkB, ssA, bits));
                Assert.True(NistCurveMath.TryComputeSharedSecret(skB, pkA, ssB, bits));
                Assert.Equal(ssA, ssB);
                Assert.False(IsAllZero(ssA));

                var sharedOut = new byte[coordLen];

                // 1. All-zero point (0, 0) with 0x04 prefix
                var zeroPoint = new byte[pubLen];
                zeroPoint[0] = 0x04;
                Assert.False(NistCurveMath.IsPointOnCurve(zeroPoint.AsSpan(1, coordLen), zeroPoint.AsSpan(1 + coordLen, coordLen), bits));
                Assert.False(NistCurveMath.TryComputeSharedSecret(skA, zeroPoint, sharedOut, bits));

                // 2. Non-canonical x >= p and y >= p (x = p, x = all-FF, y = p, y = all-FF)
                var xEqualsP = (byte[])pkB.Clone();
                prime.CopyTo(xEqualsP.AsSpan(1, coordLen));
                Assert.False(NistCurveMath.TryComputeSharedSecret(skA, xEqualsP, sharedOut, bits));

                var yEqualsP = (byte[])pkB.Clone();
                prime.CopyTo(yEqualsP.AsSpan(1 + coordLen, coordLen));
                Assert.False(NistCurveMath.TryComputeSharedSecret(skA, yEqualsP, sharedOut, bits));

                var allFfPoint = new byte[pubLen];
                allFfPoint[0] = 0x04;
                allFfPoint.AsSpan(1).Fill(0xFF);
                Assert.False(NistCurveMath.TryComputeSharedSecret(skA, allFfPoint, sharedOut, bits));

                // 3. Invalid prefixes (0x00, 0x02, 0x03, 0x05, 0xFF)
                foreach (var badPrefix in new byte[] { 0x00, 0x02, 0x03, 0x05, 0xFF })
                {
                    var prefixed = (byte[])pkB.Clone();
                    prefixed[0] = badPrefix;
                    Assert.False(NistCurveMath.TryComputeSharedSecret(skA, prefixed, sharedOut, bits));
                }

                // 4. Bit-flipped valid peer public keys & random off-curve points
                for (var i = 0; i < 40 * scale; i++)
                {
                    var flipped = (byte[])pkB.Clone();
                    var idx = 1 + rng.Next(2 * coordLen);
                    flipped[idx] ^= (byte)(1 << rng.Next(8));
                    Assert.False(
                        NistCurveMath.TryComputeSharedSecret(skA, flipped, sharedOut, bits),
                        $"[NistCurveMath P-{bits}] Accepted bit-flipped off-curve point iter={i} (seed=0x{seed:X8}, scale={scale}).");

                    var randPoint = RandomBytes(rng, pubLen);
                    randPoint[0] = 0x04;
                    var onCurve = NistCurveMath.IsPointOnCurve(randPoint.AsSpan(1, coordLen), randPoint.AsSpan(1 + coordLen, coordLen), bits);
                    var ecdhOk = NistCurveMath.TryComputeSharedSecret(skA, randPoint, sharedOut, bits);
                    Assert.Equal(onCurve, ecdhOk);
                }

                // 5. Invalid private scalars: 0, n, n + 1, all-FF
                var zeroScalar = new byte[coordLen];
                var orderPlusOne = (byte[])order.Clone();
                orderPlusOne[^1]++;
                var allFfScalar = new byte[coordLen];
                Array.Fill(allFfScalar, (byte)0xFF);

                foreach (var badScalar in new[] { zeroScalar, order, orderPlusOne, allFfScalar })
                {
                    Assert.False(NistCurveMath.IsValidPrivateScalar(badScalar, bits));
                    Assert.False(NistCurveMath.TryDerivePublicKey(badScalar, new byte[pubLen], bits));
                    Assert.False(NistCurveMath.TryComputeSharedSecret(badScalar, pkB, sharedOut, bits));
                }

                // 6. Wrong lengths
                foreach (var badLen in new[] { 0, 1, coordLen + 1, pubLen - 1, pubLen + 1 })
                {
                    Assert.False(NistCurveMath.TryComputeSharedSecret(skA, RandomBytes(rng, badLen), sharedOut, bits));
                }
            }

            // Cross-curve public keys must be rejected
            Assert.False(NistCurveMath.TryComputeSharedSecret(GenerateValidScalar(rng, 32, 256), validPubs[1], new byte[32], 256));
            Assert.False(NistCurveMath.TryComputeSharedSecret(GenerateValidScalar(rng, 48, 384), validPubs[0], new byte[48], 384));
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class PqcKemChaosTests
    {
        [Fact]
        public void Kem_MLKem512_768_1024_ChaosCiphertexts_ImplicitRejectionAndNoCrash()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x3004);
            var core = new MLKemCore();

            MLKemCore.SecurityLevel[] levels =
            [
                MLKemCore.SecurityLevel.MLKem512,
            MLKemCore.SecurityLevel.MLKem768,
            MLKemCore.SecurityLevel.MLKem1024
            ];

            foreach (var level in levels)
            {
                using var kp = core.GenerateKeyPair(level);
                using var encap = core.Encapsulate(kp.PublicKeyPem, level);
                var realSs = kp.Decapsulate(encap.Ciphertext);
                Assert.Equal(encap.SharedSecret, realSs);

                // Bit-flipped ciphertexts MUST trigger FIPS 203 implicit rejection:
                // non-zero pseudorandom 32-byte key, different from real shared secret, and deterministic!
                for (var i = 0; i < 10 * scale; i++)
                {
                    var badCt = FlipSingleBit(rng, encap.Ciphertext);
                    var rej1 = kp.Decapsulate(badCt);
                    var rej2 = kp.Decapsulate(badCt);

                    Assert.Equal(32, rej1.Length);
                    Assert.False(IsAllZero(rej1), $"[{level}] Implicit rejection returned all-zero key (seed=0x{seed:X8}, scale={scale}, iter={i}).");
                    Assert.NotEqual(realSs, rej1);
                    Assert.Equal(rej1, rej2);
                }

                // Random garbage ciphertexts of exact length
                for (var i = 0; i < 6 * scale; i++)
                {
                    var garbageCt = RandomBytes(rng, encap.Ciphertext.Length);
                    var rej1 = kp.Decapsulate(garbageCt);
                    var rej2 = kp.Decapsulate(garbageCt);

                    Assert.Equal(32, rej1.Length);
                    Assert.False(IsAllZero(rej1), $"[{level}] Random ct implicit rejection returned all-zero (seed=0x{seed:X8}, scale={scale}, iter={i}).");
                    Assert.NotEqual(realSs, rej1);
                    Assert.Equal(rej1, rej2);
                }

                // All-zero and all-FF ciphertexts
                var zeroCt = new byte[encap.Ciphertext.Length];
                var rejZero = kp.Decapsulate(zeroCt);
                Assert.False(IsAllZero(rejZero));
                Assert.NotEqual(realSs, rejZero);

                var ffCt = new byte[encap.Ciphertext.Length];
                Array.Fill(ffCt, (byte)0xFF);
                var rejFf = kp.Decapsulate(ffCt);
                Assert.False(IsAllZero(rejFf));
                Assert.NotEqual(realSs, rejFf);

                // Truncated & extended ciphertexts must reject cleanly without crashing
                foreach (var badLen in new[] { 0, 1, encap.Ciphertext.Length - 1, encap.Ciphertext.Length + 1 })
                {
                    var badLenCt = RandomBytes(rng, badLen);
                    AssertThrowsCleanly(() => kp.Decapsulate(badLenCt), seed, scale, $"{level}/ct-len-{badLen}");
                }

                // Out-of-range encapsulation key (all 0xFF -> coefficients >= q = 3329) & wrong lengths
                var nonCanonicalEk = new byte[kp.EncapsulationKeySizeInBytes];
                Array.Fill(nonCanonicalEk, (byte)0xFF);
                AssertThrowsCleanly(() => core.Encapsulate(level, nonCanonicalEk), seed, scale, $"{level}/non-canonical-ek");
                AssertThrowsCleanly(() => core.Encapsulate(level, RandomBytes(rng, kp.EncapsulationKeySizeInBytes - 1)), seed, scale, $"{level}/truncated-ek");
            }
        }

        [Fact]
        public void Kem_XWing_ChaosCiphertexts_ImplicitRejectionAndLowOrderRejection()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x3005);
            var core = new XWingCore();

            XWingCombinerMode[] modes = [XWingCombinerMode.Sha3_256, XWingCombinerMode.HkdfSha256];

            foreach (var mode in modes)
            {
                using var kp = core.GenerateKeyPair(mode);
                var pk = kp.ExportPublicKey();
                using var encap = core.Encapsulate(pk, mode);
                var realSs = kp.Decapsulate(encap.Ciphertext);
                Assert.Equal(encap.SharedSecret, realSs);

                // 1. Bit-flipped ML-KEM portion (ct[0..1088]) -> deterministic implicit rejection != realSs, non-zero
                for (var i = 0; i < 8 * scale; i++)
                {
                    var badCt = (byte[])encap.Ciphertext.Clone();
                    var idx = rng.Next(XWingCore.MlKemCiphertextSize);
                    badCt[idx] ^= (byte)(1 << rng.Next(8));

                    var rej1 = kp.Decapsulate(badCt);
                    var rej2 = kp.Decapsulate(badCt);
                    Assert.Equal(32, rej1.Length);
                    Assert.False(IsAllZero(rej1), $"[XWing/{mode}] Implicit rejection returned all-zero key (seed=0x{seed:X8}, scale={scale}, iter={i}).");
                    Assert.NotEqual(realSs, rej1);
                    Assert.Equal(rej1, rej2);
                }

                // 2. Bit-flipped X25519 portion (ct[1088..1120]) & random 1120-byte ciphertexts
                for (var i = 0; i < 5 * scale; i++)
                {
                    var badCtX = (byte[])encap.Ciphertext.Clone();
                    var idx = XWingCore.MlKemCiphertextSize + rng.Next(XWingCore.X25519KeySize);
                    badCtX[idx] ^= (byte)(1 << rng.Next(8));

                    try
                    {
                        var rej = kp.Decapsulate(badCtX);
                        Assert.Equal(32, rej.Length);
                        Assert.False(IsAllZero(rej));
                        Assert.NotEqual(realSs, rej);
                    }
                    catch (Exception ex)
                    {
                        AssertNoCrashException(ex, seed, scale, $"XWing/{mode}/ctX-flip-{i}");
                    }

                    var randomCt = RandomBytes(rng, XWingCore.CiphertextSize);
                    try
                    {
                        var rej = kp.Decapsulate(randomCt);
                        Assert.Equal(32, rej.Length);
                        Assert.False(IsAllZero(rej));
                        Assert.NotEqual(realSs, rej);
                    }
                    catch (Exception ex)
                    {
                        AssertNoCrashException(ex, seed, scale, $"XWing/{mode}/random-ct-{i}");
                    }
                }

                // 3. Low-order X25519 ctX (all-zero last 32 bytes) -> throws CryptographicException cleanly
                var lowOrderCt = (byte[])encap.Ciphertext.Clone();
                lowOrderCt.AsSpan(XWingCore.MlKemCiphertextSize, XWingCore.X25519KeySize).Clear();
                Assert.Throws<CryptographicException>(() => kp.Decapsulate(lowOrderCt));

                // 4. Truncated & extended ciphertexts and public keys
                foreach (var badLen in new[] { 0, 1, XWingCore.CiphertextSize - 1, XWingCore.CiphertextSize + 1 })
                {
                    Assert.Throws<ArgumentException>(() => kp.Decapsulate(RandomBytes(rng, badLen)));
                }

                Assert.Throws<ArgumentException>(() => core.Encapsulate(RandomBytes(rng, XWingCore.PublicKeySize - 1), mode));
            }
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class HybridEncryptionChaosTests
    {
        [Fact]
        public void Hybrid_Hpke_ChaosMutations_RejectCleanlyAndPreserveSequenceState()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x3006);
            var core = new HpkeCore();

            HpkeCipherSuite[] suites =
            [
                HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305,
            HpkeCipherSuite.X25519HkdfSha256Aes256Gcm,
            HpkeCipherSuite.P256HkdfSha256Aes128Gcm
            ];

            foreach (var suite in suites)
            {
                using var recipient = core.GenerateKeyPair(suite.Kem);
                using var otherRecipient = core.GenerateKeyPair(suite.Kem);

                for (var iter = 0; iter < 2 * scale; iter++)
                {
                    var pt = RandomBytes(rng, iter == 0 ? 0 : rng.Next(1, 140));
                    var info = RandomBytes(rng, iter % 2 == 0 ? 0 : 19);
                    var aad = RandomBytes(rng, iter % 3 == 0 ? 0 : 23);

                    var sealedMsg = core.SealBase(suite, recipient.PublicKey, pt, info, aad);
                    var opened = core.OpenBase(suite, sealedMsg.EncapsulatedKey, recipient.PrivateKey, sealedMsg.Ciphertext, info, aad);
                    Assert.Equal(pt, opened);

                    // Bit-flip ciphertext/tag
                    var badCt = FlipSingleBit(rng, sealedMsg.Ciphertext);
                    AssertThrowsCleanly(() => core.OpenBase(suite, sealedMsg.EncapsulatedKey, recipient.PrivateKey, badCt, info, aad), seed, scale, $"HPKE/{suite.Kem}/ct-flip");

                    // Bit-flip encapsulated key
                    var badEnc = FlipSingleBit(rng, sealedMsg.EncapsulatedKey);
                    AssertThrowsCleanly(() => core.OpenBase(suite, badEnc, recipient.PrivateKey, sealedMsg.Ciphertext, info, aad), seed, scale, $"HPKE/{suite.Kem}/enc-flip");

                    // Mutate AAD
                    var badAad = aad.Length == 0 ? [0x01] : FlipSingleBit(rng, aad);
                    AssertThrowsCleanly(() => core.OpenBase(suite, sealedMsg.EncapsulatedKey, recipient.PrivateKey, sealedMsg.Ciphertext, info, badAad), seed, scale, $"HPKE/{suite.Kem}/aad-flip");

                    // Mutate info
                    var badInfo = info.Length == 0 ? [0x01] : FlipSingleBit(rng, info);
                    AssertThrowsCleanly(() => core.OpenBase(suite, sealedMsg.EncapsulatedKey, recipient.PrivateKey, sealedMsg.Ciphertext, badInfo, aad), seed, scale, $"HPKE/{suite.Kem}/info-flip");

                    // Wrong recipient private key
                    AssertThrowsCleanly(() => core.OpenBase(suite, sealedMsg.EncapsulatedKey, otherRecipient.PrivateKey, sealedMsg.Ciphertext, info, aad), seed, scale, $"HPKE/{suite.Kem}/wrong-sk");
                }

                // Low-order / all-zero / truncated encapsulated key & truncated ciphertext
                var sample = core.SealBase(suite, recipient.PublicKey, RandomBytes(rng, 32), [], []);
                AssertThrowsCleanly(() => core.OpenBase(suite, new byte[suite.EncapsulatedKeySize], recipient.PrivateKey, sample.Ciphertext), seed, scale, $"HPKE/{suite.Kem}/zero-enc");
                AssertThrowsCleanly(() => core.OpenBase(suite, sample.EncapsulatedKey.AsSpan(0, sample.EncapsulatedKey.Length - 1), recipient.PrivateKey, sample.Ciphertext), seed, scale, $"HPKE/{suite.Kem}/trunc-enc");
                AssertThrowsCleanly(() => core.OpenBase(suite, sample.EncapsulatedKey, recipient.PrivateKey, sample.Ciphertext.AsSpan(0, 15)), seed, scale, $"HPKE/{suite.Kem}/trunc-ct");

                // Stateful context invariant: failed Open MUST NOT increment SequenceNumber
                using var senderCtx = core.SetupBaseSender(suite, recipient.PublicKey, "state-check"u8);
                using var recipientCtx = core.SetupBaseRecipient(suite, senderCtx.EncapsulatedKey, recipient.PrivateKey, "state-check"u8);
                var ct0 = senderCtx.Seal("msg-0"u8, "aad-0"u8);
                var ct1 = senderCtx.Seal("msg-1"u8, "aad-1"u8);

                Assert.Equal("msg-0"u8.ToArray(), recipientCtx.Open(ct0, "aad-0"u8));
                Assert.Equal(1UL, recipientCtx.SequenceNumber);

                // Tampered msg-1 and replayed msg-0 must fail without advancing seq
                AssertThrowsCleanly(() => recipientCtx.Open(FlipSingleBit(rng, ct1), "aad-1"u8), seed, scale, $"HPKE/{suite.Kem}/ctx-tampered");
                AssertThrowsCleanly(() => recipientCtx.Open(ct0, "aad-0"u8), seed, scale, $"HPKE/{suite.Kem}/ctx-replay");
                Assert.Equal(1UL, recipientCtx.SequenceNumber);

                // Genuine msg-1 still opens cleanly
                Assert.Equal("msg-1"u8.ToArray(), recipientCtx.Open(ct1, "aad-1"u8));
                Assert.Equal(2UL, recipientCtx.SequenceNumber);
            }
        }

        [Fact]
        public void Hybrid_Ecies_P256AndP384_ChaosMutations_RejectCleanlyWithoutLeak()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x3007);
            var core = new EciesCore();

            using var kp256 = core.GenerateKeyPair(EciesCurve.P256);
            using var kp384 = core.GenerateKeyPair(EciesCurve.P384);
            using var other256 = core.GenerateKeyPair(EciesCurve.P256);
            using var other384 = core.GenerateKeyPair(EciesCurve.P384);

            var pairs = new[]
            {
            (Curve: EciesCurve.P256, Primary: kp256, Other: other256, CrossCurve: kp384),
            (Curve: EciesCurve.P384, Primary: kp384, Other: other384, CrossCurve: kp256)
        };

            foreach (var (curve, primary, other, crossCurve) in pairs)
            {
                var iterations = (curve == EciesCurve.P256 ? 2 : 1) * scale;
                for (var iter = 0; iter < iterations; iter++)
                {
                    var pt = RandomBytes(rng, iter == 0 ? 32 : 0);
                    var aad = RandomBytes(rng, 21);
                    var sharedInfo = RandomBytes(rng, 17);

                    var enc = core.Encrypt(pt, primary.PublicKey, curve, aad, sharedInfo);
                    var dec = core.Decrypt(enc.Ciphertext, enc.EphemeralPublicKey, enc.Nonce, primary.PrivateKey, curve, aad, sharedInfo);
                    Assert.Equal(pt, dec);

                    // Bit-flip ciphertext/tag
                    AssertThrowsCleanly(() => core.Decrypt(FlipSingleBit(rng, enc.Ciphertext), enc.EphemeralPublicKey, enc.Nonce, primary.PrivateKey, curve, aad, sharedInfo), seed, scale, $"ECIES/{curve}/ct-flip");

                    // Bit-flip ephemeral public key
                    AssertThrowsCleanly(() => core.Decrypt(enc.Ciphertext, FlipSingleBit(rng, enc.EphemeralPublicKey), enc.Nonce, primary.PrivateKey, curve, aad, sharedInfo), seed, scale, $"ECIES/{curve}/epk-flip");

                    // Bit-flip nonce
                    AssertThrowsCleanly(() => core.Decrypt(enc.Ciphertext, enc.EphemeralPublicKey, FlipSingleBit(rng, enc.Nonce), primary.PrivateKey, curve, aad, sharedInfo), seed, scale, $"ECIES/{curve}/nonce-flip");

                    // Mutate AAD
                    var badAad = aad.Length == 0 ? [0x01] : FlipSingleBit(rng, aad);
                    AssertThrowsCleanly(() => core.Decrypt(enc.Ciphertext, enc.EphemeralPublicKey, enc.Nonce, primary.PrivateKey, curve, badAad, sharedInfo), seed, scale, $"ECIES/{curve}/aad-flip");

                    // Mutate sharedInfo
                    var badInfo = sharedInfo.Length == 0 ? [0x01] : FlipSingleBit(rng, sharedInfo);
                    AssertThrowsCleanly(() => core.Decrypt(enc.Ciphertext, enc.EphemeralPublicKey, enc.Nonce, primary.PrivateKey, curve, aad, badInfo), seed, scale, $"ECIES/{curve}/info-flip");

                    // Wrong recipient private key
                    AssertThrowsCleanly(() => core.Decrypt(enc.Ciphertext, enc.EphemeralPublicKey, enc.Nonce, other.PrivateKey, curve, aad, sharedInfo), seed, scale, $"ECIES/{curve}/wrong-sk");
                }

                // All-zero / off-curve / truncated ephemeral public key, truncated ciphertext, cross-curve key mismatch
                var sample = core.Encrypt(RandomBytes(rng, 24), primary.PublicKey, curve);
                var zeroEpk = new byte[sample.EphemeralPublicKey.Length];
                zeroEpk[0] = 0x04;
                AssertThrowsCleanly(() => core.Decrypt(sample.Ciphertext, zeroEpk, sample.Nonce, primary.PrivateKey, curve), seed, scale, $"ECIES/{curve}/zero-epk");
                AssertThrowsCleanly(() => core.Decrypt(sample.Ciphertext, sample.EphemeralPublicKey.AsSpan(0, 33), sample.Nonce, primary.PrivateKey, curve), seed, scale, $"ECIES/{curve}/compressed-len-epk");
                AssertThrowsCleanly(() => core.Decrypt(sample.Ciphertext.AsSpan(0, 15), sample.EphemeralPublicKey, sample.Nonce, primary.PrivateKey, curve), seed, scale, $"ECIES/{curve}/trunc-ct");
                AssertThrowsCleanly(() => core.Decrypt(sample.Ciphertext, crossCurve.PublicKey, sample.Nonce, primary.PrivateKey, curve), seed, scale, $"ECIES/{curve}/cross-curve-epk");
            }
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class FrostProtocolChaosTests
    {
        [Fact]
        public void Protocol_FrostEd25519_StateMachineChaos_RejectsAllAdversarialInputs()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x4001);

            using var pkg = FrostEd25519.GenerateKeys(maxParticipants: 4, threshold: 3);
            var (_, wrongGroupPk) = new Ed25519Core().GenerateKeyPair();
            var msg = RandomBytes(rng, 64);

            // Verify valid VSS commitments & tamper VSS commitments
            Assert.True(FrostEd25519.VerifyKeyShare(pkg.KeyShares[0], pkg.VssCommitments));
            var badVss = pkg.VssCommitments.Select(c => (byte[])c.Clone()).ToArray();
            badVss[1] = FlipSingleBit(rng, badVss[1]);
            Assert.False(FrostEd25519.VerifyKeyShare(pkg.KeyShares[0], badVss));
            Assert.False(FrostEd25519.VerifyKeyShare(pkg.KeyShares[0], pkg.VssCommitments[..2]));

            // Out-of-range participant IDs in constructors
            Assert.Throws<ArgumentOutOfRangeException>(() => new FrostSigningCommitment(0, new byte[32], new byte[32]));
            Assert.Throws<ArgumentOutOfRangeException>(() => new FrostSigningCommitment(-1, new byte[32], new byte[32]));
            Assert.Throws<ArgumentOutOfRangeException>(() => new FrostSignatureShare(0, new byte[32]));
            Assert.Throws<ArgumentOutOfRangeException>(() => new FrostKeyShare(0, new byte[32], new byte[32], new byte[32], 3, 4));
            Assert.Throws<ArgumentOutOfRangeException>(() => new FrostKeyShare(5, new byte[32], new byte[32], new byte[32], 3, 4));

            // Perform a valid Round 1 & Round 2 with participants 1, 2, 3
            var (n1, c1) = FrostEd25519.Commit(pkg.KeyShares[0]);
            var (n2, c2) = FrostEd25519.Commit(pkg.KeyShares[1]);
            var (n3, c3) = FrostEd25519.Commit(pkg.KeyShares[2]);
            using (n1)
            using (n2)
            using (n3)
            {
                FrostSigningCommitment[] validCommitments = [c1, c2, c3];

                // Below-threshold signers in SignShare (2 < threshold 3) -> MUST throw without consuming nonces
                AssertThrowsCleanly(() => FrostEd25519.SignShare(pkg.KeyShares[0], n1, [c1, c2], msg), seed, scale, "FROST/below-threshold-SignShare");
                Assert.False(n1.IsConsumed, $"[FROST] Nonce consumed on failed pre-check (seed=0x{seed:X8}, scale={scale}).");

                // Duplicate participant IDs in commitments -> MUST throw
                AssertThrowsCleanly(() => FrostEd25519.SignShare(pkg.KeyShares[0], n1, [c1, c1, c2], msg), seed, scale, "FROST/duplicate-id-SignShare");

                // Out-of-range participant ID (ID=99 > MaxParticipants=4) in commitments -> MUST throw
                var outOfRangeCommitment = new FrostSigningCommitment(99, c3.HidingCommitment, c3.BindingCommitment);
                AssertThrowsCleanly(() => FrostEd25519.SignShare(pkg.KeyShares[0], n1, [c1, c2, outOfRangeCommitment], msg), seed, scale, "FROST/out-of-range-id-SignShare");

                // Tampered own commitment in SignShare -> MUST throw
                var tamperedC1 = new FrostSigningCommitment(c1.Identifier, FlipSingleBit(rng, c1.HidingCommitment), c1.BindingCommitment);
                AssertThrowsCleanly(() => FrostEd25519.SignShare(pkg.KeyShares[0], n1, [tamperedC1, c2, c3], msg), seed, scale, "FROST/tampered-own-commitment");

                // Valid SignShare for all 3 participants
                var s1 = FrostEd25519.SignShare(pkg.KeyShares[0], n1, validCommitments, msg);
                var s2 = FrostEd25519.SignShare(pkg.KeyShares[1], n2, validCommitments, msg);
                var s3 = FrostEd25519.SignShare(pkg.KeyShares[2], n3, validCommitments, msg);

                // Nonce reuse protection: second SignShare with consumed n1 MUST throw InvalidOperationException
                Assert.Throws<InvalidOperationException>(() => FrostEd25519.SignShare(pkg.KeyShares[0], n1, validCommitments, msg));

                // Valid aggregation succeeds
                var validSig = FrostEd25519.Aggregate(validCommitments, [s1, s2, s3], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 3);
                Assert.True(FrostEd25519.Verify(msg, validSig, pkg.GroupPublicKey));

                // Below-threshold Aggregate (2 < minSigners 3)
                AssertThrowsCleanly(() => FrostEd25519.Aggregate([c1, c2], [s1, s2], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/below-threshold-Aggregate");

                // Duplicate participant IDs in Aggregate (commitments, signatureShares, verificationShares)
                AssertThrowsCleanly(() => FrostEd25519.Aggregate([c1, c1, c2], [s1, s2, s3], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/dup-commitments-Aggregate");
                AssertThrowsCleanly(() => FrostEd25519.Aggregate(validCommitments, [s1, s1, s2], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/dup-sigshares-Aggregate");
                AssertThrowsCleanly(() => FrostEd25519.Aggregate(validCommitments, [s1, s2, s3], pkg.GroupPublicKey, [pkg.VerificationShares[0], pkg.VerificationShares[0], pkg.VerificationShares[1], pkg.VerificationShares[2]], msg, minSigners: 3), seed, scale, "FROST/dup-vershares-Aggregate");

                // Wrong group public key in VerifySignatureShare and Aggregate
                Assert.False(FrostEd25519.VerifySignatureShare(pkg.VerificationShares[0], c1, s1, validCommitments, wrongGroupPk, msg));
                AssertThrowsCleanly(() => FrostEd25519.Aggregate(validCommitments, [s1, s2, s3], wrongGroupPk, pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/wrong-group-pk");
                AssertThrowsCleanly(() => FrostEd25519.Aggregate(validCommitments, [s1, s2, s3], new byte[32], pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/zero-group-pk");

                // Tampered partial signature & tampered commitment (hiding and binding)
                var badS2 = new FrostSignatureShare(s2.Identifier, FlipSingleBit(rng, s2.Share));
                Assert.False(FrostEd25519.VerifySignatureShare(pkg.VerificationShares[1], c2, badS2, validCommitments, pkg.GroupPublicKey, msg));
                AssertThrowsCleanly(() => FrostEd25519.Aggregate(validCommitments, [s1, badS2, s3], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/tampered-share");

                var badHidingC2 = new FrostSigningCommitment(c2.Identifier, FlipSingleBit(rng, c2.HidingCommitment), c2.BindingCommitment);
                Assert.False(FrostEd25519.VerifySignatureShare(pkg.VerificationShares[1], badHidingC2, s2, [c1, badHidingC2, c3], pkg.GroupPublicKey, msg));
                AssertThrowsCleanly(() => FrostEd25519.Aggregate([c1, badHidingC2, c3], [s1, s2, s3], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/tampered-hiding-commitment");

                var badBindingC2 = new FrostSigningCommitment(c2.Identifier, c2.HidingCommitment, FlipSingleBit(rng, c2.BindingCommitment));
                Assert.False(FrostEd25519.VerifySignatureShare(pkg.VerificationShares[1], badBindingC2, s2, [c1, badBindingC2, c3], pkg.GroupPublicKey, msg));

                // Non-canonical signature share >= L and all-zero signature share
                var nonCanonicalShare = new FrostSignatureShare(s1.Identifier, Ed25519OrderLe);
                Assert.False(FrostEd25519.VerifySignatureShare(pkg.VerificationShares[0], c1, nonCanonicalShare, validCommitments, pkg.GroupPublicKey, msg));
                AssertThrowsCleanly(() => FrostEd25519.Aggregate(validCommitments, [nonCanonicalShare, s2, s3], pkg.GroupPublicKey, pkg.VerificationShares, msg, minSigners: 3), seed, scale, "FROST/non-canonical-share");

                var zeroShare = new FrostSignatureShare(s1.Identifier, new byte[32]);
                Assert.False(FrostEd25519.VerifySignatureShare(pkg.VerificationShares[0], c1, zeroShare, validCommitments, pkg.GroupPublicKey, msg));
            }
        }
    }

    [Trait("Category", TestCategories.SECURITY)]
    public sealed class ShamirAndRatchetProtocolChaosTests
    {
        [Fact]
        public void Protocol_ShamirSecretSharing_StateMachineChaos_RejectsMalformedAndCorruptedShares()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x4002);
            var shamir = new ShamirSecretSharing();

            // Invalid Split parameters
            Assert.Throws<ArgumentException>(() => shamir.Split([], 2, 3));
            Assert.Throws<ArgumentException>(() => shamir.Split([1, 2, 3], 1, 3));
            Assert.Throws<ArgumentException>(() => shamir.Split([1, 2, 3], 4, 3));
            Assert.Throws<ArgumentException>(() => shamir.Split([1, 2, 3], 2, 256));

            // x = 0 share MUST be rejected in constructor and via default(Share) struct in Reconstruct
            Assert.Throws<ArgumentException>(() => new ShamirSecretSharing.Share(0, [1, 2, 3]));
            Assert.Throws<ArgumentNullException>(() => new ShamirSecretSharing.Share(1, null!));

            for (var iter = 0; iter < 35 * scale; iter++)
            {
                var threshold = rng.Next(2, 6);
                var shareCount = rng.Next(threshold, 10);
                var secretLen = iter == 0 ? 1 : rng.Next(16, 65);
                var secret = RandomBytes(rng, secretLen);

                var shares = shamir.Split(secret, threshold, shareCount);

                // Pick a random threshold-sized subset and verify exact reconstruction
                var indices = Enumerable.Range(0, shareCount).OrderBy(_ => rng.Next()).Take(threshold).ToArray();
                var subset = indices.Select(idx => shares[idx]).ToArray();
                Assert.Equal(secret, shamir.Reconstruct(subset, threshold));

                // 1. Duplicate x-coordinates MUST throw ArgumentException (never DivideByZeroException!)
                var dupShares = (ShamirSecretSharing.Share[])subset.Clone();
                dupShares[^1] = dupShares[0].Clone();
                Assert.Throws<ArgumentException>(() => shamir.Reconstruct(dupShares, threshold));

                // 2. Uninitialized default(Share) (x = 0) MUST throw ArgumentException
                var withZeroX = (ShamirSecretSharing.Share[])subset.Clone();
                withZeroX[^1] = default;
                Assert.Throws<ArgumentException>(() => shamir.Reconstruct(withZeroX, threshold));

                // 3. Wrong share lengths (shorter, longer, empty) MUST throw ArgumentException
                var wrongLenShares = (ShamirSecretSharing.Share[])subset.Clone();
                wrongLenShares[^1] = new ShamirSecretSharing.Share(wrongLenShares[^1].Index, new byte[secretLen + 1]);
                Assert.Throws<ArgumentException>(() => shamir.Reconstruct(wrongLenShares, threshold));

                var emptyDataShares = (ShamirSecretSharing.Share[])subset.Clone();
                emptyDataShares[^1] = new ShamirSecretSharing.Share(emptyDataShares[^1].Index, []);
                Assert.Throws<ArgumentException>(() => shamir.Reconstruct(emptyDataShares, threshold));

                // 4. Fewer than threshold shares
                Assert.Throws<ArgumentException>(() => shamir.Reconstruct(subset.AsSpan(0, threshold - 1), threshold));
                Assert.Throws<ArgumentException>(() => shamir.Reconstruct(subset.AsSpan(0, 1)));

                if (threshold >= 3 && secretLen >= 16)
                {
                    // Interpolating fewer than threshold shares without explicit threshold yields random garbage != secret
                    var underThreshold = shamir.Reconstruct(subset.AsSpan(0, threshold - 1));
                    Assert.NotEqual(secret, underThreshold);
                }

                // 5. Corrupted share byte: single-bit flip changes reconstructed secret (never crashes)
                var corrupted = subset.Select(s => s.Clone()).ToArray();
                var targetIdx = rng.Next(corrupted.Length);
                var targetByte = rng.Next(secretLen);
                corrupted[targetIdx].Data[targetByte] ^= (byte)(1 << rng.Next(8));
                var badReconstructed = shamir.Reconstruct(corrupted, threshold);
                Assert.NotEqual(secret, badReconstructed);
            }
        }

        [Fact]
        public void Protocol_DoubleRatchet_StateMachineChaos_RejectsReplayFloodDoSAndTampering()
        {
            var seed = GetSeed();
            var scale = GetScale();
            var rng = new Random(seed ^ 0x4003);
            var curve = new Curve25519Core();

            var sharedSecret = RandomBytes(rng, 32);
            var bobSk = curve.GeneratePrivateKey();
            var bobPk = curve.DerivePublicKey(bobSk);
            var sessionCtx = "HeroCrypt-Chaos-DR-Session"u8.ToArray();
            const int maxSkipped = 16;

            using var alice = DoubleRatchetSession.CreateInitiator(sharedSecret, bobPk, sessionCtx, maxSkippedKeys: maxSkipped);
            using var bob = DoubleRatchetSession.CreateResponder(sharedSecret, bobSk, sessionCtx, maxSkippedKeys: maxSkipped);

            // Initial handshake turn (Alice -> Bob -> Alice)
            var initMsg = alice.Encrypt("init-hello"u8, "aad-init"u8);
            Assert.Equal("init-hello"u8.ToArray(), bob.Decrypt(initMsg, "aad-init"u8));

            // 1. Replay of already-decrypted in-order message MUST fail and leave session intact
            Assert.Throws<CryptographicException>(() => bob.Decrypt(initMsg, "aad-init"u8));

            var bobReply = bob.Encrypt("bob-ack"u8, "aad-ack"u8);
            Assert.Equal("bob-ack"u8.ToArray(), alice.Decrypt(bobReply, "aad-ack"u8));
            Assert.Throws<CryptographicException>(() => alice.Decrypt(bobReply, "aad-ack"u8));

            // 2. Out-of-order delivery within budget (12 messages decrypted in chaotic shuffled order)
            const int burstSize = 12;
            var burstPlaintexts = new byte[burstSize][];
            var burstMessages = new DoubleRatchetMessage[burstSize];
            for (var i = 0; i < burstSize; i++)
            {
                burstPlaintexts[i] = RandomBytes(rng, 24 + i);
                burstMessages[i] = alice.Encrypt(burstPlaintexts[i], "burst-aad"u8);
            }

            var shuffledOrder = Enumerable.Range(0, burstSize).OrderBy(_ => rng.Next()).ToArray();
            foreach (var idx in shuffledOrder)
            {
                var decrypted = bob.Decrypt(burstMessages[idx], "burst-aad"u8);
                Assert.Equal(burstPlaintexts[idx], decrypted);
            }

            // Replay of previously skipped out-of-order messages MUST all fail
            foreach (var idx in shuffledOrder)
            {
                Assert.Throws<CryptographicException>(() => bob.Decrypt(burstMessages[idx], "burst-aad"u8));
            }

            // 3. Out-of-order flood exceeding maxSkippedKeys budget (maxSkipped = 16)
            // Send 20 messages from Bob to Alice, try decrypting the 20th first (gap = 19 > 16)
            var floodMsgs = new DoubleRatchetMessage[20];
            var floodPts = new byte[20][];
            for (var i = 0; i < floodMsgs.Length; i++)
            {
                floodPts[i] = RandomBytes(rng, 16);
                floodMsgs[i] = bob.Encrypt(floodPts[i]);
            }

            Assert.Throws<CryptographicException>(() => alice.Decrypt(floodMsgs[19]));

            // Verify Alice's state was NOT corrupted by the rejected flood message: message 0 still decrypts!
            Assert.Equal(floodPts[0], alice.Decrypt(floodMsgs[0]));
            for (var i = 1; i < floodMsgs.Length; i++)
            {
                Assert.Equal(floodPts[i], alice.Decrypt(floodMsgs[i]));
            }

            // 4. Huge skipped-message-count header DoS (MessageNumber & PreviousChainLength attacks)
            var probeMsg = alice.Encrypt("probe-dos"u8);
            var probeBytes = probeMsg.ToBytes();
            var freshPk = curve.DerivePublicKey(curve.GeneratePrivateKey());

            uint[] dosCounts = [uint.MaxValue, uint.MaxValue - 1, 10_000_000u, 1_000_000u, maxSkipped + 1];
            var sw = Stopwatch.StartNew();
            foreach (var hugeCount in dosCounts)
            {
                // Forge huge MessageNumber on current ratchet key
                var forgedMsgNum = (byte[])probeBytes.Clone();
                BinaryPrimitives.WriteUInt32BigEndian(forgedMsgNum.AsSpan(37, 4), hugeCount);
                var parsedMsgNum = DoubleRatchetMessage.FromBytes(forgedMsgNum);
                Assert.Throws<CryptographicException>(() => bob.Decrypt(parsedMsgNum));

                // Forge huge PreviousChainLength with a fresh ratchet public key (triggers DH ratchet + SkipKeys on old chain)
                var forgedPrevLen = (byte[])probeBytes.Clone();
                freshPk.CopyTo(forgedPrevLen.AsSpan(1, 32));
                BinaryPrimitives.WriteUInt32BigEndian(forgedPrevLen.AsSpan(33, 4), hugeCount);
                BinaryPrimitives.WriteUInt32BigEndian(forgedPrevLen.AsSpan(37, 4), 0u);
                var parsedPrevLen = DoubleRatchetMessage.FromBytes(forgedPrevLen);
                Assert.Throws<CryptographicException>(() => bob.Decrypt(parsedPrevLen));
            }

            sw.Stop();
            Assert.True(sw.ElapsedMilliseconds < 1000, $"[DoubleRatchet] Header DoS rejection took too long: {sw.ElapsedMilliseconds}ms (seed=0x{seed:X8}, scale={scale}).");

            // 5. Chaos mutations of ciphertext, tag, nonce, header fields, version, ratchet public key, and AAD
            for (var i = 0; i < 20 * scale; i++)
            {
                var mutated = FlipSingleBit(rng, probeBytes);
                AssertThrowsCleanly(() =>
                {
                    var parsed = DoubleRatchetMessage.FromBytes(mutated);
                    _ = bob.Decrypt(parsed);
                }, seed, scale, $"DoubleRatchet/wire-flip-{i}");
            }

            // Wrong AAD on genuine message
            Assert.Throws<CryptographicException>(() => bob.Decrypt(probeMsg, "wrong-aad"u8));

            // Low-order / non-canonical ratchet public keys & truncated/version-corrupted wire bytes
            var badVersion = (byte[])probeBytes.Clone();
            badVersion[0] = 2;
            Assert.Throws<ArgumentException>(() => DoubleRatchetMessage.FromBytes(badVersion));

            var nonCanonicalPk = (byte[])probeBytes.Clone();
            nonCanonicalPk.AsSpan(1, 32).Fill(0xFF);
            Assert.Throws<ArgumentException>(() => DoubleRatchetMessage.FromBytes(nonCanonicalPk));

            var zeroRatchetPk = (byte[])probeBytes.Clone();
            zeroRatchetPk.AsSpan(1, 32).Clear();
            AssertThrowsCleanly(() =>
            {
                var parsed = DoubleRatchetMessage.FromBytes(zeroRatchetPk);
                _ = bob.Decrypt(parsed);
            }, seed, scale, "DoubleRatchet/zero-ratchet-pk");

            Assert.Throws<ArgumentException>(() => DoubleRatchetMessage.FromBytes(probeBytes[..68]));
            Assert.Throws<ArgumentException>(() => DoubleRatchetMessage.FromBytes([]));

            // After ALL adversarial attacks, genuine probeMsg MUST still decrypt cleanly!
            Assert.Equal("probe-dos"u8.ToArray(), bob.Decrypt(probeMsg));
        }
    }

    private static byte[] GenerateValidScalar(Random rng, int coordLen, int curveBits)
    {
        var scalar = new byte[coordLen];
        do
        {
            rng.NextBytes(scalar);
        }
        while (!NistCurveMath.IsValidPrivateScalar(scalar, curveBits));

        return scalar;
    }
}
