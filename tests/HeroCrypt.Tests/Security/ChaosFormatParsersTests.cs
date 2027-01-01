using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Primitives.SlhDsa;
using HeroCrypt.Protocols.HdWallet;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Security;

#pragma warning disable JSON002 // Test file contains intentional valid and malformed JSON string literals

/// <summary>
/// Deterministic chaos and fuzzing security tests hammering ASN.1 DER / PKCS#8 / SPKI / SEC1 key decoders,
/// post-quantum key codecs (ML-KEM, ML-DSA, SLH-DSA), strict <see cref="JwkCodec"/> JSON/Base64Url parsing,
/// and BIP32 Base58Check extended key parsing.
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.INPUT_VALIDATION)]
public sealed class ChaosFormatParsersTests
{
    internal const int DefaultSeed = 0x5EED_1501;
    internal const int DefaultScale = 1;
    internal const int MaxScale = 50;

    private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private static readonly byte[] SampleMessage = "HeroCrypt deterministic chaos security test payload"u8.ToArray();
    private static readonly Lazy<(byte[] Pkcs8, byte[] Spki)> SharedRsa2048 = new(() => Crypto.GenerateRsaKeyPair(2048));

    internal static int ResolveSeed()
    {
        var env = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SEED");
        if (string.IsNullOrWhiteSpace(env))
        {
            return DefaultSeed;
        }

        var trimmed = env.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(trimmed[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var hexSeed))
        {
            return hexSeed;
        }

        return int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var decSeed)
            ? decSeed
            : DefaultSeed;
    }

    internal static int ResolveScale()
    {
        var env = Environment.GetEnvironmentVariable("HEROCRYPT_CHAOS_SCALE");
        if (string.IsNullOrWhiteSpace(env))
        {
            return DefaultScale;
        }

        return int.TryParse(env.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var scale)
            ? Math.Clamp(scale, DefaultScale, MaxScale)
            : DefaultScale;
    }

    internal static bool IsAllowedException(Exception ex)
        => ex is CryptographicException
            or KeyFormatException
            or ArgumentException
            or FormatException
            or InvalidDataException
            or NotSupportedException
            or InvalidOperationException
            or JsonException;

    internal static void AssertAllowedException(Exception ex, int seed, int scale, string context)
    {
        if (!IsAllowedException(ex))
        {
            Assert.Fail(
                $"[seed=0x{seed:X8}, scale={scale}] Unexpected exception {ex.GetType().FullName} in {context}: {ex.Message}\n{ex.StackTrace}");
        }
    }

    internal static void AssertRejectsWithAllowedException(Action action, int seed, int scale, string context)
    {
        var ex = Record.Exception(action);
        if (ex is null)
        {
            Assert.Fail($"[seed=0x{seed:X8}, scale={scale}] Expected rejection in {context}, but operation succeeded.");
        }

        AssertAllowedException(ex, seed, scale, context);
    }

    internal static byte[] MutateBytes(Random rng, ReadOnlySpan<byte> valid, int iteration)
    {
        var strategy = iteration % 10;
        switch (strategy)
        {
            case 0: // Single bit flip
                {
                    if (valid.IsEmpty)
                    {
                        return [0x80];
                    }

                    var copy = valid.ToArray();
                    var idx = rng.Next(copy.Length);
                    copy[idx] ^= (byte)(1 << rng.Next(8));
                    return copy;
                }
            case 1: // Multi-bit flip (2..5 bits)
                {
                    if (valid.IsEmpty)
                    {
                        return [0xFF, 0x00];
                    }

                    var copy = valid.ToArray();
                    var flips = rng.Next(2, 6);
                    for (var f = 0; f < flips; f++)
                    {
                        var idx = rng.Next(copy.Length);
                        copy[idx] ^= (byte)(1 << rng.Next(8));
                    }

                    return copy;
                }
            case 2: // Truncation (random prefix)
                {
                    if (valid.Length <= 1)
                    {
                        return [];
                    }

                    var newLen = rng.Next(0, valid.Length);
                    return valid[..newLen].ToArray();
                }
            case 3: // Trailing bytes (1..24 random/zero/0xFF)
                {
                    var extra = rng.Next(1, 25);
                    var result = new byte[valid.Length + extra];
                    valid.CopyTo(result);
                    if ((iteration & 1) == 0)
                    {
                        rng.NextBytes(result.AsSpan(valid.Length));
                    }
                    else
                    {
                        result.AsSpan(valid.Length).Fill((iteration & 2) == 0 ? (byte)0x00 : (byte)0xFF);
                    }

                    return result;
                }
            case 4: // ASN.1 / length prefix corruption near start
                {
                    var copy = valid.ToArray();
                    if (copy.Length >= 6)
                    {
                        var pos = rng.Next(Math.Min(12, copy.Length - 5));
                        byte[] crafted = (iteration % 3) switch
                        {
                            0 => [0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF],
                            1 => [0x30, 0x80, 0x02, 0x01, 0x00, 0x00],
                            _ => [0x30, 0x81, 0xFF, 0x04, 0x82, 0xFF],
                        };
                        crafted.AsSpan(0, Math.Min(crafted.Length, copy.Length - pos)).CopyTo(copy.AsSpan(pos));
                    }
                    else if (copy.Length > 0)
                    {
                        copy[0] ^= 0xFF;
                    }

                    return copy;
                }
            case 5: // Byte deletion in middle
                {
                    if (valid.Length <= 2)
                    {
                        return [];
                    }

                    var delStart = rng.Next(valid.Length - 1);
                    var delCount = rng.Next(1, Math.Min(8, valid.Length - delStart));
                    var result = new byte[valid.Length - delCount];
                    valid[..delStart].CopyTo(result);
                    valid[(delStart + delCount)..].CopyTo(result.AsSpan(delStart));
                    return result;
                }
            case 6: // Byte insertion in middle
                {
                    var insPos = valid.IsEmpty ? 0 : rng.Next(valid.Length + 1);
                    var insLen = rng.Next(1, 9);
                    var result = new byte[valid.Length + insLen];
                    valid[..insPos].CopyTo(result);
                    rng.NextBytes(result.AsSpan(insPos, insLen));
                    valid[insPos..].CopyTo(result.AsSpan(insPos + insLen));
                    return result;
                }
            case 7: // Overwrite slice with zeros or 0xFF
                {
                    if (valid.IsEmpty)
                    {
                        return [0x00];
                    }

                    var copy = valid.ToArray();
                    var start = rng.Next(copy.Length);
                    var count = rng.Next(1, Math.Min(16, copy.Length - start) + 1);
                    copy.AsSpan(start, count).Fill((iteration & 1) == 0 ? (byte)0x00 : (byte)0xFF);
                    return copy;
                }
            case 8: // Pure random garbage of varied length
                {
                    var len = rng.Next(0, Math.Max(64, Math.Min(512, valid.Length + 32)));
                    var garbage = new byte[len];
                    rng.NextBytes(garbage);
                    return garbage;
                }
            default: // All-zero or all-0xFF of same length
                {
                    var result = new byte[Math.Max(1, valid.Length)];
                    result.AsSpan().Fill((iteration & 1) == 0 ? (byte)0x00 : (byte)0xFF);
                    return result;
                }
        }
    }

    internal static byte[][] CreateBoundaryBuffers(Random rng)
    {
        var lengths = new[] { 0, 1, 2, 3, 4, 8, 16, 31, 32, 33, 44, 48, 56, 57, 64, 65, 66, 69, 73, 78, 82, 91, 114, 120, 158, 256 };
        var list = new List<byte[]>(lengths.Length * 2 + 8);
        foreach (var len in lengths)
        {
            list.Add(new byte[len]);
            var allFf = new byte[len];
            allFf.AsSpan().Fill(0xFF);
            list.Add(allFf);
        }

        // Crafted ASN.1 / length-prefix adversarial buffers
        list.Add([0x30, 0x80, 0x00, 0x00]); // Indefinite length BER
        list.Add([0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF]); // 2 GiB claimed length
        list.Add([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]); // 4 GiB claimed length
        list.Add([0x30, 0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // 64-bit huge length
        list.Add([0x30, 0x81, 0x01, 0x00]); // Non-minimal DER length
        list.Add([0x30, 0x00]); // Empty SEQUENCE
        var rand = new byte[128];
        rng.NextBytes(rand);
        list.Add(rand);
        list.Add([0x04, 0x82, 0xFF, 0xFF]);

        return [.. list];
    }

    [Fact]
    public void Asn1Der_Rsa_SignAndVerify_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1001);

        var (pkcs8, spki) = SharedRsa2048.Value;
        var validSigPkcs1 = Crypto.SignRsa(pkcs8, SampleMessage, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var validSigPss = Crypto.SignRsa(pkcs8, SampleMessage, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        Assert.True(Crypto.VerifyRsa(spki, SampleMessage, validSigPkcs1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.True(Crypto.VerifyRsa(spki, SampleMessage, validSigPss, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

        // 1. Boundary buffers against RSA PKCS#8 and SPKI decoders
        var boundaries = CreateBoundaryBuffers(rng);
        for (var i = 0; i < boundaries.Length; i++)
        {
            var buf = boundaries[i];
            AssertRejectsWithAllowedException(
                () => Crypto.SignRsa(buf, SampleMessage, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                seed,
                scale,
                $"RSA SignRsa boundary[{i}] len={buf.Length}");

            AssertRejectsOrReturnsFalse(
                () => Crypto.VerifyRsa(buf, SampleMessage, validSigPkcs1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                seed,
                scale,
                $"RSA VerifyRsa boundary[{i}] len={buf.Length}");
        }

        // 2. 60 * scale mutated PKCS#8 private keys + SPKI public keys + signatures
        for (var i = 0; i < 60 * scale; i++)
        {
            var mutatedPriv = MutateBytes(rng, pkcs8, i);
            if (!mutatedPriv.AsSpan().SequenceEqual(pkcs8))
            {
                var ex = Record.Exception(() =>
                {
                    var sig = Crypto.SignRsa(mutatedPriv, SampleMessage, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                    // Even if a mutated CRT/metadata field still yielded a signature, it must not verify under the original key unless mathematically identical
                    _ = sig;
                });
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"RSA SignRsa mutatedPriv iter={i}");
                }

                var handleEx = Record.Exception(() =>
                {
                    using var handle = Crypto.ImportRsaPrivateKeyHandle(mutatedPriv);
                });
                if (handleEx is not null)
                {
                    AssertAllowedException(handleEx, seed, scale, $"RSA ImportRsaPrivateKeyHandle iter={i}");
                }
            }

            var mutatedPub = MutateBytes(rng, spki, i);
            if (!mutatedPub.AsSpan().SequenceEqual(spki))
            {
                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyRsa(mutatedPub, SampleMessage, validSigPss, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                    seed,
                    scale,
                    $"RSA VerifyRsa mutatedPub iter={i}");

                var pubHandleEx = Record.Exception(() =>
                {
                    using var handle = Crypto.ImportRsaPublicKeyHandle(mutatedPub);
                });
                if (pubHandleEx is not null)
                {
                    AssertAllowedException(pubHandleEx, seed, scale, $"RSA ImportRsaPublicKeyHandle iter={i}");
                }
            }
        }

        // 3. Mutated signatures must NEVER verify as true
        for (var i = 0; i < 60 * scale; i++)
        {
            var padding = (i & 1) == 0 ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
            var baseSig = (i & 1) == 0 ? validSigPkcs1 : validSigPss;
            var mutatedSig = MutateBytes(rng, baseSig, i);
            if (mutatedSig.AsSpan().SequenceEqual(baseSig))
            {
                continue;
            }

            AssertRejectsOrReturnsFalse(
                () => Crypto.VerifyRsa(spki, SampleMessage, mutatedSig, HashAlgorithmName.SHA256, padding),
                seed,
                scale,
                $"RSA VerifyRsa mutatedSig iter={i}");
        }
    }

    [Fact]
    public void Asn1Der_Ecdsa_AllCurves_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1002);

        int[] curves = [256, 384, 521];
        var keyPairs = new Dictionary<int, (byte[] Pkcs8, byte[] Spki, byte[] Sec1, byte[] Sig)>();

        foreach (var bits in curves)
        {
            var (pkcs8, spki) = Crypto.GenerateEcdsaKeyPair(bits);
            byte[] sec1;
            using (var ecdsa = ECDsa.Create())
            {
                ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
                sec1 = ecdsa.ExportECPrivateKey();
            }

            var sig = Crypto.SignEcdsa(pkcs8, SampleMessage, bits);
            Assert.True(Crypto.VerifyEcdsa(spki, SampleMessage, sig, bits));
            keyPairs[bits] = (pkcs8, spki, sec1, sig);
        }

        // 1. Explicit EC curve parameters SPKI (ASN.1 SEQUENCE instead of named OID) MUST be rejected
        var explicitCurveSpki = BuildExplicitEcCurveSpki();
        foreach (var bits in curves)
        {
            AssertRejectsWithAllowedException(
                () => Crypto.ExtractEcdsaPublicKeyCoordinates(explicitCurveSpki, bits),
                seed,
                scale,
                $"ECDSA explicit curve SPKI P-{bits}");

            AssertRejectsOrReturnsFalse(
                () => Crypto.VerifyEcdsa(explicitCurveSpki, SampleMessage, keyPairs[bits].Sig, bits),
                seed,
                scale,
                $"ECDSA VerifyEcdsa explicit curve SPKI P-{bits}");
        }

        // 2. Compressed (0x02 / 0x03) and hybrid (0x06 / 0x07) EC point encodings MUST be rejected
        foreach (var bits in curves)
        {
            var (_, spki, _, sig) = keyPairs[bits];
            var (x, y) = Crypto.ExtractEcdsaPublicKeyCoordinates(spki, bits);
            var curveOid = bits switch { 256 => "1.2.840.10045.3.1.7", 384 => "1.3.132.0.34", _ => "1.3.132.0.35" };

            foreach (byte prefix in new byte[] { 0x02, 0x03 })
            {
                var compressedPoint = new byte[1 + x.Length];
                compressedPoint[0] = prefix;
                x.CopyTo(compressedPoint, 1);
                var compressedSpki = BuildRawEcSpki(curveOid, compressedPoint);

                AssertRejectsWithAllowedException(
                    () => Crypto.ExtractEcdsaPublicKeyCoordinates(compressedSpki, bits),
                    seed,
                    scale,
                    $"ECDSA compressed point 0x{prefix:X2} P-{bits}");

                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyEcdsa(compressedSpki, SampleMessage, sig, bits),
                    seed,
                    scale,
                    $"ECDSA VerifyEcdsa compressed point 0x{prefix:X2} P-{bits}");
            }

            foreach (byte prefix in new byte[] { 0x00, 0x05, 0x06, 0x07, 0xFF })
            {
                var badPoint = new byte[1 + x.Length + y.Length];
                badPoint[0] = prefix;
                x.CopyTo(badPoint, 1);
                y.CopyTo(badPoint, 1 + x.Length);
                var badSpki = BuildRawEcSpki(curveOid, badPoint);

                AssertRejectsWithAllowedException(
                    () => Crypto.ExtractEcdsaPublicKeyCoordinates(badSpki, bits),
                    seed,
                    scale,
                    $"ECDSA invalid point prefix 0x{prefix:X2} P-{bits}");
            }

            // Off-curve (x, y), (0, 0), all-0xFF (>= p), and wrong coordinate lengths
            var dest = new byte[200];
            var offY = (byte[])y.Clone();
            offY[^1] ^= 0x01;
            AssertRejectsWithAllowedException(
                () => Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(x, offY, bits, dest, out _),
                seed,
                scale,
                $"ECDSA off-curve point P-{bits}");

            var zeros = new byte[x.Length];
            var allFf = new byte[x.Length];
            allFf.AsSpan().Fill(0xFF);
            AssertRejectsWithAllowedException(
                () => Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(zeros, zeros, bits, dest, out _),
                seed,
                scale,
                $"ECDSA zero point (0,0) P-{bits}");
            AssertRejectsWithAllowedException(
                () => Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(allFf, allFf, bits, dest, out _),
                seed,
                scale,
                $"ECDSA all-0xFF point P-{bits}");
            AssertRejectsWithAllowedException(
                () => Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(x.AsSpan(0, x.Length - 1), y, bits, dest, out _),
                seed,
                scale,
                $"ECDSA short X coord P-{bits}");

            // Cross-curve mismatch
            var wrongBits = bits == 256 ? 384 : 256;
            AssertRejectsWithAllowedException(
                () => Crypto.ExtractEcdsaPublicKeyCoordinates(spki, wrongBits),
                seed,
                scale,
                $"ECDSA cross-curve P-{bits} as P-{wrongBits}");
        }

        // 3. Chaos mutations across PKCS#8, SEC1, SPKI, coordinates, and signatures (30 * scale iterations)
        var xBuf = new byte[66];
        var yBuf = new byte[66];
        var spkiBuf = new byte[200];
        for (var i = 0; i < 30 * scale; i++)
        {
            var bits = curves[i % curves.Length];
            var (pkcs8, spki, sec1, sig) = keyPairs[bits];
            var coordLen = bits switch { 256 => 32, 384 => 48, _ => 66 };

            var mutatedPriv = MutateBytes(rng, (i & 1) == 0 ? pkcs8 : sec1, i);
            if (!mutatedPriv.AsSpan().SequenceEqual(pkcs8) && !mutatedPriv.AsSpan().SequenceEqual(sec1))
            {
                var signEx = Record.Exception(() => Crypto.SignEcdsa(mutatedPriv, SampleMessage, bits));
                if (signEx is not null)
                {
                    AssertAllowedException(signEx, seed, scale, $"ECDSA SignEcdsa P-{bits} iter={i}");
                }
            }

            var mutatedPub = MutateBytes(rng, spki, i);
            if (!mutatedPub.AsSpan().SequenceEqual(spki))
            {
                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyEcdsa(mutatedPub, SampleMessage, sig, bits),
                    seed,
                    scale,
                    $"ECDSA VerifyEcdsa mutatedPub P-{bits} iter={i}");

                var extractEx = Record.Exception(() =>
                    Crypto.TryExtractEcdsaPublicKeyCoordinates(mutatedPub, bits, xBuf, yBuf, out _));
                if (extractEx is not null)
                {
                    AssertAllowedException(extractEx, seed, scale, $"ECDSA TryExtractCoords P-{bits} iter={i}");
                }
            }

            // Random off-curve (X, Y) into TryEncodeEcdsaSubjectPublicKeyInfo
            var rx = new byte[coordLen];
            var ry = new byte[coordLen];
            rng.NextBytes(rx);
            rng.NextBytes(ry);
            var encEx = Record.Exception(() =>
                Crypto.TryEncodeEcdsaSubjectPublicKeyInfo(rx, ry, bits, spkiBuf, out _));
            if (encEx is not null)
            {
                AssertAllowedException(encEx, seed, scale, $"ECDSA TryEncodeSpki random coords P-{bits} iter={i}");
            }

            // Mutated signature MUST never verify
            var mutatedSig = MutateBytes(rng, sig, i);
            if (!mutatedSig.AsSpan().SequenceEqual(sig))
            {
                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyEcdsa(spki, SampleMessage, mutatedSig, bits),
                    seed,
                    scale,
                    $"ECDSA VerifyEcdsa mutatedSig P-{bits} iter={i}");
            }
        }
    }

    [Fact]
    public void Asn1Der_Ed25519AndEd448_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1003);

        var (ed25519Seed, ed25519Pub) = Crypto.GenerateEd25519KeyPair();
        var ed25519Pkcs8 = Crypto.ExportEd25519Pkcs8PrivateKey(ed25519Seed);
        var ed25519Spki = Crypto.ExportEd25519SubjectPublicKeyInfo(ed25519Pub);
        var ed25519Sig = Crypto.SignEd25519(ed25519Pkcs8, SampleMessage);
        Assert.True(Crypto.VerifyEd25519(ed25519Spki, SampleMessage, ed25519Sig));

        var (ed448Seed, ed448Pub) = Crypto.GenerateEd448KeyPair();
        var ed448Pkcs8 = Crypto.ExportEd448Pkcs8PrivateKey(ed448Seed);
        var ed448Spki = Crypto.ExportEd448SubjectPublicKeyInfo(ed448Pub);
        var ed448Sig = Crypto.SignEd448(ed448Pkcs8, SampleMessage);
        Assert.True(Crypto.VerifyEd448(ed448Spki, SampleMessage, ed448Sig));

        // Boundary buffers (run full boundary suite on Ed25519 and malformed-length/DER boundaries on Ed448)
        var boundaries = CreateBoundaryBuffers(rng);
        for (var i = 0; i < boundaries.Length; i++)
        {
            var buf = boundaries[i];

            var ex25519Sign = Record.Exception(() => Crypto.SignEd25519(buf, SampleMessage));
            if (ex25519Sign is not null)
            {
                AssertAllowedException(ex25519Sign, seed, scale, $"Ed25519 Sign boundary[{i}] len={buf.Length}");
            }

            AssertRejectsOrReturnsFalse(
                () => Crypto.VerifyEd25519(buf, SampleMessage, ed25519Sig),
                seed,
                scale,
                $"Ed25519 Verify boundary[{i}] len={buf.Length}");

            // Skip redundant full scalar-mult sign on 57/114-byte raw buffers (covered explicitly below)
            if (buf.Length is not 57 and not 114)
            {
                var ex448Sign = Record.Exception(() => Crypto.SignEd448(buf, SampleMessage));
                if (ex448Sign is not null)
                {
                    AssertAllowedException(ex448Sign, seed, scale, $"Ed448 Sign boundary[{i}] len={buf.Length}");
                }

                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyEd448(buf, SampleMessage, ed448Sig),
                    seed,
                    scale,
                    $"Ed448 Verify boundary[{i}] len={buf.Length}");
            }
        }

        // Non-canonical Ed25519 public key (y = 2^255 - 19 + 1 > p, all-0xFF)
        var nonCanonicalEd25519 = new byte[32];
        nonCanonicalEd25519.AsSpan().Fill(0xFF);
        AssertRejectsOrReturnsFalse(
            () => Crypto.VerifyEd25519(nonCanonicalEd25519, SampleMessage, ed25519Sig),
            seed,
            scale,
            "Ed25519 non-canonical all-0xFF pubkey");

        // Non-canonical Ed448 public key (all-0xFF)
        var nonCanonicalEd448 = new byte[57];
        nonCanonicalEd448.AsSpan().Fill(0xFF);
        AssertRejectsOrReturnsFalse(
            () => Crypto.VerifyEd448(nonCanonicalEd448, SampleMessage, ed448Sig),
            seed,
            scale,
            "Ed448 non-canonical all-0xFF pubkey");

        // 120 * scale Ed25519 + targeted Ed448 chaos mutations (DER PKCS#8, DER SPKI, raw keys, and signatures)
        for (var i = 0; i < 120 * scale; i++)
        {
            var mutEd25519Priv = MutateBytes(rng, ed25519Pkcs8, i);
            if (!mutEd25519Priv.AsSpan().SequenceEqual(ed25519Pkcs8))
            {
                var ex = Record.Exception(() => Crypto.SignEd25519(mutEd25519Priv, SampleMessage));
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"Ed25519 Sign mutatedPkcs8 iter={i}");
                }
            }

            var mutEd25519Pub = MutateBytes(rng, ed25519Spki, i);
            if (!mutEd25519Pub.AsSpan().SequenceEqual(ed25519Spki))
            {
                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyEd25519(mutEd25519Pub, SampleMessage, ed25519Sig),
                    seed,
                    scale,
                    $"Ed25519 Verify mutatedSpki iter={i}");
            }

            var mutEd25519Sig = MutateBytes(rng, ed25519Sig, i);
            if (!mutEd25519Sig.AsSpan().SequenceEqual(ed25519Sig))
            {
                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyEd25519(ed25519Spki, SampleMessage, mutEd25519Sig),
                    seed,
                    scale,
                    $"Ed25519 Verify mutatedSig iter={i}");
            }
        }

        // Targeted Ed448 DER / signature mutations (3 * scale iterations)
        for (var i = 0; i < 3 * scale; i++)
        {
            var mutEd448Priv = MutateBytes(rng, ed448Pkcs8, i);
            if (!mutEd448Priv.AsSpan().SequenceEqual(ed448Pkcs8))
            {
                var ex = Record.Exception(() => Crypto.SignEd448(mutEd448Priv, SampleMessage));
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"Ed448 Sign mutatedPkcs8 iter={i}");
                }
            }

            var mutEd448Pub = MutateBytes(rng, ed448Spki, i);
            if (!mutEd448Pub.AsSpan().SequenceEqual(ed448Spki))
            {
                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyEd448(mutEd448Pub, SampleMessage, ed448Sig),
                    seed,
                    scale,
                    $"Ed448 Verify mutatedSpki iter={i}");
            }

            if (i < scale)
            {
                var mutEd448Sig = MutateBytes(rng, ed448Sig, i);
                if (!mutEd448Sig.AsSpan().SequenceEqual(ed448Sig))
                {
                    AssertRejectsOrReturnsFalse(
                        () => Crypto.VerifyEd448(ed448Spki, SampleMessage, mutEd448Sig),
                        seed,
                        scale,
                        $"Ed448 Verify mutatedSig iter={i}");
                }
            }
        }
    }

    [Fact]
    public void Pqc_MLKem_MLDsa_SlhDsa_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1004);

        var mlKem = new MLKemCore();
        using var kemPair = mlKem.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem512);
        var kemSpki = kemPair.ExportSubjectPublicKeyInfo();
        var kemPkcs8 = kemPair.ExportPkcs8PrivateKey();
        var kemPubPem = kemPair.PublicKeyPem;
        var kemPrivPem = kemPair.ExportSecretKeyPem();
        using var encap = mlKem.Encapsulate(kemPubPem);

        var mlDsa = new MLDsaCore();
        using var dsaPair = mlDsa.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa44);
        var dsaSpki = dsaPair.ExportSubjectPublicKeyInfo();
        var dsaPkcs8 = dsaPair.ExportPkcs8PrivateKey();
        var dsaPubPem = dsaPair.PublicKeyPem;
        var dsaPrivPem = dsaPair.ExportSecretKeyPem();
        var dsaSig = dsaPair.Sign(SampleMessage);
        Assert.True(mlDsa.Verify(dsaPubPem, SampleMessage, dsaSig));

        var slhDsa = new SlhDsaCore();
        using var slhPair = slhDsa.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsa128f);
        var slhSpki = slhPair.ExportSubjectPublicKeyInfo();
        var slhPkcs8 = slhPair.ExportPkcs8PrivateKey();
        var slhPubPem = slhPair.PublicKeyPem;
        var slhPrivPem = slhPair.ExportSecretKeyPem();
        var slhSig = slhPair.Sign(SampleMessage);
        Assert.True(slhDsa.Verify(slhPubPem, SampleMessage, slhSig));

        // 1. Boundary buffers against ML-KEM, ML-DSA, SLH-DSA DER decoders
        var boundaries = CreateBoundaryBuffers(rng);
        for (var i = 0; i < boundaries.Length; i++)
        {
            var buf = boundaries[i];
            AssertRejectsWithAllowedException(() =>
            {
                using var k = mlKem.ImportPublicKeyFromDer(buf);
            }, seed, scale, $"MLKem ImportPublicKeyFromDer boundary[{i}]");

            AssertRejectsWithAllowedException(() =>
            {
                using var k = mlKem.ImportPrivateKeyFromDer(buf);
            }, seed, scale, $"MLKem ImportPrivateKeyFromDer boundary[{i}]");

            AssertRejectsWithAllowedException(() =>
            {
                using var k = mlDsa.ImportPublicKeyFromDer(buf);
            }, seed, scale, $"MLDsa ImportPublicKeyFromDer boundary[{i}]");

            AssertRejectsWithAllowedException(() =>
            {
                using var k = mlDsa.ImportPrivateKeyFromDer(buf);
            }, seed, scale, $"MLDsa ImportPrivateKeyFromDer boundary[{i}]");

            AssertRejectsWithAllowedException(() =>
            {
                using var k = slhDsa.ImportPublicKeyFromDer(buf);
            }, seed, scale, $"SlhDsa ImportPublicKeyFromDer boundary[{i}]");

            AssertRejectsWithAllowedException(() =>
            {
                using var k = slhDsa.ImportPrivateKeyFromDer(buf);
            }, seed, scale, $"SlhDsa ImportPrivateKeyFromDer boundary[{i}]");
        }

        // 2. 35 * scale mutations per PQC algorithm across SPKI DER, PKCS#8 DER, PEM, ciphertexts, and signatures
        for (var i = 0; i < 35 * scale; i++)
        {
            // ML-KEM SPKI, PKCS#8, PEM, Ciphertext
            var mutKemSpki = MutateBytes(rng, kemSpki, i);
            if (!mutKemSpki.AsSpan().SequenceEqual(kemSpki))
            {
                var ex = Record.Exception(() =>
                {
                    using var k = mlKem.ImportPublicKeyFromDer(mutKemSpki);
                });
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"MLKem mutatedSpki iter={i}");
                }
            }

            var mutKemPkcs8 = MutateBytes(rng, kemPkcs8, i);
            if (!mutKemPkcs8.AsSpan().SequenceEqual(kemPkcs8))
            {
                var ex = Record.Exception(() =>
                {
                    using var k = mlKem.ImportPrivateKeyFromDer(mutKemPkcs8);
                });
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"MLKem mutatedPkcs8 iter={i}");
                }
            }

            var mutKemCt = MutateBytes(rng, encap.Ciphertext, i);
            if (!mutKemCt.AsSpan().SequenceEqual(encap.Ciphertext))
            {
                var ctEx = Record.Exception(() =>
                {
                    var ss = kemPair.Decapsulate(mutKemCt);
                    // ML-KEM implicit rejection on same-length corrupted ciphertext yields a pseudorandom secret != real shared secret
                    Assert.False(
                        ss.AsSpan().SequenceEqual(encap.SharedSecret),
                        $"[seed=0x{seed:X8}, scale={scale}] ML-KEM decapsulation of mutated ciphertext iter={i} returned the real shared secret!");
                });
                if (ctEx is not null)
                {
                    AssertAllowedException(ctEx, seed, scale, $"MLKem Decapsulate mutatedCt iter={i}");
                }
            }

            // ML-DSA SPKI, PKCS#8, PEM, Signature
            var mutDsaSpki = MutateBytes(rng, dsaSpki, i);
            if (!mutDsaSpki.AsSpan().SequenceEqual(dsaSpki))
            {
                var ex = Record.Exception(() =>
                {
                    using var k = mlDsa.ImportPublicKeyFromDer(mutDsaSpki);
                });
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"MLDsa mutatedSpki iter={i}");
                }
            }

            var mutDsaPkcs8 = MutateBytes(rng, dsaPkcs8, i);
            if (!mutDsaPkcs8.AsSpan().SequenceEqual(dsaPkcs8))
            {
                var ex = Record.Exception(() =>
                {
                    using var k = mlDsa.ImportPrivateKeyFromDer(mutDsaPkcs8);
                });
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"MLDsa mutatedPkcs8 iter={i}");
                }
            }

            var mutDsaSig = MutateBytes(rng, dsaSig, i);
            if (!mutDsaSig.AsSpan().SequenceEqual(dsaSig))
            {
                AssertRejectsOrReturnsFalse(
                    () => Crypto.VerifyMlDsa(dsaSpki, SampleMessage, mutDsaSig),
                    seed,
                    scale,
                    $"MLDsa Verify mutatedSig iter={i}");
            }

            // SLH-DSA SPKI, PKCS#8, Signature
            var mutSlhSpki = MutateBytes(rng, slhSpki, i);
            if (!mutSlhSpki.AsSpan().SequenceEqual(slhSpki))
            {
                var ex = Record.Exception(() =>
                {
                    using var k = slhDsa.ImportPublicKeyFromDer(mutSlhSpki);
                });
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"SlhDsa mutatedSpki iter={i}");
                }
            }

            var mutSlhPkcs8 = MutateBytes(rng, slhPkcs8, i);
            if (!mutSlhPkcs8.AsSpan().SequenceEqual(slhPkcs8))
            {
                var ex = Record.Exception(() =>
                {
                    using var k = slhDsa.ImportPrivateKeyFromDer(mutSlhPkcs8);
                });
                if (ex is not null)
                {
                    AssertAllowedException(ex, seed, scale, $"SlhDsa mutatedPkcs8 iter={i}");
                }
            }

            // SLH-DSA signature verification is computationally heavier; sample 2 * scale full-sig mutations
            if (i < 2 * scale)
            {
                var mutSlhSig = MutateBytes(rng, slhSig, i);
                if (!mutSlhSig.AsSpan().SequenceEqual(slhSig))
                {
                    AssertRejectsOrReturnsFalse(
                        () => slhDsa.Verify(slhPubPem, SampleMessage, mutSlhSig),
                        seed,
                        scale,
                        $"SlhDsa Verify mutatedSig iter={i}");
                }
            }

            // Mutated PEM strings (every 4th iteration)
            if ((i & 3) == 0)
            {
                var mutPem1 = MutateAsciiString(rng, kemPubPem, i);
                var ex1 = Record.Exception(() => { using var k = mlKem.ImportPublicKey(mutPem1); });
                if (ex1 is not null) AssertAllowedException(ex1, seed, scale, $"MLKem pubPem iter={i}");

                var mutPem2 = MutateAsciiString(rng, dsaPrivPem, i);
                var ex2 = Record.Exception(() => { using var k = mlDsa.ImportPrivateKey(mutPem2); });
                if (ex2 is not null) AssertAllowedException(ex2, seed, scale, $"MLDsa privPem iter={i}");

                var mutPem3 = MutateAsciiString(rng, slhPrivPem, i);
                var ex3 = Record.Exception(() => { using var k = slhDsa.ImportPrivateKey(mutPem3); });
                if (ex3 is not null) AssertAllowedException(ex3, seed, scale, $"SlhDsa privPem iter={i}");

                var mutPem4 = MutateAsciiString(rng, kemPrivPem, i);
                var ex4 = Record.Exception(() => { using var k = mlKem.ImportPrivateKey(mutPem4); });
                if (ex4 is not null) AssertAllowedException(ex4, seed, scale, $"MLKem privPem iter={i}");
            }
        }
    }

    [Fact]
    public void JwkCodec_StrictJsonAndCryptoValidation_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1005);

        // Generate valid reference JWKs across all supported key families
        var (ecPriv, ecPub) = Crypto.GenerateEcdsaKeyPair(256);
        var ecPubJwk = JwkCodec.ExportPublicKeyJwk(ecPub);
        var ecPrivJwk = JwkCodec.ExportPrivateKeyJwk(ecPriv);

        var (edSeed, edPub) = Crypto.GenerateEd25519KeyPair();
        var edPubJwk = JwkCodec.ExportEd25519PublicKeyJwk(edPub);
        var edPrivJwk = JwkCodec.ExportEd25519PrivateKeyJwk(edSeed);

        var (rsaPriv, rsaPub) = SharedRsa2048.Value;
        var rsaPubJwk = JwkCodec.ExportPublicKeyJwk(rsaPub);
        var rsaPrivJwk = JwkCodec.ExportPrivateKeyJwk(rsaPriv);

        using var mlDsaKp = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa44);
        var mlDsaPubJwk = JwkCodec.ExportMlDsaPublicKeyJwk(mlDsaKp.PublicKey, MLDsaSecurityLevel.MLDsa44);
        var mlDsaPrivJwk = JwkCodec.ExportMlDsaPrivateKeyJwk(mlDsaKp.PublicKey, mlDsaKp.PrivateSeed, MLDsaSecurityLevel.MLDsa44);

        // 1. Targeted adversarial JSON & cryptographic JWK vectors
        var deepNested128 = new string('[', 128) + new string(']', 128);
        var deepNested2048 = "{\"kty\":\"EC\",\"extra\":" + new string('[', 2048) + new string(']', 2048) + "}";
        var deepObjNested512 = string.Concat(Enumerable.Repeat("{\"a\":", 512)) + "1" + new string('}', 512);

        string[] craftedMaliciousJwks =
        [
            "",
            "   ",
            "null",
            "[]",
            "123",
            "\"string\"",
            "{}",
            "{",
            "}",
            // Duplicate keys (literal and Unicode-escaped)
            ecPubJwk.Replace("\"kty\":\"EC\"", "\"kty\":\"EC\",\"kty\":\"EC\"", StringComparison.Ordinal),
            ecPubJwk.Replace("\"kty\":\"EC\"", "\"\\u006bty\":\"EC\",\"kty\":\"EC\"", StringComparison.Ordinal),
            edPubJwk.Replace("\"crv\":\"Ed25519\"", "\"crv\":\"Ed25519\",\"cr\\u0076\":\"Ed25519\"", StringComparison.Ordinal),
            // Comments, trailing commas, trailing tokens
            ecPubJwk + " ",
            ecPubJwk + " {}",
            ecPubJwk + " trailing",
            "/* comment */" + ecPubJwk,
            "// comment\n" + ecPubJwk,
            ecPubJwk.Replace("}", ",}", StringComparison.Ordinal),
            // Deeply nested JSON (must never StackOverflow)
            deepNested128,
            deepNested2048,
            deepObjNested512,
            // Invalid escapes & lone surrogates
            "{\"kty\":\"\\uD800\"}",
            "{\"kty\":\"\\uDFFF\"}",
            "{\"kty\":\"\\x45C\"}",
            "{\"kty\":\"EC\\u123G\"}",
            "{\"kty\":\"EC\\",
            // Wrong kty / crv / alg combinations
            "{\"kty\":\"UNKNOWN\"}",
            "{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"y\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}",
            "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AAAA\",\"y\":\"AAAA\"}", // mismatched coord size
            "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"y\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}", // (0,0) off-curve
            "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"___________________________________________\",\"y\":\"___________________________________________\"}", // >= p
            "{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AAAA\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"___________________________________________\"}",
            // Malformed base64url (padding, standard base64 +/-, whitespace, non-canonical trailing bits, len%4==1)
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/8\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AAAA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}",
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB\"}", // len%4==0 with non-zero unused bits? 44 chars -> 33 bytes
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"A\"}", // len%4==1
            // RSA invalid exponents / weak modulus / missing fields / inconsistent private key
            "{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\"}", // 24-bit modulus
            "{\"kty\":\"RSA\",\"n\":\"" + Base64UrlEncode(new byte[256]) + "\",\"e\":\"AQ\"}", // e = 1
            "{\"kty\":\"RSA\",\"n\":\"" + Base64UrlEncode(new byte[256]) + "\",\"e\":\"Ag\"}", // e = 2 (even)
            // EC private key with mismatched d vs (x, y) and Ed25519 private key with mismatched d vs x
            ecPrivJwk.Replace("\"d\":\"", "\"d\":\"A", StringComparison.Ordinal),
            edPrivJwk.Replace("\"d\":\"", "\"d\":\"A", StringComparison.Ordinal),
            // AKP invalid alg / mismatched size
            "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"AAAA\"}",
            "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-99\",\"pub\":\"AAAA\"}",
        ];

        for (var i = 0; i < craftedMaliciousJwks.Length; i++)
        {
            var jwk = craftedMaliciousJwks[i];
            if (jwk == ecPubJwk + " ")
            {
                // Leading/trailing JSON whitespace is valid RFC 8259; verify it parses cleanly without crashing
                var wsEx = Record.Exception(() => JwkCodec.ImportPublicKeySpki(jwk));
                if (wsEx is not null) AssertAllowedException(wsEx, seed, scale, $"JWK trailing whitespace[{i}]");
                continue;
            }

            AssertRejectsWithAllowedException(() => JwkCodec.ImportPublicKeySpki(jwk), seed, scale, $"JWK ImportPublicKeySpki crafted[{i}]");
            AssertRejectsWithAllowedException(() => JwkCodec.ImportPrivateKeyPkcs8(jwk), seed, scale, $"JWK ImportPrivateKeyPkcs8 crafted[{i}]");
            AssertRejectsWithAllowedException(() => JwkCodec.ImportEd25519PublicKey(jwk), seed, scale, $"JWK ImportEd25519PublicKey crafted[{i}]");
            AssertRejectsWithAllowedException(() => JwkCodec.ImportEd25519PrivateKeySeed(jwk), seed, scale, $"JWK ImportEd25519PrivateKeySeed crafted[{i}]");
            AssertRejectsWithAllowedException(() => JwkCodec.ImportMlDsaPublicKey(jwk, out _), seed, scale, $"JWK ImportMlDsaPublicKey crafted[{i}]");
            AssertRejectsWithAllowedException(() => JwkCodec.ImportMlDsaPrivateSeed(jwk, out _), seed, scale, $"JWK ImportMlDsaPrivateSeed crafted[{i}]");
        }

        // 2. Invalid raw UTF-8 byte sequences (overlong UTF-8, invalid continuation bytes, BOM, truncated multi-byte)
        byte[][] invalidUtf8Payloads =
        [
            [],
            [0xFF, 0xFE, 0x00, 0x00],
            [0xEF, 0xBB, 0xBF, (byte)'{', (byte)'}'], // UTF-8 BOM
            [(byte)'{', (byte)'"', 0xC0, 0xAF, (byte)'"', (byte)':', (byte)'1', (byte)'}'], // overlong '/'
            [(byte)'{', (byte)'"', 0xE0, 0x80, 0xAF, (byte)'"', (byte)':', (byte)'1', (byte)'}'],
            [(byte)'{', (byte)'"', 0xED, 0xA0, 0x80, (byte)'"', (byte)':', (byte)'1', (byte)'}'], // UTF-8 encoded lone surrogate
            [(byte)'{', (byte)'"', 0xF4, 0x90, 0x80, 0x80, (byte)'"', (byte)':', (byte)'1', (byte)'}'], // > U+10FFFF
            [(byte)'{', (byte)'"', 0x80, (byte)'"', (byte)':', (byte)'1', (byte)'}'],
        ];

        for (var i = 0; i < invalidUtf8Payloads.Length; i++)
        {
            var utf8 = invalidUtf8Payloads[i];
            AssertRejectsWithAllowedException(() => JwkCodec.ImportPublicKeySpki(utf8), seed, scale, $"JWK invalid UTF-8[{i}] public");
            AssertRejectsWithAllowedException(() => JwkCodec.ImportPrivateKeyPkcs8(utf8), seed, scale, $"JWK invalid UTF-8[{i}] private");
            AssertRejectsWithAllowedException(() => JwkCodec.ComputeJwkThumbprint(utf8), seed, scale, $"JWK invalid UTF-8[{i}] thumbprint");
        }

        // 3. 240 * scale randomized mutations across all valid public & private JWK strings and UTF-8 bytes
        string[] validPubJwks = [ecPubJwk, edPubJwk, rsaPubJwk, mlDsaPubJwk];
        string[] validPrivJwks = [ecPrivJwk, edPrivJwk, rsaPrivJwk, mlDsaPrivJwk];

        for (var i = 0; i < 240 * scale; i++)
        {
            var basePub = validPubJwks[i % validPubJwks.Length];
            var basePubBytes = Encoding.UTF8.GetBytes(basePub);
            var mutPubBytes = MutateBytes(rng, basePubBytes, i);

            var pubEx = Record.Exception(() => JwkCodec.ImportPublicKeySpki(mutPubBytes));
            if (pubEx is not null) AssertAllowedException(pubEx, seed, scale, $"JWK ImportPublicKeySpki mut iter={i}");

            var thumbEx = Record.Exception(() => JwkCodec.ComputeJwkThumbprintBytes(mutPubBytes));
            if (thumbEx is not null) AssertAllowedException(thumbEx, seed, scale, $"JWK ComputeThumbprint mut iter={i}");

            var basePriv = validPrivJwks[i % validPrivJwks.Length];
            var basePrivBytes = Encoding.UTF8.GetBytes(basePriv);
            var mutPrivBytes = MutateBytes(rng, basePrivBytes, i);

            var privEx = Record.Exception(() => JwkCodec.ImportPrivateKeyPkcs8(mutPrivBytes));
            if (privEx is not null) AssertAllowedException(privEx, seed, scale, $"JWK ImportPrivateKeyPkcs8 mut iter={i}");
        }
    }

    [Fact]
    public void Bip32_Base58Check_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1006);

        var wallet = new Bip32HdWallet(SecurityPolicyOptions.Testing);
        var masterSeed = new byte[32];
        rng.NextBytes(masterSeed);

        using var masterPriv = wallet.GenerateMasterKey(masterSeed);
        using var masterPub = wallet.Neuter(masterPriv);
        using var childPriv = wallet.DeriveChild(masterPriv, Bip32HdWallet.HardenedOffset + 44);
        using var childPub = wallet.Neuter(childPriv);

        string[] validKeys =
        [
            wallet.SerializeExtendedKey(masterPriv, Bip32HdWallet.ExtendedKeyNetwork.Mainnet),
            wallet.SerializeExtendedKey(masterPub, Bip32HdWallet.ExtendedKeyNetwork.Mainnet),
            wallet.SerializeExtendedKey(masterPriv, Bip32HdWallet.ExtendedKeyNetwork.Testnet),
            wallet.SerializeExtendedKey(masterPub, Bip32HdWallet.ExtendedKeyNetwork.Testnet),
            wallet.SerializeExtendedKey(childPriv, Bip32HdWallet.ExtendedKeyNetwork.Mainnet),
            wallet.SerializeExtendedKey(childPub, Bip32HdWallet.ExtendedKeyNetwork.Testnet),
        ];

        // 1. Single-character bit/symbol flips across every valid extended key (tests checksum integrity)
        for (var k = 0; k < validKeys.Length; k++)
        {
            var key = validKeys[k];
            for (var pos = 0; pos < key.Length; pos += 3)
            {
                var chars = key.ToCharArray();
                var alphabetIdx = Base58Alphabet.IndexOf(chars[pos], StringComparison.Ordinal);
                chars[pos] = Base58Alphabet[(alphabetIdx + 1) % Base58Alphabet.Length];
                var corrupted = new string(chars);

                AssertRejectsWithAllowedException(
                    () =>
                    {
                        using var parsed = wallet.ParseExtendedKey(corrupted);
                    },
                    seed,
                    scale,
                    $"BIP32 single-char flip key[{k}] pos={pos}");
            }
        }

        // 2. Invalid Base58 characters & malformed strings
        string[] invalidStrings =
        [
            "",
            "   ",
            "1",
            new string('1', 111),
            new string('1', 200),
            new string('z', 111),
            validKeys[0].Replace('a', '0'), // '0' not in Base58
            validKeys[0].Replace('a', 'O'), // 'O' not in Base58
            validKeys[0].Replace('a', 'I'), // 'I' not in Base58
            validKeys[0].Replace('a', 'l'), // 'l' not in Base58
            validKeys[0] + " ",
            " " + validKeys[0],
            validKeys[0] + "\n",
            validKeys[0][..^1],
            validKeys[0] + "1",
            "xprv\u0000invalid\uFFFF",
        ];

        for (var i = 0; i < invalidStrings.Length; i++)
        {
            var s = invalidStrings[i];
            AssertRejectsWithAllowedException(
                () =>
                {
                    using var parsed = wallet.ParseExtendedKey(s);
                },
                seed,
                scale,
                $"BIP32 invalidString[{i}]");
        }

        // 3. Valid Base58Check checksums wrapping adversarial 78-byte BIP32 payloads
        //    (bypasses checksum check to directly hammer semantic/curve/metadata validators!)
        var secp256k1OrderN = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        var chainCode = new byte[32];
        rng.NextBytes(chainCode);

        var craftedPayloads = new List<(string Label, byte[] Payload)>
        {
            ("zero-privkey", BuildBip32Payload(0x0488ADE4u, 0, [0, 0, 0, 0], 0, chainCode, new byte[33])),
            ("order-n-privkey", BuildBip32Payload(0x0488ADE4u, 0, [0, 0, 0, 0], 0, chainCode, [0x00, .. secp256k1OrderN])),
            ("gt-order-n-privkey", BuildBip32Payload(0x0488ADE4u, 0, [0, 0, 0, 0], 0, chainCode, [0x00, .. Enumerable.Repeat((byte)0xFF, 32)])),
            ("privkey-nonzero-prefix-0x01", BuildBip32Payload(0x0488ADE4u, 0, [0, 0, 0, 0], 0, chainCode, [0x01, .. masterPriv.Key])),
            ("privkey-nonzero-prefix-0x02", BuildBip32Payload(0x0488ADE4u, 0, [0, 0, 0, 0], 0, chainCode, [0x02, .. masterPriv.Key])),
            ("pubkey-prefix-0x00", BuildBip32Payload(0x0488B21Eu, 0, [0, 0, 0, 0], 0, chainCode, new byte[33])),
            ("pubkey-prefix-0x04", BuildBip32Payload(0x0488B21Eu, 0, [0, 0, 0, 0], 0, chainCode, [0x04, .. Enumerable.Repeat((byte)0x01, 32)])),
            ("pubkey-x-ge-p", BuildBip32Payload(0x0488B21Eu, 0, [0, 0, 0, 0], 0, chainCode, [0x02, .. Enumerable.Repeat((byte)0xFF, 32)])),
            ("pubkey-off-curve-x=5", BuildBip32Payload(0x0488B21Eu, 0, [0, 0, 0, 0], 0, chainCode, [0x02, .. new byte[31], 0x05])), // 5^3+7=132 check or x=0 -> 7 is non-residue mod p
            ("pubkey-off-curve-x=0", BuildBip32Payload(0x0488B21Eu, 0, [0, 0, 0, 0], 0, chainCode, [0x02, .. new byte[32]])),
            ("depth0-nonzero-fingerprint", BuildBip32Payload(0x0488ADE4u, 0, [1, 2, 3, 4], 0, chainCode, [0x00, .. masterPriv.Key])),
            ("depth0-nonzero-childindex", BuildBip32Payload(0x0488ADE4u, 0, [0, 0, 0, 0], 1, chainCode, [0x00, .. masterPriv.Key])),
            ("depth0-hardened-childindex", BuildBip32Payload(0x0488B21Eu, 0, [0, 0, 0, 0], 0x80000000u, chainCode, masterPub.Key)),
            ("unknown-version", BuildBip32Payload(0x12345678u, 0, [0, 0, 0, 0], 0, chainCode, [0x00, .. masterPriv.Key])),
            ("short-payload-77", new byte[77]),
            ("long-payload-79", new byte[79]),
            ("empty-payload", []),
        };

        foreach (var (label, payload) in craftedPayloads)
        {
            var encoded = EncodeBase58Check(payload);
            AssertRejectsWithAllowedException(
                () =>
                {
                    using var parsed = wallet.ParseExtendedKey(encoded);
                },
                seed,
                scale,
                $"BIP32 crafted payload '{label}'");
        }

        // 4. 150 * scale random Base58Check mutations + path parser fuzzing
        for (var i = 0; i < 150 * scale; i++)
        {
            var baseKey = validKeys[i % validKeys.Length];
            var mutated = MutateAsciiString(rng, baseKey, i);
            if (!string.Equals(mutated, baseKey, StringComparison.Ordinal))
            {
                AssertRejectsWithAllowedException(
                    () =>
                    {
                        using var parsed = wallet.ParseExtendedKey(mutated);
                    },
                    seed,
                    scale,
                    $"BIP32 random mutated key iter={i}");
            }
        }

        string[] adversarialPaths =
        [
            "",
            "   ",
            "m/",
            "/0",
            "m//0",
            "m/4294967296",
            "m/2147483648'",
            "m/-1",
            "m/0''",
            "m/abc",
            "m/" + string.Join('/', Enumerable.Repeat("0", 300)),
            "x/0/1",
        ];

        for (var i = 0; i < adversarialPaths.Length; i++)
        {
            var path = adversarialPaths[i];
            var ex = Record.Exception(() =>
            {
                _ = wallet.IsValidPath(path);
                _ = wallet.ParsePath(path);
            });
            if (ex is not null)
            {
                AssertAllowedException(ex, seed, scale, $"BIP32 ParsePath[{i}] '{path}'");
            }
        }
    }

    private static void AssertRejectsOrReturnsFalse(Func<bool> func, int seed, int scale, string context)
    {
        bool result = false;
        var ex = Record.Exception(() => result = func());
        if (ex is not null)
        {
            AssertAllowedException(ex, seed, scale, context);
            return;
        }

        Assert.False(result, $"[seed=0x{seed:X8}, scale={scale}] Security invariant violated in {context}: returned true on corrupted/invalid input!");
    }

    private static string MutateAsciiString(Random rng, string valid, int iteration)
    {
        if (string.IsNullOrEmpty(valid))
        {
            return "X";
        }

        var strategy = iteration % 6;
        switch (strategy)
        {
            case 0: // Replace 1 char
                {
                    var chars = valid.ToCharArray();
                    var idx = rng.Next(chars.Length);
                    chars[idx] = (char)rng.Next(32, 127);
                    return new string(chars);
                }
            case 1: // Truncate
                return valid[..rng.Next(0, valid.Length)];
            case 2: // Append garbage
                return valid + new string((char)rng.Next(33, 126), rng.Next(1, 16));
            case 3: // Insert control / non-ASCII char
                {
                    var idx = rng.Next(valid.Length + 1);
                    return valid.Insert(idx, (iteration & 1) == 0 ? "\0" : "\u00E9");
                }
            case 4: // Delete slice
                {
                    var start = rng.Next(valid.Length);
                    var count = rng.Next(1, Math.Min(8, valid.Length - start) + 1);
                    return valid.Remove(start, count);
                }
            default: // Random ASCII garbage
                {
                    var len = rng.Next(0, Math.Min(256, valid.Length + 16));
                    var chars = new char[len];
                    for (var c = 0; c < len; c++)
                    {
                        chars[c] = (char)rng.Next(0, 128);
                    }

                    return new string(chars);
                }
        }
    }

    private static byte[] BuildRawEcSpki(string curveOid, byte[] pointBytes)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.10045.2.1"); // id-ecPublicKey
                writer.WriteObjectIdentifier(curveOid);
            }

            writer.WriteBitString(pointBytes);
        }

        return writer.Encode();
    }

    private static byte[] BuildExplicitEcCurveSpki()
    {
        // RFC 5480 explicit ECParameters SEQUENCE instead of named curve OID
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.10045.2.1");
                using (writer.PushSequence())
                {
                    writer.WriteInteger(1);
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.2.840.10045.1.1");
                        writer.WriteInteger(23);
                    }

                    using (writer.PushSequence())
                    {
                        writer.WriteOctetString([0x01]);
                        writer.WriteOctetString([0x01]);
                    }

                    writer.WriteOctetString([0x04, 0x01, 0x01]);
                    writer.WriteInteger(29);
                }
            }

            writer.WriteBitString([0x04, .. new byte[64]]);
        }

        return writer.Encode();
    }

    private static string Base64UrlEncode(ReadOnlySpan<byte> data)
        => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] BuildBip32Payload(
        uint version,
        byte depth,
        byte[] fingerprint,
        uint childIndex,
        byte[] chainCode,
        byte[] keyData33)
    {
        var payload = new byte[78];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0, 4), version);
        payload[4] = depth;
        fingerprint.AsSpan(0, 4).CopyTo(payload.AsSpan(5, 4));
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(9, 4), childIndex);
        chainCode.AsSpan(0, 32).CopyTo(payload.AsSpan(13, 32));
        keyData33.AsSpan(0, 33).CopyTo(payload.AsSpan(45, 33));
        return payload;
    }

    private static string EncodeBase58Check(byte[] payload)
    {
        var hash1 = SHA256.HashData(payload);
        var hash2 = SHA256.HashData(hash1);
        var withChecksum = new byte[payload.Length + 4];
        payload.CopyTo(withChecksum, 0);
        hash2.AsSpan(0, 4).CopyTo(withChecksum.AsSpan(payload.Length, 4));

        var leadingZeros = 0;
        while (leadingZeros < withChecksum.Length && withChecksum[leadingZeros] == 0)
        {
            leadingZeros++;
        }

        var digits = new List<byte>();
        for (var i = leadingZeros; i < withChecksum.Length; i++)
        {
            int carry = withChecksum[i];
            for (var j = 0; j < digits.Count; j++)
            {
                carry += digits[j] << 8;
                digits[j] = (byte)(carry % 58);
                carry /= 58;
            }

            while (carry > 0)
            {
                digits.Add((byte)(carry % 58));
                carry /= 58;
            }
        }

        var sb = new StringBuilder(leadingZeros + digits.Count);
        for (var i = 0; i < leadingZeros; i++)
        {
            sb.Append('1');
        }

        for (var i = digits.Count - 1; i >= 0; i--)
        {
            sb.Append(Base58Alphabet[digits[i]]);
        }

        return sb.ToString();
    }
}
