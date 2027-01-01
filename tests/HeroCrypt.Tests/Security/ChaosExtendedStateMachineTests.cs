using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Armor;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Primitives.S2K;

namespace HeroCrypt.Tests.Security;

#pragma warning disable JSON002 // Test file contains intentional valid and malformed JSON string literals

/// <summary>
/// Extended deterministic state-machine chaos security tests covering hostile-stream <see cref="StreamingAead"/>
/// framing/cancellation invariants, <see cref="JwkCodec"/> round-trip &amp; field-level mutations across all key families,
/// and multi-packet OpenPGP key-ring, message, SEIPD/MDC, and ASCII Armor state machines.
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.INPUT_VALIDATION)]
public sealed class ChaosExtendedStateMachineTests
{
    private const int DefaultSeed = 0x5EED_1600;
    private const int DefaultScale = 1;
    private const int MaxScale = 50;

    private static readonly byte[] SamplePayload =
        "HeroCrypt extended state-machine chaos payload across StreamingAead, JwkCodec, and OpenPGP!"u8.ToArray();

    private static readonly Lazy<(byte[] Pkcs8, byte[] Spki)> SharedRsa2048 =
        new(() => Crypto.GenerateRsaKeyPair(2048));

    private static readonly Lazy<PgpKeyGeneratorResult> SharedEd25519KeyPair =
        new(() => PgpKeyGenerator.Create()
            .WithUserId("Extended Chaos <chaos-ext@example.invalid>")
            .GenerateEd25519WithX25519Subkey());

    private static int ResolveSeed()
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

    private static int ResolveScale()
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

    [Fact]
    public async Task StreamingAead_HostileStreamTrickleShortReadsBitFlipsEofAndCancellation_PreservesZeroPlaintextLeakAsync()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1601);

        var key = new byte[StreamingAead.KeySize];
        rng.NextBytes(key);
        var aad = "extended-chaos-stream-aad"u8.ToArray();

        StreamingAeadAlgorithm[] algorithms =
        [
            StreamingAeadAlgorithm.Aes256Gcm,
            StreamingAeadAlgorithm.ChaCha20Poly1305,
            StreamingAeadAlgorithm.XChaCha20Poly1305,
        ];

        const int chunkSize = StreamingAead.MinChunkSize; // 64 bytes
        int[] boundaryLengths = [0, 1, chunkSize - 1, chunkSize, chunkSize + 1, (chunkSize * 3) + 17];

        foreach (var alg in algorithms)
        {
            var nonceSize = alg == StreamingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12;
            var headerSize = 10 + nonceSize;
            var wireChunkSize = chunkSize + StreamingAead.TagSize; // 80 bytes

            // 1. 1-byte trickle reads & random short reads must round-trip identically (sync & async)
            foreach (var len in boundaryLengths)
            {
                var plain = new byte[len];
                rng.NextBytes(plain);

                byte[] ctSync;
                using (var hostilePlain = new HostileChaosStream(plain, maxReadBytes: 1, rng: null))
                using (var ctOut = new MemoryStream())
                {
                    Crypto.EncryptStream(hostilePlain, ctOut, key, alg, aad, chunkSize);
                    ctSync = ctOut.ToArray();
                }

                // Sync 1-byte trickle decrypt
                using (var hostileCt = new HostileChaosStream(ctSync, maxReadBytes: 1, rng: null))
                using (var ptOut = new MemoryStream())
                {
                    Crypto.DecryptStream(hostileCt, ptOut, key, aad);
                    Assert.Equal(plain, ptOut.ToArray());
                }

                // Async random short-read encrypt + decrypt
                byte[] ctAsync;
                using (var hostilePlainAsync = new HostileChaosStream(plain, maxReadBytes: 13, rng: rng))
                using (var ctOutAsync = new MemoryStream())
                {
                    await Crypto.EncryptStreamAsync(
                        hostilePlainAsync,
                        ctOutAsync,
                        key,
                        alg,
                        aad,
                        chunkSize,
                        TestContext.Current.CancellationToken);
                    ctAsync = ctOutAsync.ToArray();
                }

                using var hostileCtAsync = new HostileChaosStream(ctAsync, maxReadBytes: 7, rng: rng);
                using var ptOutAsync = new MemoryStream();
                await Crypto.DecryptStreamAsync(
                    hostileCtAsync,
                    ptOutAsync,
                    key,
                    aad,
                    TestContext.Current.CancellationToken);
                Assert.Equal(plain, ptOutAsync.ToArray());
            }

            // Build a 4-chunk reference stream (64 + 64 + 64 + 29 = 221 bytes)
            var multiPlain = new byte[(chunkSize * 3) + 29];
            rng.NextBytes(multiPlain);
            var validCt = EncryptStreaming(multiPlain, key, alg, aad, chunkSize);

            // 2. Mid-chunk EOF at header, nonce, chunk0, chunk1, final tag -> must reject with zero leak of unverified chunk
            int[] eofCutPoints =
            [
                0,
                3,
                9,
                headerSize - 1,
                headerSize,
                headerSize + 1,
                headerSize + (chunkSize / 2),
                headerSize + wireChunkSize - 1,
                headerSize + wireChunkSize,
                headerSize + wireChunkSize + 15,
                validCt.Length - 1,
            ];

            foreach (var cut in eofCutPoints)
            {
                using var hostileEof = new HostileChaosStream(validCt[..cut], maxReadBytes: 1, rng: null);
                using var outStream = new MemoryStream();
                var ex = Record.Exception(() => Crypto.DecryptStream(hostileEof, outStream, key, aad));
                Assert.NotNull(ex);
                AssertAllowedException(ex, seed, scale, $"StreamingAead {alg} mid-chunk EOF cut={cut}");

                var maxVerifiedChunks = cut <= headerSize + wireChunkSize
                    ? 0
                    : Math.Max(0, ((cut - headerSize - 1) / wireChunkSize));
                Assert.True(
                    outStream.Length <= maxVerifiedChunks * chunkSize,
                    $"[seed=0x{seed:X8}] Plaintext leaked on EOF cut={cut}: wrote {outStream.Length} bytes.");
                if (cut <= headerSize + wireChunkSize)
                {
                    Assert.Equal(0, outStream.Length);
                }
            }

            // 3. Header & chunk bit flips under 1-byte trickle reads -> zero leak of corrupted chunk
            int[] flipPositions =
            [
                0,
                4,
                5,
                6,
                headerSize - 1,
                headerSize,
                headerSize + 32,
                headerSize + wireChunkSize - 1, // chunk 0 tag
                headerSize + wireChunkSize + 5, // chunk 1 ciphertext
                validCt.Length - 1, // final chunk tag
            ];

            foreach (var pos in flipPositions)
            {
                var flipped = (byte[])validCt.Clone();
                flipped[pos] ^= 0x80;

                using var hostileFlip = new HostileChaosStream(flipped, maxReadBytes: 1, rng: null);
                using var outStream = new MemoryStream();
                var ex = Record.Exception(() => Crypto.DecryptStream(hostileFlip, outStream, key, aad));
                Assert.NotNull(ex);
                AssertAllowedException(ex, seed, scale, $"StreamingAead {alg} bit-flip pos={pos}");

                if (pos < headerSize + wireChunkSize)
                {
                    Assert.Equal(0, outStream.Length);
                }
                else if (pos < headerSize + (2 * wireChunkSize))
                {
                    Assert.Equal(chunkSize, outStream.Length);
                }
            }

            // 4. Trailing junk (1, 15, 16, full chunk+tag) under trickle reads -> must reject
            int[] trailingLengths = [1, 15, StreamingAead.TagSize, wireChunkSize];
            foreach (var extraLen in trailingLengths)
            {
                var withJunk = new byte[validCt.Length + extraLen];
                validCt.CopyTo(withJunk, 0);
                rng.NextBytes(withJunk.AsSpan(validCt.Length));

                using var hostileJunk = new HostileChaosStream(withJunk, maxReadBytes: 3, rng: rng);
                using var outStream = new MemoryStream();
                var ex = Record.Exception(() => Crypto.DecryptStream(hostileJunk, outStream, key, aad));
                Assert.NotNull(ex);
                AssertAllowedException(ex, seed, scale, $"StreamingAead {alg} trailing junk len={extraLen}");
            }

            // 5. Async cancellation mid-stream (mid-header, mid-chunk0, mid-chunk2) -> OperationCanceledException & zero unverified leak
            int[] cancelBytesThresholds = [4, headerSize + 20, headerSize + wireChunkSize + 10];
            foreach (var cancelAfter in cancelBytesThresholds)
            {
                using var cts = new CancellationTokenSource();
                using var hostileCancel = new HostileChaosStream(
                    validCt,
                    maxReadBytes: 5,
                    rng: rng,
                    cancelAfterBytes: cancelAfter,
                    ctsToCancel: cts);
                using var outStream = new MemoryStream();

                var ex = await Record.ExceptionAsync(() =>
                    Crypto.DecryptStreamAsync(hostileCancel, outStream, key, aad, cts.Token));

                Assert.IsAssignableFrom<OperationCanceledException>(ex);
                if (cancelAfter < headerSize + wireChunkSize)
                {
                    Assert.Equal(0, outStream.Length);
                }
                else
                {
                    Assert.True(
                        outStream.Length <= chunkSize,
                        $"[seed=0x{seed:X8}] Async cancellation at byte {cancelAfter} leaked unverified chunk data ({outStream.Length} bytes).");
                }
            }

            // Also verify async cancellation mid-encryption
            using var encCts = new CancellationTokenSource();
            using var hostileEncSrc = new HostileChaosStream(
                multiPlain,
                maxReadBytes: 7,
                rng: rng,
                cancelAfterBytes: chunkSize + 12,
                ctsToCancel: encCts);
            using var encDst = new MemoryStream();
            var encCancelEx = await Record.ExceptionAsync(() =>
                Crypto.EncryptStreamAsync(hostileEncSrc, encDst, key, alg, aad, chunkSize, encCts.Token));
            Assert.IsAssignableFrom<OperationCanceledException>(encCancelEx);
        }

        // 6. Scale-driven randomized hostile-stream chaos mutations
        for (var i = 0; i < 24 * scale; i++)
        {
            var alg = algorithms[i % algorithms.Length];
            var dynChunkSize = (i % 4) switch
            {
                0 => StreamingAead.MinChunkSize,
                1 => 77,
                2 => 128,
                _ => 256,
            };
            var plainLen = rng.Next(0, (dynChunkSize * 3) + 33);
            var plain = new byte[plainLen];
            rng.NextBytes(plain);

            var validCt = EncryptStreaming(plain, key, alg, aad, dynChunkSize);
            var mutated = MutateBytes(rng, validCt, i);
            if (mutated.AsSpan().SequenceEqual(validCt))
            {
                continue;
            }

            var step = rng.Next(1, 17);
            using var hostile = new HostileChaosStream(mutated, maxReadBytes: step, rng: rng);
            using var dst = new MemoryStream();
            var ex = Record.Exception(() => Crypto.DecryptStream(hostile, dst, key, aad));
            Assert.NotNull(ex);
            AssertAllowedException(ex, seed, scale, $"StreamingAead randomized hostile chaos iter={i} alg={alg}");
        }
    }

    [Fact]
    public void JwkCodec_ValidKeyRoundTripMutationsAndFieldFuzzing_PreservesEquivalenceAndRejectsInvalid()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1602);

        // Reference key pairs across all supported JWK families: EC (P-256/P-384/P-521), RSA-2048, OKP (Ed25519), AKP (ML-DSA-44/65/87)
        var (p256Priv, p256Pub) = Crypto.GenerateEcdsaKeyPair(256);
        var (p384Priv, p384Pub) = Crypto.GenerateEcdsaKeyPair(384);
        var (p521Priv, p521Pub) = Crypto.GenerateEcdsaKeyPair(521);
        var (rsaPriv, rsaPub) = SharedRsa2048.Value;
        var (edSeed, edPub) = Crypto.GenerateEd25519KeyPair();
        using var mlDsa44 = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa44);
        using var mlDsa65 = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa65);
        using var mlDsa87 = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa87);

        (string Name, string PubJwk, string PrivJwk, byte[] ExpectedSpki, byte[]? ExpectedPkcs8, MLDsaSecurityLevel? MlDsaLevel)[] fixtures =
        [
            ("EC-P256", JwkCodec.ExportPublicKeyJwk(p256Pub), JwkCodec.ExportPrivateKeyJwk(p256Priv), p256Pub, p256Priv, null),
            ("EC-P384", JwkCodec.ExportPublicKeyJwk(p384Pub), JwkCodec.ExportPrivateKeyJwk(p384Priv), p384Pub, p384Priv, null),
            ("EC-P521", JwkCodec.ExportPublicKeyJwk(p521Pub), JwkCodec.ExportPrivateKeyJwk(p521Priv), p521Pub, p521Priv, null),
            ("RSA-2048", JwkCodec.ExportPublicKeyJwk(rsaPub), JwkCodec.ExportPrivateKeyJwk(rsaPriv), rsaPub, rsaPriv, null),
            ("OKP-Ed25519", JwkCodec.ExportEd25519PublicKeyJwk(edPub), JwkCodec.ExportEd25519PrivateKeyJwk(edSeed), JwkCodec.ImportPublicKeySpki(JwkCodec.ExportEd25519PublicKeyJwk(edPub)), JwkCodec.ImportPrivateKeyPkcs8(JwkCodec.ExportEd25519PrivateKeyJwk(edSeed)), null),
            ("AKP-MLDSA44", JwkCodec.ExportMlDsaPublicKeyJwk(mlDsa44.PublicKey, MLDsaSecurityLevel.MLDsa44), JwkCodec.ExportMlDsaPrivateKeyJwk(mlDsa44.PublicKey, mlDsa44.PrivateSeed, MLDsaSecurityLevel.MLDsa44), JwkCodec.ImportPublicKeySpki(JwkCodec.ExportMlDsaPublicKeyJwk(mlDsa44.PublicKey, MLDsaSecurityLevel.MLDsa44)), null, MLDsaSecurityLevel.MLDsa44),
            ("AKP-MLDSA65", JwkCodec.ExportMlDsaPublicKeyJwk(mlDsa65.PublicKey, MLDsaSecurityLevel.MLDsa65), JwkCodec.ExportMlDsaPrivateKeyJwk(mlDsa65.PublicKey, mlDsa65.PrivateSeed, MLDsaSecurityLevel.MLDsa65), JwkCodec.ImportPublicKeySpki(JwkCodec.ExportMlDsaPublicKeyJwk(mlDsa65.PublicKey, MLDsaSecurityLevel.MLDsa65)), null, MLDsaSecurityLevel.MLDsa65),
            ("AKP-MLDSA87", JwkCodec.ExportMlDsaPublicKeyJwk(mlDsa87.PublicKey, MLDsaSecurityLevel.MLDsa87), JwkCodec.ExportMlDsaPrivateKeyJwk(mlDsa87.PublicKey, mlDsa87.PrivateSeed, MLDsaSecurityLevel.MLDsa87), JwkCodec.ImportPublicKeySpki(JwkCodec.ExportMlDsaPublicKeyJwk(mlDsa87.PublicKey, MLDsaSecurityLevel.MLDsa87)), null, MLDsaSecurityLevel.MLDsa87),
        ];

        foreach (var item in fixtures)
        {
            var canonicalThumbprint = JwkCodec.ComputeJwkThumbprint(item.PubJwk);
            Assert.Equal(canonicalThumbprint, JwkCodec.ComputeJwkThumbprint(item.PrivJwk));

            var pubFields = ParseFlatStringFields(item.PubJwk);
            var privFields = ParseFlatStringFields(item.PrivJwk);

            // 1. Valid semantic-preserving JSON mutations: arbitrary whitespace, \uXXXX escapes in names & values,
            //    extra unknown fields (strings/numbers/bools/null/arrays/objects), and shuffled member order.
            var iterations = (item.Name == "RSA-2048" ? 3 : 4) * scale;
            for (var iter = 0; iter < iterations; iter++)
            {
                var mutatedPub = BuildSemanticallyEquivalentJwk(pubFields, rng, iter);
                var importedSpki = JwkCodec.ImportPublicKeySpki(mutatedPub);
                Assert.Equal(item.ExpectedSpki, importedSpki);
                Assert.Equal(canonicalThumbprint, JwkCodec.ComputeJwkThumbprint(mutatedPub));
                Assert.Equal(canonicalThumbprint, JwkCodec.ComputeJwkThumbprint(Encoding.UTF8.GetBytes(mutatedPub)));

                var mutatedPriv = BuildSemanticallyEquivalentJwk(privFields, rng, iter + 1000);
                Assert.Equal(canonicalThumbprint, JwkCodec.ComputeJwkThumbprint(mutatedPriv));

                if (item.MlDsaLevel is { } level)
                {
                    var importedSeed = JwkCodec.ImportMlDsaPrivateSeed(mutatedPriv, level);
                    Assert.Equal(32, importedSeed.Length);
                    var importedMlPub = JwkCodec.ImportMlDsaPublicKey(mutatedPub, level);
                    Assert.NotEmpty(importedMlPub);
                }
                else
                {
                    var importedPkcs8 = JwkCodec.ImportPrivateKeyPkcs8(mutatedPriv);
                    Assert.Equal(item.ExpectedPkcs8, importedPkcs8);

                    if (item.Name == "OKP-Ed25519")
                    {
                        Assert.Equal(edPub, JwkCodec.ImportEd25519PublicKey(mutatedPub));
                        Assert.Equal(edSeed, JwkCodec.ImportEd25519PrivateKeySeed(mutatedPriv));
                    }
                }
            }

            // 2. Field-level negative mutations across EVERY member of both public and private JWKs
            foreach (var (fieldName, fieldValue) in privFields)
            {
                // (a) Missing required field
                var omitted = privFields.Where(kv => kv.Key != fieldName).ToList();
                var omittedJson = SerializeFlatFields(omitted);
                AssertRejectsWithAllowedException(
                    () => _ = item.MlDsaLevel.HasValue
                        ? JwkCodec.ImportMlDsaPrivateSeed(omittedJson, out _)
                        : JwkCodec.ImportPrivateKeyPkcs8(omittedJson),
                    seed,
                    scale,
                    $"JWK {item.Name} missing field '{fieldName}'");

                // (b) Wrong JSON value types (number, bool, null, array, object)
                string[] wrongTypes = ["123", "true", "null", "[\"x\"]", "{\"k\":\"v\"}"];
                var wrongTypeLiteral = wrongTypes[rng.Next(wrongTypes.Length)];
                var wrongTypeJson = SerializeWithRawOverride(privFields, fieldName, wrongTypeLiteral);
                AssertRejectsWithAllowedException(
                    () => _ = JwkCodec.ImportPrivateKeyPkcs8(wrongTypeJson),
                    seed,
                    scale,
                    $"JWK {item.Name} wrong type for '{fieldName}'");

                // (c) Empty string value
                var emptyValJson = SerializeWithStringOverride(privFields, fieldName, string.Empty);
                AssertRejectsWithAllowedException(
                    () => _ = JwkCodec.ImportPrivateKeyPkcs8(emptyValJson),
                    seed,
                    scale,
                    $"JWK {item.Name} empty value for '{fieldName}'");

                // (d) Duplicate field using a Unicode-escaped alias for the exact same key name
                var dupEscapedJson = SerializeWithUnicodeEscapedDuplicate(privFields, fieldName, fieldValue);
                AssertRejectsWithAllowedException(
                    () => _ = JwkCodec.ImportPrivateKeyPkcs8(dupEscapedJson),
                    seed,
                    scale,
                    $"JWK {item.Name} unicode-escaped duplicate '{fieldName}'");

                // (e) Mutate a character inside Base64Url cryptographic parameter values
                if (fieldName is not ("kty" or "crv" or "alg" or "use" or "kid") && fieldValue.Length > 2)
                {
                    var chars = fieldValue.ToCharArray();
                    var flipIdx = fieldName is "e" ? 0 : rng.Next(chars.Length - 1);
                    chars[flipIdx] = chars[flipIdx] == 'A' ? 'B' : 'A';
                    var mutatedVal = new string(chars);

                    // Skip RSA e mutation if flipping happened to yield another valid odd public exponent >= 3
                    if (fieldName == "e")
                    {
                        mutatedVal = "Ag"; // e = 2 (invalid even exponent)
                    }

                    var tamperedJson = SerializeWithStringOverride(privFields, fieldName, mutatedVal);
                    // For AKP ML-DSA, private seed and public key are independent opaque byte arrays of fixed size,
                    // so only verify wrong length/invalid base64url rejects for AKP pub/priv.
                    if (item.MlDsaLevel.HasValue)
                    {
                        var badB64Json = SerializeWithStringOverride(privFields, fieldName, fieldValue + "=");
                        AssertRejectsWithAllowedException(
                            () => _ = JwkCodec.ImportMlDsaPrivateSeed(badB64Json, out _),
                            seed,
                            scale,
                            $"JWK {item.Name} padded base64url '{fieldName}'");
                    }
                    else
                    {
                        AssertRejectsWithAllowedException(
                            () => _ = JwkCodec.ImportPrivateKeyPkcs8(tamperedJson),
                            seed,
                            scale,
                            $"JWK {item.Name} mutated crypto param '{fieldName}'");
                    }
                }
            }
        }
    }

    [Fact]
    public void OpenPgp_MultiPacketStateMachine_ConcatenatedMissingMdcBogusArmorAndInterleavedPackets_RejectWithoutCrash()
    {
        var seed = ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x1603);

        var keyPair = SharedEd25519KeyPair.Value;
        var pubRingBytes = keyPair.PublicKeyRing.ToArray();
        var secRingBytes = keyPair.SecretKeyRing.ToArray();

        byte[] validSignedBytes;
        using (var signer = PgpSignatureSigner.Create().WithSecretKeyRing(keyPair.SecretKeyRing).WithSha256())
        {
            validSignedBytes = signer.Sign(SamplePayload).ToArray();
        }

        const string passphrase = "chaos-state-machine-passphrase";
        byte[] validEncryptedV1;
        byte[] validEncryptedV2;
        using (var encV1 = PgpMessageEncryptor.Create()
            .WithAes256()
            .WithS2KType(S2KType.Salted)
            .WithPassphrase(passphrase))
        {
            validEncryptedV1 = encV1.Encrypt(SamplePayload).ToArray();
        }

        using (var encV2 = PgpMessageEncryptor.Create()
            .WithAes256()
            .WithAead(AeadAlgorithm.Gcm)
            .WithS2KType(S2KType.Salted)
            .WithPassphrase(passphrase))
        {
            validEncryptedV2 = encV2.Encrypt(SamplePayload).ToArray();
        }

        // 1. Concatenated key rings & malformed ring-collection transitions
        byte[][] ringStateVectors =
        [
            [.. pubRingBytes, .. pubRingBytes], // 2 valid concatenated public rings
            [.. pubRingBytes, .. pubRingBytes[..12]], // valid ring + truncated 2nd ring
            [.. pubRingBytes, 0xC6, 0x03, 0x04, 0x00, 0x00], // valid ring + malformed 2nd master key
            [.. secRingBytes, .. secRingBytes], // 2 valid concatenated secret rings
            [.. secRingBytes, .. secRingBytes[..10]], // valid secret ring + truncated 2nd secret ring
            BuildPacketStream((PgpPacketTag.PublicSubkey, keyPair.PublicKeyRing.Subkeys[0].ToArray())), // starts with subkey
            BuildPacketStream((PgpPacketTag.UserId, new PgpUserIdPacket("orphan@example.invalid").ToArray())), // starts with UID
            BuildPacketStream((PgpPacketTag.Signature, keyPair.PublicKeyRing.Signatures[0].ToArray())), // starts with Sig
            BuildPacketStream((PgpPacketTag.LiteralData, new PgpLiteralDataPacket(PgpLiteralDataFormat.Binary, "x", DateTimeOffset.UnixEpoch, SamplePayload).ToArray())),
        ];

        for (var i = 0; i < ringStateVectors.Length; i++)
        {
            var vec = ringStateVectors[i];
            RunNoUnhandledCrash(() => PgpPublicKeyRing.TryRead(vec, out _, out _), seed, scale, $"PublicKeyRing vec[{i}]");
            RunNoUnhandledCrash(() => PgpSecretKeyRing.TryRead(vec, out _, out _), seed, scale, $"SecretKeyRing vec[{i}]");
            RunNoUnhandledCrash(() => PgpPublicKeyRingCollection.TryRead(vec, out _, out _), seed, scale, $"PublicKeyRingCollection vec[{i}]");
            RunNoUnhandledCrash(() => PgpSecretKeyRingCollection.TryRead(vec, out _, out _), seed, scale, $"SecretKeyRingCollection vec[{i}]");
        }

        // Verify valid double-concatenated rings parse without crashing and yield at least the first ring
        // (multi-ring continuation is tracked separately in PgpPublicKeyRingCollection/PgpSecretKeyRingCollection).
        Assert.True(PgpPublicKeyRingCollection.TryRead([.. pubRingBytes, .. pubRingBytes], out var pubCol, out _));
        Assert.True(pubCol.Count >= 1);
        Assert.True(PgpSecretKeyRingCollection.TryRead([.. secRingBytes, .. secRingBytes], out var secCol, out _));
        Assert.True(secCol.Count >= 1);

        // 2. Missing MDC / truncated SEIPD / unterminated partial-body SEIPD -> MUST reject with zero plaintext leak
        using var decryptor = PgpMessageDecryptor.Create()
            .WithMessagePassphrase(passphrase)
            .WithSecretKeyRing(keyPair.SecretKeyRing)
            .WithVerificationKeyRing(keyPair.PublicKeyRing)
            .WithMaxDecompressedSize(64 * 1024);

        var missingMdcSeipd = BuildSeipdV1WithTamperedMdc(passphrase, SamplePayload, MdcTamperMode.OmitMdc);
        var truncatedMdcSeipd = BuildSeipdV1WithTamperedMdc(passphrase, SamplePayload, MdcTamperMode.TruncateMdcHash);
        var badMdcHeaderSeipd = BuildSeipdV1WithTamperedMdc(passphrase, SamplePayload, MdcTamperMode.WrongMdcHeaderTag);
        var flippedMdcBitSeipd = BuildSeipdV1WithTamperedMdc(passphrase, SamplePayload, MdcTamperMode.FlipMdcBit);

        // Unterminated partial-body SEIPD packet (partial chunk 0xE4 = 16 bytes, then EOF with no terminating chunk)
        byte[] unterminatedPartialSeipd =
        [
            .. ExtractFirstPacket(validEncryptedV1, PgpPacketTag.SymmetricKeyEncryptedSessionKey),
            0xD2, 0xE4, // Tag 18 (SEIPD), partial body length 2^4 = 16 bytes
            0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        ];

        // SEIPD v2 (AEAD) truncated inside final authentication tag
        var truncatedSeipdV2 = validEncryptedV2[..^8];

        // Duplicate SEIPD & misplaced SKESK after SEIPD
        var skeskPkt = ExtractFirstPacket(validEncryptedV1, PgpPacketTag.SymmetricKeyEncryptedSessionKey);
        var seipdPkt = ExtractFirstPacket(validEncryptedV1, PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData);
        byte[] duplicateSeipd = [.. skeskPkt, .. seipdPkt, .. seipdPkt];
        byte[] skeskAfterSeipd = [.. seipdPkt, .. skeskPkt];
        byte[] seipdOnlyNoSessionKey = [.. seipdPkt];

        byte[][] malformedEncryptedVectors =
        [
            missingMdcSeipd,
            truncatedMdcSeipd,
            badMdcHeaderSeipd,
            flippedMdcBitSeipd,
            unterminatedPartialSeipd,
            truncatedSeipdV2,
            duplicateSeipd,
            skeskAfterSeipd,
            seipdOnlyNoSessionKey,
        ];

        for (var i = 0; i < malformedEncryptedVectors.Length; i++)
        {
            var wire = malformedEncryptedVectors[i];
            Assert.False(
                decryptor.TryDecrypt(wire, out var res, out _),
                $"[seed=0x{seed:X8}] Malformed encrypted vector[{i}] unexpectedly decrypted.");
            Assert.True(res.Data.IsEmpty, $"[seed=0x{seed:X8}] Malformed encrypted vector[{i}] leaked plaintext.");
        }

        // 3. Bogus ASCII Armor headers, CRC24, mismatched/concatenated armor blocks
        var validArmoredMsg = ArmorBuilder.Create()
            .WithType(ArmorType.Message)
            .WithHeader("Version", "HeroCrypt")
            .Encode(validEncryptedV1);

        string[] bogusArmorBlocks =
        [
            // Mismatched BEGIN/END across armor types
            validArmoredMsg.Replace("-----END PGP MESSAGE-----", "-----END PGP PUBLIC KEY BLOCK-----", StringComparison.Ordinal),
            validArmoredMsg.Replace("-----END PGP MESSAGE-----", "-----END PGP PRIVATE KEY BLOCK-----", StringComparison.Ordinal),
            validArmoredMsg.Replace("-----END PGP MESSAGE-----", "-----END PGP SIGNATURE-----", StringComparison.Ordinal),
            // Concatenated two armor blocks back-to-back (trailing non-whitespace after END marker)
            validArmoredMsg + "\n" + validArmoredMsg,
            // Bogus headers: NUL byte, missing colon, empty key, long garbage header, missing blank line
            validArmoredMsg.Replace("Version: HeroCrypt", "Bad\0Header: value", StringComparison.Ordinal),
            validArmoredMsg.Replace("Version: HeroCrypt", "NoColonAtAll", StringComparison.Ordinal),
            validArmoredMsg.Replace("Version: HeroCrypt", "   : EmptyKey", StringComparison.Ordinal),
            validArmoredMsg.Replace("Version: HeroCrypt\r\n\r\n", "Version: HeroCrypt\r\n", StringComparison.Ordinal)
                .Replace("Version: HeroCrypt\n\n", "Version: HeroCrypt\n", StringComparison.Ordinal),
            // Corrupted/truncated/extra CRC24 lines & data after CRC24
            validArmoredMsg.Replace("-----END PGP MESSAGE-----", "AAAA\n-----END PGP MESSAGE-----", StringComparison.Ordinal),
            "-----BEGIN PGP MESSAGE-----\r\n\r\nAQID\r\n=AAAA\r\n-----END PGP MESSAGE-----",
            "-----BEGIN PGP MESSAGE-----\n\nAQID\n=AA\n-----END PGP MESSAGE-----",
            "-----BEGIN PGP MESSAGE-----\n\nAQID\n=AAAAAA\n-----END PGP MESSAGE-----",
            "-----BEGIN PGP MESSAGE-----\n\nAQID\n=A!@#\n-----END PGP MESSAGE-----",
            "-----BEGIN PGP MESSAGE-----\n\nAQID\n=AAAA\n=BBBB\n-----END PGP MESSAGE-----",
            // Mixed CRLF/LF with illegal characters in body
            "-----BEGIN PGP MESSAGE-----\r\nComment: test\n\r\nAQID$%^&*\n-----END PGP MESSAGE-----",
        ];

        for (var i = 0; i < bogusArmorBlocks.Length; i++)
        {
            var block = bogusArmorBlocks[i];
            if (block.Contains("Bad\0Header", StringComparison.Ordinal))
            {
                // Header with NUL in key/value may either parse or reject; must never crash unhandled.
                RunNoUnhandledCrash(() => ArmorBuilder.Create().TryDecode(block, out _), seed, scale, $"Armor NUL header[{i}]");
                continue;
            }

            Assert.False(
                ArmorBuilder.Create().TryDecode(block, out _),
                $"[seed=0x{seed:X8}] Bogus armor block[{i}] unexpectedly decoded.");
            AssertRejectsWithAllowedException(
                () => ArmorBuilder.Create().Decode(block),
                seed,
                scale,
                $"Armor bogus[{i}]");
        }

        // 4. Interleaved packets across rings, signed messages, and encrypted messages
        var opsBody = ExtractFirstPacketBody(validSignedBytes, PgpPacketTag.OnePassSignature);
        var litBody = ExtractFirstPacketBody(validSignedBytes, PgpPacketTag.LiteralData);
        var sigBody = ExtractFirstPacketBody(validSignedBytes, PgpPacketTag.Signature);
        var markerBody = "PGP"u8.ToArray();
        var paddingBody = new byte[12];
        rng.NextBytes(paddingBody);

        // Signed-message grammar violations (out-of-order, duplicated, interleaved critical packets)
        byte[][] invalidSignedStreams =
        [
            BuildPacketStream((PgpPacketTag.LiteralData, litBody), (PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.Signature, sigBody)),
            BuildPacketStream((PgpPacketTag.Signature, sigBody), (PgpPacketTag.LiteralData, litBody)),
            BuildPacketStream((PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.LiteralData, litBody), (PgpPacketTag.Signature, sigBody)),
            BuildPacketStream((PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.LiteralData, litBody), (PgpPacketTag.LiteralData, litBody), (PgpPacketTag.Signature, sigBody)),
            BuildPacketStream((PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.LiteralData, litBody), (PgpPacketTag.Signature, sigBody), (PgpPacketTag.Signature, sigBody)),
            BuildPacketStream((PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.PublicKey, keyPair.PublicKeyRing.MasterKey.ToArray()), (PgpPacketTag.LiteralData, litBody), (PgpPacketTag.Signature, sigBody)),
            BuildPacketStream((PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.LiteralData, litBody)), // missing signature
            BuildPacketStream((PgpPacketTag.OnePassSignature, opsBody), (PgpPacketTag.Signature, sigBody)), // missing literal data
        ];

        for (var i = 0; i < invalidSignedStreams.Length; i++)
        {
            Assert.False(
                PgpSignedMessage.TryRead(invalidSignedStreams[i], out _, out _),
                $"[seed=0x{seed:X8}] Invalid signed packet ordering[{i}] was unexpectedly accepted.");
        }

        // Randomized interleaved multi-packet sequences across all OpenPGP parsers
        (PgpPacketTag Tag, byte[] Body)[] packetPool =
        [
            (PgpPacketTag.PublicKey, keyPair.PublicKeyRing.MasterKey.ToArray()),
            (PgpPacketTag.PublicSubkey, keyPair.PublicKeyRing.Subkeys[0].ToArray()),
            (PgpPacketTag.SecretKey, keyPair.SecretKeyRing.MasterKey.ToArray()),
            (PgpPacketTag.UserId, new PgpUserIdPacket("Interleaved <inter@example.invalid>").ToArray()),
            (PgpPacketTag.OnePassSignature, opsBody),
            (PgpPacketTag.LiteralData, litBody),
            (PgpPacketTag.Signature, sigBody),
            (PgpPacketTag.Marker, markerBody),
            (PgpPacketTag.Padding, paddingBody),
            (PgpPacketTag.Trust, [0x00, 0x01]),
            (PgpPacketTag.SymmetricKeyEncryptedSessionKey, ExtractFirstPacketBody(validEncryptedV1, PgpPacketTag.SymmetricKeyEncryptedSessionKey)),
            (PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData, ExtractFirstPacketBody(validEncryptedV1, PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData)),
        ];

        for (var iter = 0; iter < 40 * scale; iter++)
        {
            var count = rng.Next(2, 9);
            var chosen = new (PgpPacketTag Tag, byte[] Body)[count];
            for (var p = 0; p < count; p++)
            {
                var item = packetPool[rng.Next(packetPool.Length)];
                var body = (iter & 3) == 0 ? MutateBytes(rng, item.Body, iter + p) : item.Body;
                chosen[p] = (item.Tag, body);
            }

            var streamBytes = BuildPacketStream(chosen);

            RunNoUnhandledCrash(() => DrainPackets(streamBytes), seed, scale, $"Interleaved DrainPackets iter={iter}");
            RunNoUnhandledCrash(() => PgpPublicKeyRing.TryRead(streamBytes, out _, out _), seed, scale, $"Interleaved PubRing iter={iter}");
            RunNoUnhandledCrash(() => PgpSecretKeyRing.TryRead(streamBytes, out _, out _), seed, scale, $"Interleaved SecRing iter={iter}");
            RunNoUnhandledCrash(() => PgpPublicKeyRingCollection.TryRead(streamBytes, out _, out _), seed, scale, $"Interleaved PubRingCol iter={iter}");
            RunNoUnhandledCrash(() => PgpSecretKeyRingCollection.TryRead(streamBytes, out _, out _), seed, scale, $"Interleaved SecRingCol iter={iter}");
            RunNoUnhandledCrash(() => PgpSignedMessage.TryRead(streamBytes, out _, out _), seed, scale, $"Interleaved SignedMsg iter={iter}");
            RunNoUnhandledCrash(() => PgpEncryptedMessage.TryRead(streamBytes, out _, out _), seed, scale, $"Interleaved EncMsg iter={iter}");
            RunNoUnhandledCrash(() => decryptor.TryDecrypt(streamBytes, out _, out _), seed, scale, $"Interleaved Decryptor iter={iter}");
        }
    }

    private enum MdcTamperMode
    {
        OmitMdc,
        TruncateMdcHash,
        WrongMdcHeaderTag,
        FlipMdcBit,
    }

    private static byte[] BuildSeipdV1WithTamperedMdc(string passphrase, byte[] plaintext, MdcTamperMode mode)
    {
        var salt = new byte[8];
        for (var i = 0; i < salt.Length; i++)
        {
            salt[i] = (byte)(i + 1);
        }

        var s2kParams = new S2KParameters
        {
            Type = S2KType.Salted,
            HashAlgorithm = HashingAlgorithm.Sha256,
            Salt = salt,
        };
        var passphraseBytes = Encoding.UTF8.GetBytes(passphrase);
        var sessionKey = s2kParams.DeriveKey(passphraseBytes, 32);
        var skesk = new PgpSymmetricKeyEncryptedSessionKeyPacket(
            SymmetricCipherAlgorithm.Aes256,
            s2kParams.Serialize());

        var literalWire = BuildPacketStream(
            (PgpPacketTag.LiteralData, new PgpLiteralDataPacket(PgpLiteralDataFormat.Binary, "", DateTimeOffset.UnixEpoch, plaintext).ToArray()));

        var prefix = new byte[18];
        for (var i = 0; i < 16; i++)
        {
            prefix[i] = (byte)(0xA0 + i);
        }

        prefix[16] = prefix[14];
        prefix[17] = prefix[15];

        byte[] innerPlaintext;
        if (mode == MdcTamperMode.OmitMdc)
        {
            innerPlaintext = [.. prefix, .. literalWire];
        }
        else
        {
            byte[] mdcHeader = mode == MdcTamperMode.WrongMdcHeaderTag ? [0xD2, 0x14] : [0xD3, 0x14];
            byte[] mdcInput = [.. prefix, .. literalWire, .. mdcHeader];
#pragma warning disable CA5350 // SEIPD v1 MDC requires SHA-1 per RFC 4880
            var mdcHash = SHA1.HashData(mdcInput);
#pragma warning restore CA5350
            if (mode == MdcTamperMode.FlipMdcBit)
            {
                mdcHash[^1] ^= 0x01;
            }

            if (mode == MdcTamperMode.TruncateMdcHash)
            {
                mdcHash = mdcHash[..12];
            }

            innerPlaintext = [.. mdcInput, .. mdcHash];
        }

        var encrypted = EncryptAes256CfbOpenPgp(innerPlaintext, sessionKey);
        byte[] seipdBody = [0x01, .. encrypted];

        return BuildPacketStream(
            (PgpPacketTag.SymmetricKeyEncryptedSessionKey, skesk.ToArray()),
            (PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData, seipdBody));
    }

    private static byte[] EncryptAes256CfbOpenPgp(byte[] plaintext, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor();

        var feedback = new byte[16];
        var keystream = new byte[16];
        var output = new byte[plaintext.Length];
        var offset = 0;

        while (offset < plaintext.Length)
        {
            encryptor.TransformBlock(feedback, 0, 16, keystream, 0);
            var blockLen = Math.Min(16, plaintext.Length - offset);
            for (var i = 0; i < blockLen; i++)
            {
                output[offset + i] = (byte)(plaintext[offset + i] ^ keystream[i]);
            }

            if (blockLen == 16)
            {
                Buffer.BlockCopy(output, offset, feedback, 0, 16);
            }

            offset += blockLen;
        }

        return output;
    }

    private static byte[] EncryptStreaming(
        byte[] plaintext,
        byte[] key,
        StreamingAeadAlgorithm algorithm,
        byte[] aad,
        int chunkSize)
    {
        using var src = new MemoryStream(plaintext);
        using var dst = new MemoryStream();
        Crypto.EncryptStream(src, dst, key, algorithm, aad, chunkSize);
        return dst.ToArray();
    }

    private static List<KeyValuePair<string, string>> ParseFlatStringFields(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var list = new List<KeyValuePair<string, string>>();
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            list.Add(new KeyValuePair<string, string>(prop.Name, prop.Value.GetString()!));
        }

        return list;
    }

    private static string BuildSemanticallyEquivalentJwk(
        List<KeyValuePair<string, string>> fields,
        Random rng,
        int iteration)
    {
        var entries = new List<(string RawKey, string RawValue)>(fields.Count + 4);

        foreach (var (key, value) in fields)
        {
            var escapedKey = EncodeJsonStringWithRandomUnicodeEscapes(key, rng, forceAtLeastOne: true);
            var escapedValue = EncodeJsonStringWithRandomUnicodeEscapes(value, rng, forceAtLeastOne: (iteration & 1) == 0);
            entries.Add((escapedKey, escapedValue));
        }

        // Add unknown extra fields of varied JSON types (allowed by RFC 7517, ignored by thumbprint)
        entries.Add((EncodeJsonStringWithRandomUnicodeEscapes("x-chaos-str", rng, forceAtLeastOne: false), "\"extra\\u0021\""));
        entries.Add(("\"x-chaos-num\"", (1000 + iteration).ToString(CultureInfo.InvariantCulture)));
        entries.Add(("\"x-chaos-bool\"", (iteration & 1) == 0 ? "true" : "false"));
        entries.Add(("\"x-chaos-nested\"", "{\"arr\":[1,null,false,\"ok\"],\"obj\":{\"inner\":42}}"));

        // Fisher-Yates shuffle member order
        for (var i = entries.Count - 1; i > 0; i--)
        {
            var j = rng.Next(i + 1);
            (entries[i], entries[j]) = (entries[j], entries[i]);
        }

        var sb = new StringBuilder();
        AppendRandomWhitespace(sb, rng);
        sb.Append('{');
        for (var i = 0; i < entries.Count; i++)
        {
            if (i > 0)
            {
                AppendRandomWhitespace(sb, rng);
                sb.Append(',');
            }

            AppendRandomWhitespace(sb, rng);
            sb.Append(entries[i].RawKey);
            AppendRandomWhitespace(sb, rng);
            sb.Append(':');
            AppendRandomWhitespace(sb, rng);
            sb.Append(entries[i].RawValue);
        }

        AppendRandomWhitespace(sb, rng);
        sb.Append('}');
        AppendRandomWhitespace(sb, rng);
        return sb.ToString();
    }

    private static string EncodeJsonStringWithRandomUnicodeEscapes(string input, Random rng, bool forceAtLeastOne)
    {
        var sb = new StringBuilder(input.Length + 16);
        sb.Append('"');
        var forcedIdx = forceAtLeastOne && input.Length > 0 ? rng.Next(input.Length) : -1;
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (i == forcedIdx || (ch < 128 && rng.Next(5) == 0))
            {
                sb.Append("\\u");
                sb.Append(((int)ch).ToString("x4", CultureInfo.InvariantCulture));
            }
            else
            {
                sb.Append(ch);
            }
        }

        sb.Append('"');
        return sb.ToString();
    }

    private static void AppendRandomWhitespace(StringBuilder sb, Random rng)
    {
        string[] wsTokens = [" ", "  ", "\t", "\n", "\r\n", " \t\n "];
        sb.Append(wsTokens[rng.Next(wsTokens.Length)]);
    }

    private static string SerializeFlatFields(List<KeyValuePair<string, string>> fields)
    {
        var sb = new StringBuilder();
        sb.Append('{');
        for (var i = 0; i < fields.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }

            sb.Append('"').Append(fields[i].Key).Append("\":\"").Append(fields[i].Value).Append('"');
        }

        sb.Append('}');
        return sb.ToString();
    }

    private static string SerializeWithRawOverride(
        List<KeyValuePair<string, string>> fields,
        string targetKey,
        string rawJsonValue)
    {
        var sb = new StringBuilder();
        sb.Append('{');
        for (var i = 0; i < fields.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }

            sb.Append('"').Append(fields[i].Key).Append("\":");
            if (fields[i].Key == targetKey)
            {
                sb.Append(rawJsonValue);
            }
            else
            {
                sb.Append('"').Append(fields[i].Value).Append('"');
            }
        }

        sb.Append('}');
        return sb.ToString();
    }

    private static string SerializeWithStringOverride(
        List<KeyValuePair<string, string>> fields,
        string targetKey,
        string replacementValue) =>
        SerializeWithRawOverride(fields, targetKey, "\"" + replacementValue + "\"");

    private static string SerializeWithUnicodeEscapedDuplicate(
        List<KeyValuePair<string, string>> fields,
        string duplicateKey,
        string duplicateValue)
    {
        var escapedDupKey = $"\\u{(int)duplicateKey[0]:x4}{duplicateKey[1..]}";
        var baseJson = SerializeFlatFields(fields);
        return baseJson[..^1] + ",\"" + escapedDupKey + "\":\"" + duplicateValue + "\"}";
    }

    private static byte[] BuildPacketStream(params (PgpPacketTag Tag, byte[] Body)[] packets)
    {
        using var ms = new MemoryStream();
        using (var writer = new PgpPacketWriter(ms, leaveOpen: true))
        {
            foreach (var (tag, body) in packets)
            {
                writer.WritePacket(tag, body, PgpPacketFormat.New);
            }
        }

        return ms.ToArray();
    }

    private static byte[] ExtractFirstPacket(byte[] wire, PgpPacketTag targetTag)
    {
        var body = ExtractFirstPacketBody(wire, targetTag);
        return BuildPacketStream((targetTag, body));
    }

    private static byte[] ExtractFirstPacketBody(byte[] wire, PgpPacketTag targetTag)
    {
        using var ms = new MemoryStream(wire);
        using var reader = new PgpPacketReader(ms);
        while (reader.ReadNextPacket(out var tag, out var body))
        {
            if (tag == targetTag)
            {
                return body.ToArray();
            }
        }

        throw new InvalidOperationException($"Packet tag {targetTag} not found.");
    }

    private static void DrainPackets(byte[] data)
    {
        using var ms = new MemoryStream(data);
        using var reader = new PgpPacketReader(ms, leaveOpen: false, maxPacketSize: 64 * 1024);
        var count = 0;
        while (reader.ReadNextPacket(out _, out _))
        {
            count++;
            if (count > 10_000)
            {
                throw new InvalidDataException("Excessive packet count.");
            }
        }
    }

    private static byte[] MutateBytes(Random rng, ReadOnlySpan<byte> valid, int iteration) =>
        ChaosFormatParsersTests.MutateBytes(rng, valid, iteration);

    private static void AssertAllowedException(Exception ex, int seed, int scale, string context) =>
        ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, context);

    private static void AssertRejectsWithAllowedException(Action action, int seed, int scale, string context) =>
        ChaosFormatParsersTests.AssertRejectsWithAllowedException(action, seed, scale, context);

    private static void RunNoUnhandledCrash(Action action, int seed, int scale, string context)
    {
        var ex = Record.Exception(action);
        if (ex is not null)
        {
            AssertAllowedException(ex, seed, scale, context);
        }
    }

    /// <summary>
    /// Hostile non-seekable <see cref="Stream"/> wrapper simulating 1-byte trickle reads, randomized short reads,
    /// and deterministic mid-stream cancellation triggers.
    /// </summary>
    private sealed class HostileChaosStream : Stream
    {
        private readonly byte[] data;
        private readonly int maxReadBytes;
        private readonly Random? rng;
        private readonly int? cancelAfterBytes;
        private readonly CancellationTokenSource? ctsToCancel;
        private int position;

        public HostileChaosStream(
            byte[] data,
            int maxReadBytes,
            Random? rng,
            int? cancelAfterBytes = null,
            CancellationTokenSource? ctsToCancel = null)
        {
            this.data = data;
            this.maxReadBytes = Math.Max(1, maxReadBytes);
            this.rng = rng;
            this.cancelAfterBytes = cancelAfterBytes;
            this.ctsToCancel = ctsToCancel;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (position >= data.Length || count <= 0)
            {
                return 0;
            }

            var remaining = data.Length - position;
            var stepCap = rng is null ? maxReadBytes : rng.Next(1, maxReadBytes + 1);
            var toCopy = Math.Min(count, Math.Min(remaining, stepCap));

            Buffer.BlockCopy(data, position, buffer, offset, toCopy);
            position += toCopy;
            return toCopy;
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (cancelAfterBytes.HasValue && position >= cancelAfterBytes.Value && ctsToCancel is not null)
            {
                ctsToCancel.Cancel();
                cancellationToken.ThrowIfCancellationRequested();
            }

            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();

            if (position >= data.Length || buffer.Length <= 0)
            {
                return 0;
            }

            var remaining = data.Length - position;
            var stepCap = rng is null ? maxReadBytes : rng.Next(1, maxReadBytes + 1);
            var toCopy = Math.Min(buffer.Length, Math.Min(remaining, stepCap));

            data.AsSpan(position, toCopy).CopyTo(buffer.Span);
            position += toCopy;

            if (cancelAfterBytes.HasValue && position >= cancelAfterBytes.Value && ctsToCancel is not null)
            {
                ctsToCancel.Cancel();
            }

            return toCopy;
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
