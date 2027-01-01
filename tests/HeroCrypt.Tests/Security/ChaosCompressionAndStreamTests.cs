using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Armor;
using HeroCrypt.Primitives.Compression;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Primitives.S2K;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Security;

/// <summary>
/// Deterministic chaos and fuzzing security tests hammering OpenPGP wire packet/armor/S2K/SEIPD/SKESK parsers,
/// compression decoders (Zip/Deflate, Zlib, BZip2) with decompression-bomb protection,
/// and <see cref="StreamingAead"/> chunk framing and authentication invariants.
/// </summary>
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.INPUT_VALIDATION)]
public sealed class ChaosCompressionAndStreamTests
{
    private static readonly byte[] SamplePayload = "HeroCrypt OpenPGP, compression, and streaming AEAD chaos test payload!"u8.ToArray();

    private static int ResolveScale() => ChaosFormatParsersTests.ResolveScale();

    [Fact]
    public void OpenPgp_PacketReaderAndHeader_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ChaosFormatParsersTests.ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x2001);

        // Build a valid multi-packet OpenPGP stream
        byte[] validStream;
        using (var ms = new MemoryStream())
        {
            using (var writer = new PgpPacketWriter(ms))
            {
                writer.WritePacket(PgpPacketTag.LiteralData, new PgpLiteralDataPacket(PgpLiteralDataFormat.Binary, "test.bin", DateTimeOffset.UnixEpoch, SamplePayload).ToArray(), PgpPacketFormat.New);
                writer.WritePacket(PgpPacketTag.Marker, "PGP"u8.ToArray(), PgpPacketFormat.Old);
                writer.WritePacket(PgpPacketTag.Padding, new byte[16], PgpPacketFormat.New);
            }

            validStream = ms.ToArray();
        }

        // 1. Crafted adversarial packet headers & partial-body DoS inputs
        byte[][] adversarialPackets =
        [
            [],
            [0x00], // Bit 7 clear
            [0x7F, 0x01, 0x00], // Bit 7 clear
            [0xC0], // New format, truncated length
            [0xCB, 0xC0], // New format 2-octet length truncated
            [0xCB, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF], // New format 5-octet 2 GiB length bomb
            [0xCB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // New format 5-octet 4 GiB length bomb
            [0xCB, 0xFF, 0x00, 0x01, 0x00, 0x00, 0x01], // Claimed 65536 bytes, only 1 available
            [0x80], // Old format tag 0, 1-byte length truncated
            [0x81, 0x00], // Old format 2-byte length truncated
            [0x82, 0x7F, 0xFF, 0xFF, 0xFF], // Old format 4-byte 2 GiB length bomb
            [0x82, 0xFF, 0xFF, 0xFF, 0xFF], // Old format 4-byte 4 GiB length bomb
            [0xCB, 0xFE], // Partial body exponent 30 (2^30 = 1 GiB) DoS
            [0xCB, 0xF0, 0x01, 0x02], // Partial body exponent 16 (64 KiB) truncated
            [0xCB, 0xE0, 0xAA], // Partial body 1 byte followed by unexpected EOF
            [0xCB, 0xE0, 0xAA, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF], // Partial body followed by 5-octet 2 GiB bomb
            [0xCB, 0xE0, 0xAA, 0xE0, 0xBB, 0xE0, 0xCC], // Partial body never terminated
            [0xD2, 0x01], // SEIPD tag with 1 byte claimed, 0 available
        ];

        for (var i = 0; i < adversarialPackets.Length; i++)
        {
            var data = adversarialPackets[i];
            var ex = Record.Exception(() => DrainPackets(data, maxPacketSize: 64 * 1024));
            if (ex is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"PgpPacketReader adversarial[{i}]");
            }

            var hdrEx = Record.Exception(() => PgpPacketHeader.TryRead(data, out _, out _));
            if (hdrEx is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(hdrEx, seed, scale, $"PgpPacketHeader adversarial[{i}]");
            }
        }

        // 2. Boundary buffers & 250 * scale random mutations
        var boundaries = ChaosFormatParsersTests.CreateBoundaryBuffers(rng);
        for (var i = 0; i < boundaries.Length; i++)
        {
            var buf = boundaries[i];
            var ex = Record.Exception(() => DrainPackets(buf, maxPacketSize: 64 * 1024));
            if (ex is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"PgpPacketReader boundary[{i}]");
            }
        }

        for (var i = 0; i < 250 * scale; i++)
        {
            var mutated = ChaosFormatParsersTests.MutateBytes(rng, validStream, i);
            var ex = Record.Exception(() => DrainPackets(mutated, maxPacketSize: 64 * 1024));
            if (ex is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"PgpPacketReader mutated iter={i}");
            }
        }
    }

    [Fact]
    public void OpenPgp_Armor_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ChaosFormatParsersTests.ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x2002);

        var validArmored = ArmorBuilder.Create()
            .WithType(ArmorType.Message)
            .WithHeader("Version", "HeroCrypt Chaos")
            .WithHeader("Comment", "Deterministic test")
            .Encode(SamplePayload);

        var decoded = ArmorBuilder.Create().Decode(validArmored);
        Assert.Equal(SamplePayload, decoded.Data);
        Assert.True(ArmorBuilder.Create().VerifyChecksum(validArmored));

        // 1. Targeted malformed armor blocks
        string[] craftedMalformed =
        [
            "",
            "   \r\n\n  ",
            "-----BEGIN PGP MESSAGE-----",
            "-----BEGIN PGP MESSAGE-----\n-----END PGP MESSAGE-----", // missing blank separator
            "-----BEGIN PGP UNKNOWN-----\n\nAAAA\n-----END PGP UNKNOWN-----",
            validArmored.Replace("-----END PGP MESSAGE-----", "-----END PGP SIGNATURE-----", StringComparison.Ordinal),
            validArmored.Replace("-----END PGP MESSAGE-----", "-----END PGP MESSAGE---", StringComparison.Ordinal),
            validArmored.Replace("Version: HeroCrypt Chaos", "MalformedHeaderWithoutColon", StringComparison.Ordinal),
            validArmored.Replace("Version: HeroCrypt Chaos", ": EmptyHeaderKey", StringComparison.Ordinal),
            validArmored.Replace("\n=", "\n=AAAA\n=", StringComparison.Ordinal), // duplicate CRC24
            validArmored.Replace("\n=", "\n=AAA\n", StringComparison.Ordinal), // short CRC24
            validArmored.Replace("\n=", "\n=AAAAA\n", StringComparison.Ordinal), // long CRC24
            validArmored.Replace("\n=", "\n=!!!!\n", StringComparison.Ordinal), // invalid base64 CRC24
            "-----BEGIN PGP MESSAGE-----\n\n!!!NOT_BASE64!!!\n-----END PGP MESSAGE-----",
            "-----BEGIN PGP MESSAGE-----\n\nA\n-----END PGP MESSAGE-----",
            validArmored + "\nTRAILING GARBAGE",
        ];

        for (var i = 0; i < craftedMalformed.Length; i++)
        {
            var text = craftedMalformed[i];
            if (text.EndsWith("TRAILING GARBAGE", StringComparison.Ordinal))
            {
                // Trailing text after END marker may be ignored or rejected; either way must never crash
                var trailingEx = Record.Exception(() => ArmorBuilder.Create().Decode(text));
                if (trailingEx is not null)
                {
                    ChaosFormatParsersTests.AssertAllowedException(trailingEx, seed, scale, $"Armor trailing[{i}]");
                }

                continue;
            }

            ChaosFormatParsersTests.AssertRejectsWithAllowedException(
                () => ArmorBuilder.Create().Decode(text),
                seed,
                scale,
                $"Armor craftedMalformed[{i}]");
        }

        // 2. Flip CRC24 characters -> VerifyChecksum MUST return false and Decode MUST fail
        var crcIdx = validArmored.LastIndexOf("\n=", StringComparison.Ordinal);
        Assert.True(crcIdx > 0);
        for (var offset = 2; offset < 6; offset++)
        {
            var chars = validArmored.ToCharArray();
            chars[crcIdx + offset] = chars[crcIdx + offset] == 'A' ? 'B' : 'A';
            var badCrc = new string(chars);

            Assert.False(ArmorBuilder.Create().VerifyChecksum(badCrc), $"[seed=0x{seed:X8}, scale={scale}] Armor accepted corrupted CRC24 at offset {offset}");
            ChaosFormatParsersTests.AssertRejectsWithAllowedException(
                () => ArmorBuilder.Create().Decode(badCrc),
                seed,
                scale,
                $"Armor corrupted CRC24 offset={offset}");
        }

        // 3. 200 * scale random string mutations of armored text
        for (var i = 0; i < 200 * scale; i++)
        {
            var mutated = MutateText(rng, validArmored, i);
            var ex = Record.Exception(() =>
            {
                _ = ArmorBuilder.Create().TryDecode(mutated, out _);
                _ = ArmorBuilder.Create().VerifyChecksum(mutated);
            });
            if (ex is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"Armor mutated iter={i}");
            }
        }
    }

    [Fact]
    public void OpenPgp_Packets_Mpi_S2K_Keys_Signatures_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ChaosFormatParsersTests.ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x2003);

        // Generate fast Ed25519 + X25519 OpenPGP key pair and signed message
        var keyGen = PgpKeyGenerator.Create()
            .WithUserId("Chaos Test <chaos@example.com>")
            .GenerateEd25519WithX25519Subkey();

        var pubRingBytes = keyGen.PublicKeyRing.ToArray();
        var secRingBytes = keyGen.SecretKeyRing.ToArray();
        var pubKeyBytes = keyGen.PublicKeyRing.MasterKey.ToArray();
        var secKeyBytes = keyGen.SecretKeyRing.MasterKey.ToArray();

        using var signer = PgpSignatureSigner.Create().WithSecretKeyRing(keyGen.SecretKeyRing);
        var signedMsg = signer.Sign(SamplePayload);
        var sigBytes = signedMsg.Signature.ToArray();
        Assert.True(PgpSignaturePacket.TryRead(sigBytes, out var originalSigPacket, out _));

        using (var verifier = PgpSignatureVerifier.Create().WithPublicKeyRing(keyGen.PublicKeyRing))
        {
            Assert.True(verifier.Verify(signedMsg).IsValid);
        }

        // 1. Targeted malformed MPI buffers (bit counts 0, 1, 0xFFFF, truncated, leading zeros)
        byte[][] craftedMpis =
        [
            [],
            [0x00],
            [0x00, 0x00],
            [0x00, 0x01],
            [0xFF, 0xFF], // 65535 bits claimed, 0 bytes available
            [0xFF, 0xFF, 0x01, 0x02, 0x03],
            [0x00, 0x09, 0x01], // 9 bits -> needs 2 bytes, only 1
            [0x00, 0x08, 0x00], // non-canonical leading zero byte
            [0x00, 0x10, 0x00, 0xFF],
        ];

        for (var i = 0; i < craftedMpis.Length; i++)
        {
            var mpi = craftedMpis[i];
            var ex1 = Record.Exception(() => Mpi.TryRead(mpi, out _, out _));
            if (ex1 is not null) ChaosFormatParsersTests.AssertAllowedException(ex1, seed, scale, $"Mpi.TryRead crafted[{i}]");

            var ex2 = Record.Exception(() => Mpi.Read(mpi, out _));
            if (ex2 is not null) ChaosFormatParsersTests.AssertAllowedException(ex2, seed, scale, $"Mpi.Read crafted[{i}]");

            var ex3 = Record.Exception(() => Mpi.ReadBytes(mpi, out _));
            if (ex3 is not null) ChaosFormatParsersTests.AssertAllowedException(ex3, seed, scale, $"Mpi.ReadBytes crafted[{i}]");
        }

        // 2. Targeted bogus S2K specifiers (all unknown types, invalid Argon2 t/p/m, truncated)
        byte[][] craftedS2k =
        [
            [],
            [0x00], // Simple truncated
            [0x01, 0x08, 0x01, 0x02], // Salted truncated
            [0x02, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], // Reserved type 2
            [0x03, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], // Iterated missing count byte
            [0x03, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xFF], // Unknown hash ID 255
            [0x04, .. new byte[18]], // Argon2 truncated (19 bytes)
            [0x04, .. new byte[16], 0, 1, 16], // Argon2 passes=0
            [0x04, .. new byte[16], 1, 0, 16], // Argon2 parallelism=0
            [0x04, .. new byte[16], 1, 1, 0], // Argon2 m=0 (<3)
            [0x04, .. new byte[16], 1, 1, 2], // Argon2 m=2 (<3)
            [0x04, .. new byte[16], 1, 4, 4], // Argon2 m=4 (<5 required for p=4)
            [0x04, .. new byte[16], 1, 1, 32], // Argon2 m=32 (>31)
            [0x04, .. new byte[16], 1, 1, 255], // Argon2 m=255 (>31)
            [0xFF, 0xFF, 0xFF, 0xFF], // Unknown type 255
        ];

        for (var i = 0; i < craftedS2k.Length; i++)
        {
            var buf = craftedS2k[i];
            var ex1 = Record.Exception(() => PgpS2KSpecifier.TryRead(buf, out _, out _, out _));
            if (ex1 is not null) ChaosFormatParsersTests.AssertAllowedException(ex1, seed, scale, $"PgpS2KSpecifier crafted[{i}]");

            var ex2 = Record.Exception(() => S2KParameters.Parse(buf, out _));
            if (ex2 is not null) ChaosFormatParsersTests.AssertAllowedException(ex2, seed, scale, $"S2KParameters crafted[{i}]");
        }

        // 3. 200 * scale chaos mutations across key packets, key rings, signature packets, and signature verification
        using var verifyBuilder = PgpSignatureVerifier.Create().WithPublicKeyRing(keyGen.PublicKeyRing);
        for (var i = 0; i < 200 * scale; i++)
        {
            var mutPubKey = ChaosFormatParsersTests.MutateBytes(rng, pubKeyBytes, i);
            var ex1 = Record.Exception(() => PgpPublicKeyPacket.TryRead(mutPubKey, false, out _, out _));
            if (ex1 is not null) ChaosFormatParsersTests.AssertAllowedException(ex1, seed, scale, $"PgpPublicKeyPacket iter={i}");

            var mutSecKey = ChaosFormatParsersTests.MutateBytes(rng, secKeyBytes, i);
            var ex2 = Record.Exception(() => PgpSecretKeyPacket.TryRead(mutSecKey, false, out _, out _));
            if (ex2 is not null) ChaosFormatParsersTests.AssertAllowedException(ex2, seed, scale, $"PgpSecretKeyPacket iter={i}");

            var mutPubRing = ChaosFormatParsersTests.MutateBytes(rng, pubRingBytes, i);
            var ex3 = Record.Exception(() => PgpPublicKeyRing.TryRead(mutPubRing, out _, out _));
            if (ex3 is not null) ChaosFormatParsersTests.AssertAllowedException(ex3, seed, scale, $"PgpPublicKeyRing iter={i}");

            var mutSecRing = ChaosFormatParsersTests.MutateBytes(rng, secRingBytes, i);
            var ex4 = Record.Exception(() => PgpSecretKeyRing.TryRead(mutSecRing, out _, out _));
            if (ex4 is not null) ChaosFormatParsersTests.AssertAllowedException(ex4, seed, scale, $"PgpSecretKeyRing iter={i}");

            var mutSig = ChaosFormatParsersTests.MutateBytes(rng, sigBytes, i);
            if (!mutSig.AsSpan().SequenceEqual(sigBytes))
            {
                var parsed = false;
                PgpSignaturePacket parsedSig = default;
                PgpSignatureResult verifyResult = default;
                var ex5 = Record.Exception(() =>
                {
                    parsed = PgpSignaturePacket.TryRead(mutSig, out parsedSig, out _);
                    if (parsed)
                    {
                        verifyResult = verifyBuilder.Verify(SamplePayload, parsedSig);
                    }
                });
                if (ex5 is not null)
                {
                    ChaosFormatParsersTests.AssertAllowedException(ex5, seed, scale, $"PgpSignaturePacket iter={i}");
                }
                else if (parsed && verifyResult.IsValid)
                {
                    Assert.True(
                        OnlyNonCriticalUnhashedSubpacketsChanged(originalSigPacket, parsedSig),
                        $"[seed=0x{seed:X8}, scale={scale}] Corrupted OpenPGP signature iter={i} unexpectedly verified as valid!");
                }
            }
        }
    }

    [Fact]
    public void OpenPgp_S2K_DoSProtection_RejectsExcessiveArgon2AndBogusCountsWithinBoundedTime()
    {
        var seed = ChaosFormatParsersTests.ResolveSeed();
        var scale = ResolveScale();
        var passphrase = "chaos-passphrase"u8.ToArray();
        var salt16 = new byte[16];
        var iv12 = new byte[12];
        var fakeCt = new byte[48];

        // 1. Hostile Argon2 S2K memory exponents (20..31 -> 1 GiB .. 2 TiB) MUST be rejected immediately
        var sw = Stopwatch.StartNew();
        for (byte memExp = 20; memExp <= 31; memExp++)
        {
            byte[] s2kSpec = [0x04, .. salt16, 1, 1, memExp];
            var skesk = new PgpSymmetricKeyEncryptedSessionKeyPacket(
                SymmetricCipherAlgorithm.Aes256,
                AeadAlgorithm.Gcm,
                s2kSpec,
                iv12,
                fakeCt);

            ChaosFormatParsersTests.AssertRejectsWithAllowedException(
                () => skesk.DecryptSessionKey(passphrase),
                seed,
                scale,
                $"SKESK v6 Argon2 DoS memExp={memExp}");
        }

        // 2. Hostile Argon2 S2K work product (memory=512 MiB, passes=4..255 > MaxArgon2WorkKiB) MUST be rejected immediately
        foreach (byte passes in new byte[] { 4, 16, 128, 255 })
        {
            byte[] s2kSpec = [0x04, .. salt16, passes, 1, 19];
            var skesk = new PgpSymmetricKeyEncryptedSessionKeyPacket(
                SymmetricCipherAlgorithm.Aes256,
                AeadAlgorithm.Gcm,
                s2kSpec,
                iv12,
                fakeCt);

            ChaosFormatParsersTests.AssertRejectsWithAllowedException(
                () => skesk.DecryptSessionKey(passphrase),
                seed,
                scale,
                $"SKESK v6 Argon2 DoS passes={passes} memExp=19");
        }

        sw.Stop();
        Assert.True(
            sw.ElapsedMilliseconds < 1000,
            $"[seed=0x{seed:X8}, scale={scale}] Argon2 S2K DoS rejections took {sw.ElapsedMilliseconds}ms (expected < 1000ms).");

        // 3. Crafted IteratedAndSalted S2K with bogus/maximum encodedCount (0xFF = 65,011,712 bytes) in a SKESK packet:
        //    Verify S2KParameters.Parse accepts valid encoding and check resource behavior when deriving under default policy.
        byte[] maxIterS2k = [0x03, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0xFF];
        var parsedIter = S2KParameters.Parse(maxIterS2k, out var consumed);
        Assert.Equal(11, consumed);
        Assert.Equal(0xFF, parsedIter.EncodedCount);

        // Verify tight custom S2KResourceLimits also rejects low-exponent Argon2 that exceeds budget
        var tightPolicy = SecurityPolicyOptions.Default with
        {
            S2KLimits = new S2KResourceLimits { MaxArgon2MemoryKiB = 64, MaxArgon2WorkKiB = 128 }
        };
        byte[] medArgon2 = [0x04, .. salt16, 3, 1, 10]; // 2^10 = 1024 KiB > 64 KiB
        var medParams = S2KParameters.Parse(medArgon2);
        ChaosFormatParsersTests.AssertRejectsWithAllowedException(
            () => medParams.DeriveKey(passphrase, 32, tightPolicy),
            seed,
            scale,
            "S2KParameters tight Argon2 policy");
    }

    [Fact]
    public void OpenPgp_SeipdV1AndV2_SkeskV6_SignAndEncrypt_ChaosMutations_RejectWithoutUnhandledCrash()
    {
        var seed = ChaosFormatParsersTests.ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x2004);
        const string passphrase = "chaos-test-passphrase-2026";

        var keyGen = PgpKeyGenerator.Create()
            .WithUserId("Chaos Encrypt <enc@example.com>")
            .GenerateEd25519WithX25519Subkey();

        // Build reference valid encrypted messages covering SEIPD v1, SEIPD v2 (GCM/EAX/OCB), SKESK v6, and nested Sign-and-Encrypt
        var validMessages = new List<(string Label, byte[] Bytes, bool UsePassphrase)>
        {
            ("SEIPD-v1-SKESK-v4", EncryptMessage(passphrase, null, null, AeadAlgorithm.None, PgpCompressionAlgorithm.Uncompressed), true),
            ("SEIPD-v2-GCM-SKESK-v6", EncryptMessage(passphrase, null, null, AeadAlgorithm.Gcm, PgpCompressionAlgorithm.Uncompressed), true),
            ("SEIPD-v2-EAX-SKESK-v6", EncryptMessage(passphrase, null, null, AeadAlgorithm.Eax, PgpCompressionAlgorithm.Uncompressed), true),
            ("SEIPD-v2-OCB-SKESK-v6", EncryptMessage(passphrase, null, null, AeadAlgorithm.Ocb, PgpCompressionAlgorithm.Uncompressed), true),
            ("SEIPD-v2-GCM-PKESK-v6-SignEncrypt-Zlib", EncryptMessage(null, keyGen.PublicKeyRing, keyGen.SecretKeyRing, AeadAlgorithm.Gcm, PgpCompressionAlgorithm.Zlib), false),
            ("SEIPD-v1-PKESK-v3-SignEncrypt-Zip", EncryptMessage(null, keyGen.PublicKeyRing, keyGen.SecretKeyRing, AeadAlgorithm.None, PgpCompressionAlgorithm.Zip), false),
        };

        // Sanity-check all reference messages decrypt cleanly
        using var passDec = CreateDecryptor(passphrase, keyGen.SecretKeyRing, keyGen.PublicKeyRing);
        using var keyDec = CreateDecryptor(null, keyGen.SecretKeyRing, keyGen.PublicKeyRing);
        foreach (var (label, bytes, usePassphrase) in validMessages)
        {
            var dec = usePassphrase ? passDec : keyDec;
            Assert.True(dec.TryDecrypt(bytes, out var msg, out var err), $"Reference {label} failed to decrypt: {err}");
            Assert.Equal(SamplePayload, msg.Data.ToArray());
        }

        // 1. Boundary buffers against decryptor
        var boundaries = ChaosFormatParsersTests.CreateBoundaryBuffers(rng);
        for (var i = 0; i < boundaries.Length; i++)
        {
            var buf = boundaries[i];
            var ok = false;
            var ex = Record.Exception(() => ok = passDec.TryDecrypt(buf, out _, out _));
            if (ex is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"PgpMessageDecryptor boundary[{i}]");
            }
            else
            {
                Assert.False(ok, $"[seed=0x{seed:X8}, scale={scale}] PgpMessageDecryptor unexpectedly decrypted boundary[{i}]!");
            }
        }

        // 2. 120 * scale chaos mutations across all 6 message formats
        for (var i = 0; i < 120 * scale; i++)
        {
            var (label, validBytes, usePassphrase) = validMessages[i % validMessages.Count];
            var mutated = ChaosFormatParsersTests.MutateBytes(rng, validBytes, i);
            if (mutated.AsSpan().SequenceEqual(validBytes))
            {
                continue;
            }

            var dec = usePassphrase ? passDec : keyDec;
            var ok = false;
            PgpDecryptedMessage decrypted = default;
            var ex = Record.Exception(() => ok = dec.TryDecrypt(mutated, out decrypted, out _));
            if (ex is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"OpenPGP {label} iter={i}");
                continue;
            }

            if (ok)
            {
                // Trailing bytes appended after a valid SEIPD packet that happen to start with an ignored packet tag could occur ONLY if the prefix is identical.
                var isExactPrefixWithTrailing = mutated.Length > validBytes.Length &&
                                                mutated.AsSpan(0, validBytes.Length).SequenceEqual(validBytes);
                Assert.True(
                    isExactPrefixWithTrailing && decrypted.Data.Span.SequenceEqual(SamplePayload),
                    $"[seed=0x{seed:X8}, scale={scale}] Security invariant violated: mutated {label} iter={i} (len {mutated.Length} vs {validBytes.Length}) decrypted!");
            }
        }

        // 3. Targeted single-bit flips inside every SEIPD v1/v2 ciphertext & tag region MUST ALWAYS fail authentication
        foreach (var (label, validBytes, usePassphrase) in validMessages)
        {
            var dec = usePassphrase ? passDec : keyDec;
            int[] flipPositions = [validBytes.Length - 1, validBytes.Length - 8, validBytes.Length - 16, validBytes.Length / 2];
            foreach (var pos in flipPositions)
            {
                if (pos < 0 || pos >= validBytes.Length)
                {
                    continue;
                }

                var flipped = (byte[])validBytes.Clone();
                flipped[pos] ^= 0x01;

                var ok = false;
                var ex = Record.Exception(() => ok = dec.TryDecrypt(flipped, out _, out _));
                if (ex is not null)
                {
                    ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"OpenPGP bit-flip {label} pos={pos}");
                }
                else
                {
                    Assert.False(ok, $"[seed=0x{seed:X8}, scale={scale}] Bit-flipped {label} at pos={pos} bypassed integrity verification!");
                }
            }
        }
    }

    [Fact]
    public void Compression_Zip_Zlib_Bzip2_ChaosAndBombProtection_RejectWithoutOom()
    {
        var seed = ChaosFormatParsersTests.ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x2005);

        CompressionAlgorithm[] algorithms = [CompressionAlgorithm.Zip, CompressionAlgorithm.Zlib, CompressionAlgorithm.Bzip2];
        var validCompressed = new Dictionary<CompressionAlgorithm, byte[]>();

        foreach (var alg in algorithms)
        {
            var compressed = CompressionCore.Compress(SamplePayload, alg);
            var roundTrip = CompressionCore.Decompress(compressed, alg, maxDecompressedSize: 4096);
            Assert.Equal(SamplePayload, roundTrip);
            validCompressed[alg] = compressed;
        }

        // 1. Synthetic decompression bombs (4 MiB zeros -> tiny compressed payload, strict 16 KiB limit)
        var bombPlaintext = new byte[4 * 1024 * 1024]; // 4 MiB of zeros (~1000x-50000x compression ratio)
        var sw = Stopwatch.StartNew();
        foreach (var alg in algorithms)
        {
            var bombPayload = CompressionCore.Compress(bombPlaintext, alg, CompressionLevel.Optimal);
            Assert.True(bombPayload.Length < 32 * 1024, $"Expected high-ratio {alg} bomb, got {bombPayload.Length} bytes");

            foreach (var limit in new[] { 1, 1024, 16 * 1024, 64 * 1024 })
            {
                var ex = Record.Exception(() => CompressionCore.Decompress(bombPayload, alg, maxDecompressedSize: limit));
                Assert.NotNull(ex);
                Assert.IsType<InvalidDataException>(ex);
            }

            // Also verify via PgpCompressedDataPacket with bounded limit
            var pgpAlg = alg switch
            {
                CompressionAlgorithm.Zip => PgpCompressionAlgorithm.Zip,
                CompressionAlgorithm.Zlib => PgpCompressionAlgorithm.Zlib,
                _ => PgpCompressionAlgorithm.BZip2,
            };
            var packet = new PgpCompressedDataPacket(pgpAlg, bombPayload);
            var pktEx = Record.Exception(() => packet.Decompress(maxDecompressedSize: 16 * 1024));
            Assert.NotNull(pktEx);
            Assert.IsType<InvalidDataException>(pktEx);
        }

        sw.Stop();
        Assert.True(
            sw.ElapsedMilliseconds < 2000,
            $"[seed=0x{seed:X8}, scale={scale}] Decompression bomb checks took {sw.ElapsedMilliseconds}ms (expected < 2000ms).");

        // 2. Targeted BZip2 adversarial streams (invalid header, bad block size, bad magic, bad origPtr, truncated)
        byte[][] craftedBzip2 =
        [
            [],
            "BZh"u8.ToArray(),
            "BZh01234567890"u8.ToArray(), // block size '0'
            "BZh:1234567890"u8.ToArray(), // block size ':'
            "BZh9\x31\x41\x59\x26\x53\x59\x00\x00\x00\x00\x00\x00\x00"u8.ToArray(), // truncated block after magic
            "BZh1\x17\x72\x45\x38\x50\x90\xFF\xFF\xFF\xFF"u8.ToArray(), // empty stream with bad combined CRC
            "BZh9\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"u8.ToArray(), // bad block magic
        ];

        for (var i = 0; i < craftedBzip2.Length; i++)
        {
            ChaosFormatParsersTests.AssertRejectsWithAllowedException(
                () => Bzip2Compression.Decompress(craftedBzip2[i], maxDecompressedSize: 16 * 1024),
                seed,
                scale,
                $"Bzip2 crafted[{i}]");
        }

        // 3. 300 * scale chaos mutations across Zip, Zlib, and BZip2 with bounded 64 KiB output
        for (var i = 0; i < 300 * scale; i++)
        {
            var alg = algorithms[i % algorithms.Length];
            var baseStream = validCompressed[alg];
            var mutated = ChaosFormatParsersTests.MutateBytes(rng, baseStream, i);

            var ex = Record.Exception(() =>
            {
                var output = CompressionCore.Decompress(mutated, alg, maxDecompressedSize: 64 * 1024);
                Assert.True(output.Length <= 64 * 1024, $"[seed=0x{seed:X8}, scale={scale}] Decompress exceeded bound for {alg} iter={i}");
            });
            if (ex is not null)
            {
                ChaosFormatParsersTests.AssertAllowedException(ex, seed, scale, $"Compression {alg} iter={i}");
            }
        }
    }

    [Fact]
    public async Task StreamingAead_ChaosAndChunkTampering_RejectWithoutUnhandledCrashAsync()
    {
        var seed = ChaosFormatParsersTests.ResolveSeed();
        var scale = ResolveScale();
        var rng = new Random(seed ^ 0x2006);

        var key = new byte[StreamingAead.KeySize];
        rng.NextBytes(key);
        var aad = "chaos-stream-aad"u8.ToArray();

        // Multi-chunk plaintext (chunkSize = 64, 5 chunks = 300 bytes: 64+64+64+64+44)
        const int chunkSize = StreamingAead.MinChunkSize; // 64 bytes
        var plaintext = new byte[(chunkSize * 4) + 44];
        rng.NextBytes(plaintext);

        StreamingAeadAlgorithm[] algorithms =
        [
            StreamingAeadAlgorithm.Aes256Gcm,
            StreamingAeadAlgorithm.ChaCha20Poly1305,
            StreamingAeadAlgorithm.XChaCha20Poly1305,
        ];

        foreach (var alg in algorithms)
        {
            var ct = EncryptStreamingAead(plaintext, key, alg, aad, chunkSize);
            var rt = DecryptStreamingAead(ct, key, aad);
            Assert.Equal(plaintext, rt);

            var nonceSize = alg == StreamingAeadAlgorithm.XChaCha20Poly1305 ? 24 : 12;
            var headerSize = 10 + nonceSize;
            var fullChunkWireSize = chunkSize + StreamingAead.TagSize; // 80 bytes
            var finalChunkWireSize = 44 + StreamingAead.TagSize; // 60 bytes
            Assert.Equal(headerSize + (4 * fullChunkWireSize) + finalChunkWireSize, ct.Length);

            // Extract header and individual chunks
            var header = ct[..headerSize];
            var chunk0 = ct[headerSize..(headerSize + fullChunkWireSize)];
            var chunk1 = ct[(headerSize + fullChunkWireSize)..(headerSize + (2 * fullChunkWireSize))];
            var chunk2 = ct[(headerSize + (2 * fullChunkWireSize))..(headerSize + (3 * fullChunkWireSize))];
            var chunk3 = ct[(headerSize + (3 * fullChunkWireSize))..(headerSize + (4 * fullChunkWireSize))];
            var chunkFinal = ct[(headerSize + (4 * fullChunkWireSize))..];

            // 1. Chunk reordering (swap chunk 0 & chunk 1, swap chunk 2 & chunk 3, reverse)
            byte[] swapped01 = [.. header, .. chunk1, .. chunk0, .. chunk2, .. chunk3, .. chunkFinal];
            AssertStreamingRejects(swapped01, key, aad, seed, scale, $"{alg} chunk-reorder 0<->1");

            byte[] swapped23 = [.. header, .. chunk0, .. chunk1, .. chunk3, .. chunk2, .. chunkFinal];
            AssertStreamingRejects(swapped23, key, aad, seed, scale, $"{alg} chunk-reorder 2<->3");

            // 2. Chunk duplication (duplicate chunk 0, duplicate final chunk)
            byte[] dupFirst = [.. header, .. chunk0, .. chunk0, .. chunk1, .. chunk2, .. chunk3, .. chunkFinal];
            AssertStreamingRejects(dupFirst, key, aad, seed, scale, $"{alg} chunk-dup first");

            byte[] dupFinal = [.. header, .. chunk0, .. chunk1, .. chunk2, .. chunk3, .. chunkFinal, .. chunkFinal];
            AssertStreamingRejects(dupFinal, key, aad, seed, scale, $"{alg} chunk-dup final");

            // 3. Chunk dropping & truncated final chunk (tests isFinal AAD binding!)
            byte[] dropFinal = [.. header, .. chunk0, .. chunk1, .. chunk2, .. chunk3];
            AssertStreamingRejects(dropFinal, key, aad, seed, scale, $"{alg} drop-final-chunk");

            byte[] dropMiddle = [.. header, .. chunk0, .. chunk2, .. chunk3, .. chunkFinal];
            AssertStreamingRejects(dropMiddle, key, aad, seed, scale, $"{alg} drop-middle-chunk");

            foreach (var trim in new[] { 1, 8, 16, 20, finalChunkWireSize - 1 })
            {
                var truncated = ct[..^trim];
                AssertStreamingRejects(truncated, key, aad, seed, scale, $"{alg} truncate-final-{trim}");
            }

            // 4. Trailing bytes appended after final chunk
            byte[] trailing = [.. ct, 0x00];
            AssertStreamingRejects(trailing, key, aad, seed, scale, $"{alg} trailing-1-byte");

            // 5. Mutated header fields (magic, version, algId, chunkSize, baseNonce)
            for (var hPos = 0; hPos < headerSize; hPos++)
            {
                var mutHeader = (byte[])ct.Clone();
                mutHeader[hPos] ^= 0x01;
                AssertStreamingRejects(mutHeader, key, aad, seed, scale, $"{alg} header-flip pos={hPos}");
            }

            // 6. Async path check on reordered and truncated stream
            var asyncEx = await Record.ExceptionAsync(async () =>
            {
                using var src = new MemoryStream(swapped01);
                using var dst = new MemoryStream();
                await Crypto.DecryptStreamAsync(src, dst, key, aad, TestContext.Current.CancellationToken);
            });
            Assert.NotNull(asyncEx);
            ChaosFormatParsersTests.AssertAllowedException(asyncEx, seed, scale, $"{alg} DecryptStreamAsync reordered");

            // 7. 70 * scale random chaos mutations per algorithm
            for (var i = 0; i < 70 * scale; i++)
            {
                var mutated = ChaosFormatParsersTests.MutateBytes(rng, ct, i);
                if (mutated.AsSpan().SequenceEqual(ct))
                {
                    continue;
                }

                AssertStreamingRejects(mutated, key, aad, seed, scale, $"{alg} random-mutation iter={i}");
            }
        }

        // 8. Huge chunk-size header DoS (must reject instantly without allocating gigabytes)
        int[] hostileChunkSizes =
        [
            0,
            -1,
            int.MinValue,
            StreamingAead.MinChunkSize - 1,
            StreamingAead.MaxChunkSize + 1,
            64 * 1024 * 1024,
            512 * 1024 * 1024,
            int.MaxValue,
            unchecked((int)0xFFFFFFFF),
        ];

        var dosSw = Stopwatch.StartNew();
        foreach (var badChunkSize in hostileChunkSizes)
        {
            var hostileHeader = new byte[22 + 32]; // HCSA + ver=1 + alg=2 + chunkSize + 12B nonce + fake tag/data
            "HCSA"u8.CopyTo(hostileHeader);
            hostileHeader[4] = StreamingAead.FormatVersion;
            hostileHeader[5] = (byte)StreamingAeadAlgorithm.ChaCha20Poly1305;
            BinaryPrimitives.WriteInt32LittleEndian(hostileHeader.AsSpan(6, 4), badChunkSize);
            AssertStreamingRejects(hostileHeader, key, aad, seed, scale, $"StreamingAead hostileChunkSize={badChunkSize}");
        }

        dosSw.Stop();
        Assert.True(
            dosSw.ElapsedMilliseconds < 500,
            $"[seed=0x{seed:X8}, scale={scale}] StreamingAead hostile chunk-size rejection took {dosSw.ElapsedMilliseconds}ms (expected < 500ms).");
    }

    private static void DrainPackets(byte[] data, int maxPacketSize)
    {
        using var ms = new MemoryStream(data);
        using var reader = new PgpPacketReader(ms, leaveOpen: false, maxPacketSize: maxPacketSize);
        var packetCount = 0;
        while (reader.ReadNextPacket(out _, out _))
        {
            packetCount++;
            if (packetCount > 10_000)
            {
                throw new InvalidDataException("Excessive packet count.");
            }
        }
    }

    private static byte[] EncryptMessage(
        string? passphrase,
        PgpPublicKeyRing? recipientRing,
        PgpSecretKeyRing? signingRing,
        AeadAlgorithm aead,
        PgpCompressionAlgorithm compression)
    {
        using var enc = PgpMessageEncryptor.Create()
            .WithAes256()
            .WithAead(aead)
            .WithCompression(compression);

        if (passphrase is not null)
        {
            enc.WithS2KType(S2KType.Salted).WithPassphrase(passphrase);
        }

        if (recipientRing.HasValue)
        {
            enc.AddRecipient(recipientRing.Value);
        }

        if (signingRing.HasValue)
        {
            enc.WithSigningKeyRing(signingRing.Value);
        }

        return enc.Encrypt(SamplePayload).ToArray();
    }

    private static PgpMessageDecryptor CreateDecryptor(
        string? passphrase,
        PgpSecretKeyRing secretKeyRing,
        PgpPublicKeyRing verificationKeyRing)
    {
        var dec = PgpMessageDecryptor.Create()
            .WithSecretKeyRing(secretKeyRing)
            .WithVerificationKeyRing(verificationKeyRing)
            .WithMaxDecompressedSize(64 * 1024);

        if (passphrase is not null)
        {
            dec.WithMessagePassphrase(passphrase);
        }

        return dec;
    }

    private static byte[] EncryptStreamingAead(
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

    private static byte[] DecryptStreamingAead(byte[] ciphertext, byte[] key, byte[] aad)
    {
        using var src = new MemoryStream(ciphertext);
        using var dst = new MemoryStream();
        Crypto.DecryptStream(src, dst, key, aad);
        return dst.ToArray();
    }

    private static void AssertStreamingRejects(byte[] ciphertext, byte[] key, byte[] aad, int seed, int scale, string context)
    {
        ChaosFormatParsersTests.AssertRejectsWithAllowedException(
            () => DecryptStreamingAead(ciphertext, key, aad),
            seed,
            scale,
            context);
    }

    private static bool OnlyNonCriticalUnhashedSubpacketsChanged(
        PgpSignaturePacket original,
        PgpSignaturePacket mutated)
    {
        if (original.Version != mutated.Version ||
            original.SignatureType != mutated.SignatureType ||
            original.PublicKeyAlgorithm != mutated.PublicKeyAlgorithm ||
            original.HashAlgorithm != mutated.HashAlgorithm ||
            original.HashPrefix != mutated.HashPrefix ||
            !original.Salt.Span.SequenceEqual(mutated.Salt.Span) ||
            !original.SignatureData.Span.SequenceEqual(mutated.SignatureData.Span) ||
            original.HashedSubpackets.Count != mutated.HashedSubpackets.Count)
        {
            return false;
        }

        for (var i = 0; i < original.HashedSubpackets.Count; i++)
        {
            var a = original.HashedSubpackets[i];
            var b = mutated.HashedSubpackets[i];
            if (a.Type != b.Type || a.IsCritical != b.IsCritical || !a.Data.Span.SequenceEqual(b.Data.Span))
            {
                return false;
            }
        }

        // Per RFC 9580 §5.2.3.1, unhashed subpackets are outside the signature hash;
        // mutating a non-critical unhashed subpacket type byte to an unknown non-critical type may be ignored.
        return mutated.UnhashedSubpackets.All(sp => !sp.IsCritical);
    }

    private static string MutateText(Random rng, string valid, int iteration)
    {
        var bytes = Encoding.UTF8.GetBytes(valid);
        var mutated = ChaosFormatParsersTests.MutateBytes(rng, bytes, iteration);
        return Encoding.Latin1.GetString(mutated);
    }
}
