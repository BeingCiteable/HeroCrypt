using System.Diagnostics;
using System.Globalization;
using System.Text;
using HeroCrypt.Primitives.Armor;
using HeroCrypt.Primitives.OpenPgp;

namespace HeroCrypt.Tests.Primitives.OpenPgp;

/// <summary>
/// Live bidirectional interoperability tests between HeroCrypt OpenPGP and an installed GnuPG (<c>gpg</c>) binary.
/// Skips cleanly when <c>gpg</c> is not present on <c>PATH</c>.
/// </summary>
[Trait("Category", TestCategories.INTEGRATION)]
[Trait("Category", TestCategories.COMPLIANCE)]
public sealed class PgpGnuPgInteropTests : IClassFixture<PgpGnuPgInteropTests.GnuPgInteropFixture>
{
    private const string MissingGpgSkipReason = "GnuPG (gpg) is not installed on PATH.";
    private const string SymmetricPassphrase = "HeroCrypt-GnuPG-Interop-Passphrase-2026!";
    private const string WrongPassphrase = "Wrong-Passphrase-Must-Fail-2026!";

    private static readonly byte[] SamplePayload = Encoding.UTF8.GetBytes(
        "HeroCrypt <-> GnuPG live bidirectional OpenPGP interoperability payload.\nLine 2 with UTF-8: café 日本語 0123456789.\n");

    private static readonly TimeSpan GpgProcessTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan GpgConfTimeout = TimeSpan.FromSeconds(10);

    private readonly GnuPgInteropFixture fixture;

    public PgpGnuPgInteropTests(GnuPgInteropFixture fixture)
    {
        this.fixture = fixture;
    }

    [Fact]
    public void SandboxPathTranslation_ConvertsWindowsDrivePathsToPosixForMsys2()
    {
        Assert.Equal(
            "/c/Users/runneradmin/AppData/Local/Temp/hc-a1b2c3d4",
            GnuPgSandbox.ToPosixPath(@"C:\Users\runneradmin\AppData\Local\Temp\hc-a1b2c3d4"));
        Assert.Equal(
            "/d/a/HeroCrypt/out.gpg",
            GnuPgSandbox.ToPosixPath("D:/a/HeroCrypt/out.gpg"));
        Assert.Equal(
            "/tmp/hc-a1b2c3d4",
            GnuPgSandbox.ToPosixPath("/tmp/hc-a1b2c3d4"));
    }

    [Fact]
    public void Symmetric_GnuPgEncrypt_HeroCryptDecrypt_RoundTripsAes256()
    {
        var sandbox = RequireSandbox();

        var plaintextPath = sandbox.WriteFile("sym-gpg-plain.bin", SamplePayload);
        var ciphertextPath = sandbox.GetPath("sym-gpg-cipher.gpg");

        var encResult = sandbox.RunGpg(
            "--no-symkey-cache",
            "--s2k-count", "65536",
            "--passphrase", SymmetricPassphrase,
            "--symmetric",
            "--cipher-algo", "AES256",
            "--output", ciphertextPath,
            plaintextPath);

        Assert.True(encResult.ExitCode == 0, FormatGpgFailure("gpg --symmetric --cipher-algo AES256", encResult));

        var gpgCiphertext = File.ReadAllBytes(ciphertextPath);
        Assert.NotEmpty(gpgCiphertext);

        using var decryptor = PgpMessageDecryptor.Create()
            .WithMessagePassphrase(SymmetricPassphrase);

        var decrypted = decryptor.Decrypt(gpgCiphertext);
        Assert.Equal(1, decrypted.SeipdVersion);
        Assert.Equal(SamplePayload, decrypted.Data.ToArray());
    }

    [Fact]
    public void Symmetric_HeroCryptEncrypt_GnuPgDecrypt_RoundTripsSeipdV1Aes256()
    {
        var sandbox = RequireSandbox();

        byte[] encryptedWire;
        using (var encryptor = PgpMessageEncryptor.Create()
            .WithPassphrase(SymmetricPassphrase)
            .WithAes256())
        {
            var encrypted = encryptor.Encrypt(SamplePayload);
            Assert.Equal(1, encrypted.SeipdVersion);
            encryptedWire = encrypted.ToArray();
        }

        var ciphertextPath = sandbox.WriteFile("sym-hc-cipher.gpg", encryptedWire);
        var outputPath = sandbox.GetPath("sym-hc-out.bin");

        var decResult = sandbox.RunGpg(
            "--no-symkey-cache",
            "--passphrase", SymmetricPassphrase,
            "--decrypt",
            "--output", outputPath,
            ciphertextPath);

        Assert.True(decResult.ExitCode == 0, FormatGpgFailure("gpg --decrypt (HeroCrypt symmetric)", decResult));
        Assert.Contains("DECRYPTION_OKAY", decResult.StandardError, StringComparison.Ordinal);
        Assert.Equal(SamplePayload, File.ReadAllBytes(outputPath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HeroCryptRsa2048KeyExport_GnuPgImportEncryptAndSign_HeroCryptDecryptsAndVerifies(bool useAsciiArmor)
    {
        var sandbox = RequireSandbox();

        var keyPair = useAsciiArmor
            ? fixture.EnsureHeroCryptArmoredKeyImported()
            : fixture.EnsureHeroCryptBinaryKeyImported();
        var fingerprint = Convert.ToHexString(keyPair.Fingerprint);
        var tag = useAsciiArmor ? "armor" : "bin";

        // 1. GnuPG encrypts to imported HeroCrypt RSA-2048 public key -> HeroCrypt decrypts
        var plainPath = sandbox.WriteFile($"msg-{tag}.bin", SamplePayload);
        var encPath = sandbox.GetPath($"gpg-enc-{tag}.gpg");
        var encResult = sandbox.RunGpg(
            "--encrypt",
            "--recipient", fingerprint,
            "--cipher-algo", "AES256",
            "--output", encPath,
            plainPath);
        Assert.True(encResult.ExitCode == 0, FormatGpgFailure($"gpg --encrypt (armor={useAsciiArmor})", encResult));

        var gpgEncrypted = File.ReadAllBytes(encPath);
        using (var decryptor = PgpMessageDecryptor.Create().WithSecretKeyRing(keyPair.SecretKeyRing))
        {
            var decrypted = decryptor.Decrypt(gpgEncrypted);
            Assert.Equal(SamplePayload, decrypted.Data.ToArray());
        }

        // 2. GnuPG creates detached signature with imported HeroCrypt RSA-2048 secret key -> HeroCrypt verifies
        var detachSigPath = sandbox.GetPath($"gpg-detach-{tag}.sig");
        var detachResult = sandbox.RunGpg(
            "--local-user", fingerprint,
            "--digest-algo", "SHA256",
            "--detach-sign",
            "--output", detachSigPath,
            plainPath);
        Assert.True(detachResult.ExitCode == 0, FormatGpgFailure($"gpg --detach-sign (armor={useAsciiArmor})", detachResult));

        var gpgDetachedSig = ReadSingleSignaturePacket(File.ReadAllBytes(detachSigPath));
        using (var verifier = PgpSignatureVerifier.Create().WithPublicKeyRing(keyPair.PublicKeyRing))
        {
            var verifyResult = verifier.Verify(SamplePayload, gpgDetachedSig);
            Assert.True(verifyResult.IsValid, verifyResult.ErrorMessage);
        }

        // 3. GnuPG creates inline signed message (--compress-algo none) -> HeroCrypt parses & verifies
        var inlineSigPath = sandbox.GetPath($"gpg-inline-{tag}.gpg");
        var inlineResult = sandbox.RunGpg(
            "--local-user", fingerprint,
            "--digest-algo", "SHA256",
            "--compress-algo", "none",
            "--sign",
            "--output", inlineSigPath,
            plainPath);
        Assert.True(inlineResult.ExitCode == 0, FormatGpgFailure($"gpg --sign (armor={useAsciiArmor})", inlineResult));

        var parsedSignedMessage = PgpSignedMessage.Read(File.ReadAllBytes(inlineSigPath));
        Assert.Equal(SamplePayload, parsedSignedMessage.Data.ToArray());
        using (var verifier = PgpSignatureVerifier.Create().WithPublicKeyRing(keyPair.PublicKeyRing))
        {
            var verifyResult = verifier.Verify(parsedSignedMessage);
            Assert.True(verifyResult.IsValid, verifyResult.ErrorMessage);
        }
    }

    [Fact]
    public void HeroCryptSignatures_DetachedAndInline_GnuPgVerifies()
    {
        var sandbox = RequireSandbox();
        var keyPair = fixture.EnsureHeroCryptBinaryKeyImported();

        PgpSignedMessage signedMessage;
        using (var signer = PgpSignatureSigner.Create()
            .WithSecretKeyRing(keyPair.SecretKeyRing)
            .WithSha256())
        {
            signedMessage = signer.Sign(SamplePayload);
        }

        var dataPath = sandbox.WriteFile("hc-sig-payload.bin", SamplePayload);

        // 1. Detached binary signature -> gpg --verify
        var detachedBinPath = sandbox.WriteFile("hc-detach.sig", signedMessage.GetDetachedSignature());
        var verifyBin = sandbox.RunGpg("--verify", detachedBinPath, dataPath);
        Assert.True(verifyBin.ExitCode == 0, FormatGpgFailure("gpg --verify (detached binary)", verifyBin));
        Assert.Contains("GOODSIG", verifyBin.StandardError, StringComparison.Ordinal);
        Assert.Contains("VALIDSIG", verifyBin.StandardError, StringComparison.Ordinal);

        // 2. Detached ASCII Armored signature -> gpg --verify
        var armoredDetached = ArmorBuilder.Create()
            .WithType(ArmorType.Signature)
            .Encode(signedMessage.GetDetachedSignature());
        var detachedAscPath = sandbox.WriteText("hc-detach.asc", armoredDetached);
        var verifyAsc = sandbox.RunGpg("--verify", detachedAscPath, dataPath);
        Assert.True(verifyAsc.ExitCode == 0, FormatGpgFailure("gpg --verify (detached armored)", verifyAsc));
        Assert.Contains("GOODSIG", verifyAsc.StandardError, StringComparison.Ordinal);

        // 3. Inline signed message -> gpg --verify and gpg --decrypt (extracts verified payload)
        var inlinePath = sandbox.WriteFile("hc-inline.gpg", signedMessage.ToArray());
        var verifyInline = sandbox.RunGpg("--verify", inlinePath);
        Assert.True(verifyInline.ExitCode == 0, FormatGpgFailure("gpg --verify (inline)", verifyInline));
        Assert.Contains("GOODSIG", verifyInline.StandardError, StringComparison.Ordinal);

        var extractedPath = sandbox.GetPath("hc-inline-out.bin");
        var decryptInline = sandbox.RunGpg("--decrypt", "--output", extractedPath, inlinePath);
        Assert.True(decryptInline.ExitCode == 0, FormatGpgFailure("gpg --decrypt (inline signed)", decryptInline));
        Assert.Contains("GOODSIG", decryptInline.StandardError, StringComparison.Ordinal);
        Assert.Equal(SamplePayload, File.ReadAllBytes(extractedPath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HeroCryptEncryptToGnuPgRsa2048Key_GnuPgDecrypts(bool useAsciiArmor)
    {
        var gpgKey = RequireGnuPgGeneratedKey();

        PgpPublicKeyRing gpgPublicKeyRing;
        if (useAsciiArmor)
        {
            var decoded = ArmorBuilder.Create().Decode(gpgKey.ArmoredPublicKey);
            Assert.Equal(ArmorType.PublicKey, decoded.Type);
            gpgPublicKeyRing = PgpPublicKeyRing.Read(decoded.Data);
        }
        else
        {
            gpgPublicKeyRing = PgpPublicKeyRing.Read(gpgKey.BinaryPublicKey);
        }

        Assert.Equal(gpgKey.Fingerprint, Convert.ToHexString(gpgPublicKeyRing.MasterFingerprint));

        byte[] encryptedWire;
        using (var encryptor = PgpMessageEncryptor.Create()
            .AddRecipient(gpgPublicKeyRing)
            .WithAes256())
        {
            encryptedWire = encryptor.Encrypt(SamplePayload).ToArray();
        }

        var suffix = useAsciiArmor ? "asc" : "gpg";
        var cipherPath = useAsciiArmor
            ? gpgKey.Sandbox.WriteText($"hc-to-gpg-{Guid.NewGuid():N}.{suffix}", ArmorBuilder.Create().WithType(ArmorType.Message).Encode(encryptedWire))
            : gpgKey.Sandbox.WriteFile($"hc-to-gpg-{Guid.NewGuid():N}.{suffix}", encryptedWire);
        var outPath = gpgKey.Sandbox.GetPath($"hc-to-gpg-out-{Guid.NewGuid():N}.bin");

        var decResult = gpgKey.Sandbox.RunGpg("--decrypt", "--output", outPath, cipherPath);
        Assert.True(decResult.ExitCode == 0, FormatGpgFailure($"gpg --decrypt (HeroCrypt->GnuPG RSA, armor={useAsciiArmor})", decResult));
        Assert.Contains("DECRYPTION_OKAY", decResult.StandardError, StringComparison.Ordinal);
        Assert.Equal(SamplePayload, File.ReadAllBytes(outPath));
    }

    [Fact]
    public void NegativeTamperRejection_BothDirections_RejectsCorruptedCiphertextSignatureAndWrongPassphrase()
    {
        var sandbox = RequireSandbox();
        var keyPair = fixture.EnsureHeroCryptBinaryKeyImported();
        var fingerprint = Convert.ToHexString(keyPair.Fingerprint);

        var plainPath = sandbox.WriteFile("tamper-plain.bin", SamplePayload);

        // 1. Flipped ciphertext byte: HeroCrypt -> GnuPG must reject
        byte[] hcSymCiphertext;
        using (var encryptor = PgpMessageEncryptor.Create().WithPassphrase(SymmetricPassphrase).WithAes256())
        {
            hcSymCiphertext = encryptor.Encrypt(SamplePayload).ToArray();
        }

        var hcFlippedCiphertext = FlipSeipdPayloadByte(hcSymCiphertext);
        var hcFlippedPath = sandbox.WriteFile("tamper-hc-flipped.gpg", hcFlippedCiphertext);
        var hcFlippedOut = sandbox.GetPath("tamper-hc-flipped.out");
        var gpgRejectFlipped = sandbox.RunGpg(
            "--no-symkey-cache",
            "--passphrase", SymmetricPassphrase,
            "--decrypt",
            "--output", hcFlippedOut,
            hcFlippedPath);
        Assert.NotEqual(0, gpgRejectFlipped.ExitCode);
        Assert.DoesNotContain("DECRYPTION_OKAY", gpgRejectFlipped.StandardError, StringComparison.Ordinal);

        // 2. Flipped ciphertext byte: GnuPG -> HeroCrypt must reject with empty plaintext
        var gpgSymPath = sandbox.GetPath("tamper-gpg-sym.gpg");
        var gpgSymEnc = sandbox.RunGpg(
            "--no-symkey-cache",
            "--s2k-count", "65536",
            "--passphrase", SymmetricPassphrase,
            "--symmetric",
            "--cipher-algo", "AES256",
            "--output", gpgSymPath,
            plainPath);
        Assert.True(gpgSymEnc.ExitCode == 0, FormatGpgFailure("gpg --symmetric for tamper test", gpgSymEnc));

        var gpgSymBytes = File.ReadAllBytes(gpgSymPath);
        var gpgFlippedBytes = FlipSeipdPayloadByte(gpgSymBytes);
        using (var decryptor = PgpMessageDecryptor.Create().WithMessagePassphrase(SymmetricPassphrase))
        {
            Assert.False(decryptor.TryDecrypt(gpgFlippedBytes, out var rejected, out _));
            Assert.True(rejected.Data.IsEmpty);
        }

        // 3. Wrong passphrase: HeroCrypt -> GnuPG must reject
        var hcValidPath = sandbox.WriteFile("tamper-hc-valid-sym.gpg", hcSymCiphertext);
        var gpgWrongPassOut = sandbox.GetPath("tamper-hc-wrongpass.out");
        var gpgRejectWrongPass = sandbox.RunGpg(
            "--no-symkey-cache",
            "--passphrase", WrongPassphrase,
            "--decrypt",
            "--output", gpgWrongPassOut,
            hcValidPath);
        Assert.NotEqual(0, gpgRejectWrongPass.ExitCode);
        Assert.DoesNotContain("DECRYPTION_OKAY", gpgRejectWrongPass.StandardError, StringComparison.Ordinal);

        // 4. Wrong passphrase: GnuPG -> HeroCrypt must reject with empty plaintext
        using (var wrongDecryptor = PgpMessageDecryptor.Create().WithMessagePassphrase(WrongPassphrase))
        {
            Assert.False(wrongDecryptor.TryDecrypt(gpgSymBytes, out var rejectedWrongPass, out _));
            Assert.True(rejectedWrongPass.Data.IsEmpty);
        }

        // 5. Flipped signature byte: HeroCrypt detached signature -> GnuPG must reject
        byte[] hcDetachedSig;
        using (var signer = PgpSignatureSigner.Create().WithSecretKeyRing(keyPair.SecretKeyRing).WithSha256())
        {
            hcDetachedSig = signer.Sign(SamplePayload).GetDetachedSignature();
        }

        var hcFlippedSig = (byte[])hcDetachedSig.Clone();
        hcFlippedSig[^1] ^= 0x01;
        var hcFlippedSigPath = sandbox.WriteFile("tamper-hc-bad.sig", hcFlippedSig);
        var gpgRejectSig = sandbox.RunGpg("--verify", hcFlippedSigPath, plainPath);
        Assert.NotEqual(0, gpgRejectSig.ExitCode);
        Assert.DoesNotContain("GOODSIG", gpgRejectSig.StandardError, StringComparison.Ordinal);

        // 6. Flipped signature byte: GnuPG detached signature -> HeroCrypt must reject
        var gpgSigPath = sandbox.GetPath("tamper-gpg-valid.sig");
        var gpgSignRes = sandbox.RunGpg(
            "--local-user", fingerprint,
            "--digest-algo", "SHA256",
            "--detach-sign",
            "--output", gpgSigPath,
            plainPath);
        Assert.True(gpgSignRes.ExitCode == 0, FormatGpgFailure("gpg --detach-sign for tamper test", gpgSignRes));

        var gpgSigRaw = File.ReadAllBytes(gpgSigPath);
        var gpgSigFlipped = (byte[])gpgSigRaw.Clone();
        gpgSigFlipped[^1] ^= 0x01;

        var parsedFlippedSig = ReadSingleSignaturePacket(gpgSigFlipped);
        using var verifier = PgpSignatureVerifier.Create().WithPublicKeyRing(keyPair.PublicKeyRing);
        Assert.False(verifier.Verify(SamplePayload, parsedFlippedSig).IsValid);

        // Also verify valid GnuPG signature against 1-byte tampered payload is rejected
        var tamperedData = (byte[])SamplePayload.Clone();
        tamperedData[0] ^= 0x01;
        var parsedValidSig = ReadSingleSignaturePacket(gpgSigRaw);
        Assert.False(verifier.Verify(tamperedData, parsedValidSig).IsValid);
    }

    private GnuPgSandbox RequireSandbox()
    {
        if (fixture.GpgPath is null)
        {
            Assert.Skip(MissingGpgSkipReason);
        }

        return fixture.GetOrCreateSandbox();
    }

    private GnuPgGeneratedKeyContext RequireGnuPgGeneratedKey()
    {
        _ = RequireSandbox();
        return fixture.GetOrCreateGnuPgGeneratedKey();
    }

    private static PgpSignaturePacket ReadSingleSignaturePacket(byte[] packetBytes)
    {
        using var ms = new MemoryStream(packetBytes);
        using var reader = new PgpPacketReader(ms);
        Assert.True(reader.ReadNextPacket(out var tag, out var body));
        Assert.Equal(PgpPacketTag.Signature, tag);
        return PgpSignaturePacket.Read(body.Span);
    }

    private static byte[] FlipSeipdPayloadByte(byte[] wire)
    {
        using var input = new MemoryStream(wire);
        using var reader = new PgpPacketReader(input);
        using var output = new MemoryStream();
        using var writer = new PgpPacketWriter(output);
        var flipped = false;

        while (reader.ReadNextPacket(out var tag, out var body))
        {
            var bytes = body.ToArray();
            if (tag == PgpPacketTag.SymmetricallyEncryptedIntegrityProtectedData && bytes.Length > 2)
            {
                // Flip a byte inside the encrypted ciphertext/MDC region (past the version byte)
                bytes[^2] ^= 0x01;
                flipped = true;
            }

            writer.WritePacket(tag, bytes, PgpPacketFormat.New);
        }

        Assert.True(flipped, "Expected a SEIPD packet to tamper with.");
        return output.ToArray();
    }

    private static string FormatGpgFailure(string operation, GpgRunResult result) =>
        $"{operation} failed (exit={result.ExitCode}).\nSTDERR:\n{result.StandardError}";

    private static string? FindExecutableOnPath(string baseName)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return null;
        }

        string[] candidates = OperatingSystem.IsWindows()
            ? [baseName + ".exe", baseName]
            : [baseName];

        foreach (var rawDir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var dir = rawDir.Trim().Trim('"');
            if (string.IsNullOrEmpty(dir))
            {
                continue;
            }

            foreach (var candidate in candidates)
            {
                var fullPath = Path.Combine(dir, candidate);
                if (File.Exists(fullPath))
                {
                    return fullPath;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Shared fixture managing a single hermetic temp <c>GNUPGHOME</c> (so <c>gpg-agent</c> starts once),
    /// two HeroCrypt RSA-2048 key pairs (for binary and ASCII Armor import tests), and a lazily generated GnuPG RSA-2048 key.
    /// </summary>
    public sealed class GnuPgInteropFixture : IDisposable
    {
        private readonly Lazy<PgpKeyGeneratorResult> heroCryptBinaryRsaKeyPair;
        private readonly Lazy<PgpKeyGeneratorResult> heroCryptArmoredRsaKeyPair;
        private readonly Lazy<GnuPgSandbox> sharedSandbox;
        private readonly Lazy<PgpKeyGeneratorResult> importedBinaryRsaKeyPair;
        private readonly Lazy<PgpKeyGeneratorResult> importedArmoredRsaKeyPair;
        private readonly Lazy<GnuPgGeneratedKeyContext> gnuPgGeneratedKey;

        public GnuPgInteropFixture()
        {
            GpgPath = FindExecutableOnPath("gpg");
            GpgConfPath = GpgPath is not null
                ? FindAdjacentOrPathExecutable(GpgPath, "gpgconf")
                : null;

            heroCryptBinaryRsaKeyPair = new Lazy<PgpKeyGeneratorResult>(() =>
                PgpKeyGenerator.Create()
                    .WithVersion(4)
                    .WithKeySize(2048)
                    .WithUserId("HeroCrypt Binary Interop <interop-bin@example.invalid>")
                    .WithEncryptionSubkey()
                    .GenerateRsa());

            heroCryptArmoredRsaKeyPair = new Lazy<PgpKeyGeneratorResult>(() =>
                PgpKeyGenerator.Create()
                    .WithVersion(4)
                    .WithKeySize(2048)
                    .WithUserId("HeroCrypt Armor Interop <interop-asc@example.invalid>")
                    .WithEncryptionSubkey()
                    .GenerateRsa());

            sharedSandbox = new Lazy<GnuPgSandbox>(() => GnuPgSandbox.Create(GpgPath!, GpgConfPath));
            importedBinaryRsaKeyPair = new Lazy<PgpKeyGeneratorResult>(ImportHeroCryptBinaryKeyPair);
            importedArmoredRsaKeyPair = new Lazy<PgpKeyGeneratorResult>(ImportHeroCryptArmoredKeyPair);
            gnuPgGeneratedKey = new Lazy<GnuPgGeneratedKeyContext>(CreateGnuPgGeneratedKey);
        }

        public string? GpgPath { get; }

        public string? GpgConfPath { get; }

        internal GnuPgSandbox GetOrCreateSandbox() => sharedSandbox.Value;

        internal PgpKeyGeneratorResult EnsureHeroCryptBinaryKeyImported() => importedBinaryRsaKeyPair.Value;

        internal PgpKeyGeneratorResult EnsureHeroCryptArmoredKeyImported() => importedArmoredRsaKeyPair.Value;

        internal GnuPgGeneratedKeyContext GetOrCreateGnuPgGeneratedKey() => gnuPgGeneratedKey.Value;

        private PgpKeyGeneratorResult ImportHeroCryptBinaryKeyPair()
        {
            var sandbox = sharedSandbox.Value;
            var keyPair = heroCryptBinaryRsaKeyPair.Value;

            var pubPath = sandbox.WriteFile("hc-shared-pub.gpg", keyPair.ExportPublicKey());
            var secPath = sandbox.WriteFile("hc-shared-sec.gpg", keyPair.ExportSecretKey());
            var importRes = sandbox.RunGpg("--import", pubPath, secPath);
            if (importRes.ExitCode != 0)
            {
                throw new InvalidOperationException(FormatGpgFailure("gpg --import binary key pair", importRes));
            }

            return keyPair;
        }

        private PgpKeyGeneratorResult ImportHeroCryptArmoredKeyPair()
        {
            var sandbox = sharedSandbox.Value;
            var keyPair = heroCryptArmoredRsaKeyPair.Value;

            var pubPath = sandbox.WriteText("hc-shared-pub.asc", keyPair.GetArmoredPublicKey());
            var secPath = sandbox.WriteText("hc-shared-sec.asc", keyPair.GetArmoredSecretKey());
            var importRes = sandbox.RunGpg("--import", pubPath, secPath);
            if (importRes.ExitCode != 0)
            {
                throw new InvalidOperationException(FormatGpgFailure("gpg --import armored key pair", importRes));
            }

            return keyPair;
        }

        private GnuPgGeneratedKeyContext CreateGnuPgGeneratedKey()
        {
            var sandbox = sharedSandbox.Value;
            var batchSpec = string.Join(
                "\n",
                "%echo Generating test RSA-2048 key",
                "Key-Type: RSA",
                "Key-Length: 2048",
                "Key-Usage: cert,sign,encrypt",
                "Name-Real: GnuPG Interop Target",
                "Name-Email: gpg-target@example.invalid",
                "Expire-Date: 0",
                "%transient-key",
                "%no-protection",
                "%commit",
                string.Empty);

            var specPath = sandbox.WriteText("gen-key.batch", batchSpec);
            var genRes = sandbox.RunGpg("--gen-key", specPath);
            if (genRes.ExitCode != 0)
            {
                throw new InvalidOperationException(FormatGpgFailure("gpg --gen-key", genRes));
            }

            var fingerprint = ParseCreatedKeyFingerprint(genRes.StandardError);
            if (string.IsNullOrEmpty(fingerprint))
            {
                var fprRes = sandbox.RunGpg("--with-colons", "--fingerprint", "gpg-target@example.invalid");
                if (fprRes.ExitCode != 0)
                {
                    throw new InvalidOperationException(FormatGpgFailure("gpg --fingerprint", fprRes));
                }

                fingerprint = ParsePrimaryFingerprint(Encoding.UTF8.GetString(fprRes.StandardOutput));
            }

            if (string.IsNullOrEmpty(fingerprint))
            {
                throw new InvalidOperationException("Failed to extract generated GnuPG key fingerprint.");
            }

            var binPubPath = sandbox.GetPath("gpg-target-pub.gpg");
            var exportBin = sandbox.RunGpg("--export", "--output", binPubPath, fingerprint);
            if (exportBin.ExitCode != 0)
            {
                throw new InvalidOperationException(FormatGpgFailure("gpg --export (binary)", exportBin));
            }

            var ascPubPath = sandbox.GetPath("gpg-target-pub.asc");
            var exportAsc = sandbox.RunGpg("--armor", "--export", "--output", ascPubPath, fingerprint);
            if (exportAsc.ExitCode != 0)
            {
                throw new InvalidOperationException(FormatGpgFailure("gpg --armor --export", exportAsc));
            }

            return new GnuPgGeneratedKeyContext(
                sandbox,
                fingerprint,
                File.ReadAllBytes(binPubPath),
                File.ReadAllText(ascPubPath, Encoding.UTF8));
        }

        public void Dispose()
        {
            try
            {
                if (heroCryptBinaryRsaKeyPair.IsValueCreated)
                {
                    heroCryptBinaryRsaKeyPair.Value.ClearSensitiveData();
                }

                if (heroCryptArmoredRsaKeyPair.IsValueCreated)
                {
                    heroCryptArmoredRsaKeyPair.Value.ClearSensitiveData();
                }
            }
            finally
            {
                if (sharedSandbox.IsValueCreated)
                {
                    sharedSandbox.Value.Dispose();
                }
            }
        }

        private static string? FindAdjacentOrPathExecutable(string gpgPath, string baseName)
        {
            var dir = Path.GetDirectoryName(gpgPath);
            if (!string.IsNullOrEmpty(dir))
            {
                var candidate = Path.Combine(dir, OperatingSystem.IsWindows() ? baseName + ".exe" : baseName);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            return FindExecutableOnPath(baseName);
        }

        private static string? ParseCreatedKeyFingerprint(string statusStderr)
        {
            const string marker = "[GNUPG:] KEY_CREATED ";
            foreach (var rawLine in statusStderr.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var idx = rawLine.IndexOf(marker, StringComparison.Ordinal);
                if (idx >= 0)
                {
                    var parts = rawLine[(idx + marker.Length)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2 && parts[1].Length >= 40)
                    {
                        return parts[1].Trim().ToUpper(CultureInfo.InvariantCulture);
                    }
                }
            }

            return null;
        }

        private static string? ParsePrimaryFingerprint(string colonOutput)
        {
            foreach (var rawLine in colonOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (rawLine.StartsWith("fpr:", StringComparison.Ordinal))
                {
                    var fields = rawLine.Split(':');
                    if (fields.Length > 9 && !string.IsNullOrWhiteSpace(fields[9]))
                    {
                        return fields[9].Trim().ToUpper(CultureInfo.InvariantCulture);
                    }
                }
            }

            return null;
        }
    }

    internal sealed class GnuPgGeneratedKeyContext
    {
        public GnuPgGeneratedKeyContext(GnuPgSandbox sandbox, string fingerprint, byte[] binaryPublicKey, string armoredPublicKey)
        {
            Sandbox = sandbox;
            Fingerprint = fingerprint;
            BinaryPublicKey = binaryPublicKey;
            ArmoredPublicKey = armoredPublicKey;
        }

        public GnuPgSandbox Sandbox { get; }

        public string Fingerprint { get; }

        public byte[] BinaryPublicKey { get; }

        public string ArmoredPublicKey { get; }
    }

    internal readonly record struct GpgRunResult(int ExitCode, byte[] StandardOutput, string StandardError);

    internal sealed class GnuPgSandbox : IDisposable
    {
        private readonly string gpgPath;
        private readonly string? gpgConfPath;
        private readonly bool isPosixOnWindows;
        private readonly bool isGpgConfPosixOnWindows;
        private bool disposed;

        private GnuPgSandbox(string gpgPath, string? gpgConfPath, string homeDir)
        {
            this.gpgPath = gpgPath;
            this.gpgConfPath = gpgConfPath;
            isPosixOnWindows = IsPosixOnWindows(gpgPath);
            isGpgConfPosixOnWindows = IsPosixOnWindows(gpgConfPath);
            HomeDir = homeDir;
        }

        public string HomeDir { get; }

        internal static bool IsPosixOnWindows(string? exePath)
        {
            if (!OperatingSystem.IsWindows() || string.IsNullOrEmpty(exePath))
            {
                return false;
            }

            var dir = Path.GetDirectoryName(exePath);
            return !string.IsNullOrEmpty(dir)
                && (File.Exists(Path.Combine(dir, "msys-2.0.dll"))
                    || File.Exists(Path.Combine(dir, "cygwin1.dll")));
        }

        internal static string ToPosixPath(string path)
        {
            if (path.Length >= 3
                && char.IsAsciiLetter(path[0])
                && path[1] == ':'
                && (path[2] == '\\' || path[2] == '/'))
            {
                return $"/{char.ToLowerInvariant(path[0])}/{path[3..].Replace('\\', '/')}";
            }

            return path.Replace('\\', '/');
        }

        private string ToGpgPath(string path) => isPosixOnWindows ? ToPosixPath(path) : path;

        private string ToGpgConfPath(string path) => isGpgConfPosixOnWindows ? ToPosixPath(path) : path;

        public static GnuPgSandbox Create(string gpgPath, string? gpgConfPath)
        {
            // Keep Unix/macOS homedir paths short (e.g. /tmp/hc-a1b2c3d4) so gpg-agent Unix domain sockets
            // stay well below macOS's 104-byte sun_path limit.
            var tempRoot = !OperatingSystem.IsWindows() && Directory.Exists("/tmp")
                ? "/tmp"
                : Path.GetTempPath();
            var homeDir = Path.Combine(tempRoot, $"hc-{Guid.NewGuid().ToString("N")[..8]}");
            Directory.CreateDirectory(homeDir);

            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    homeDir,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

            // Prevent gpg-agent from spawning scdaemon (which stalls probing PC/SC readers on Windows)
            // and explicitly allow loopback pinentry for non-interactive batch mode.
            File.WriteAllText(
                Path.Combine(homeDir, "gpg-agent.conf"),
                "disable-scdaemon\nallow-loopback-pinentry\n",
                utf8NoBom);

            // Disable background trustdb/key-locate/random-seed disk work inside ephemeral temp homedirs.
            File.WriteAllText(
                Path.Combine(homeDir, "gpg.conf"),
                "no-auto-check-trustdb\nno-auto-key-locate\nno-random-seed-file\n",
                utf8NoBom);

            // Pre-create an empty pubring.kbx so GnuPG 2.4/2.5 uses fast flat-file keyring storage
            // instead of spawning keyboxd SQLite daemons per temp homedir.
            File.WriteAllBytes(Path.Combine(homeDir, "pubring.kbx"), []);

            var sandbox = new GnuPgSandbox(gpgPath, gpgConfPath, homeDir);
            sandbox.WarmUpAgent();
            return sandbox;
        }

        private void WarmUpAgent()
        {
            if (gpgConfPath is null)
            {
                return;
            }

            // Do NOT redirect stdout/stderr when launching gpg-agent: on Windows, the spawned daemon
            // inherits redirected pipe handles and causes stdout/stderr EOF waits to hang.
            RunGpgConfNoRedirect(gpgConfPath, HomeDir, ToGpgConfPath(HomeDir), GpgProcessTimeout, "--launch", "gpg-agent");
        }

        public string GetPath(string fileName) => Path.Combine(HomeDir, fileName);

        public string WriteFile(string fileName, byte[] data)
        {
            var path = GetPath(fileName);
            File.WriteAllBytes(path, data);
            return path;
        }

        public string WriteText(string fileName, string content)
        {
            var path = GetPath(fileName);
            File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return path;
        }

        public GpgRunResult RunGpg(params string[] args)
        {
            var gpgHomeDir = ToGpgPath(HomeDir);
            var psi = new ProcessStartInfo
            {
                FileName = gpgPath,
                WorkingDirectory = HomeDir,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            psi.Environment["GNUPGHOME"] = gpgHomeDir;
            psi.Environment["LC_ALL"] = "C";

            psi.ArgumentList.Add("--homedir");
            psi.ArgumentList.Add(gpgHomeDir);
            psi.ArgumentList.Add("--batch");
            psi.ArgumentList.Add("--yes");
            psi.ArgumentList.Add("--no-tty");
            psi.ArgumentList.Add("--pinentry-mode");
            psi.ArgumentList.Add("loopback");
            psi.ArgumentList.Add("--no-greeting");
            psi.ArgumentList.Add("--trust-model");
            psi.ArgumentList.Add("always");
            psi.ArgumentList.Add("--status-fd");
            psi.ArgumentList.Add("2");

            foreach (var arg in args)
            {
                var resolvedArg = isPosixOnWindows && arg.StartsWith(HomeDir, StringComparison.OrdinalIgnoreCase)
                    ? ToGpgPath(arg)
                    : arg;
                psi.ArgumentList.Add(resolvedArg);
            }

            return ExecuteProcess(psi, GpgProcessTimeout);
        }

        public void Dispose()
        {
            if (disposed)
            {
                return;
            }

            disposed = true;

            try
            {
                if (gpgConfPath is not null)
                {
                    RunGpgConfNoRedirect(gpgConfPath, HomeDir, ToGpgConfPath(HomeDir), GpgConfTimeout, "--kill", "all");
                }
            }
            finally
            {
                DeleteDirectoryBestEffort(HomeDir);
            }
        }

        private static void RunGpgConfNoRedirect(
            string gpgConfPath,
            string workingDir,
            string gpgHomeDir,
            TimeSpan timeout,
            params string[] args)
        {
            var psi = new ProcessStartInfo
            {
                FileName = gpgConfPath,
                WorkingDirectory = workingDir,
                RedirectStandardInput = false,
                RedirectStandardOutput = false,
                RedirectStandardError = false,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.Environment["GNUPGHOME"] = gpgHomeDir;
            psi.ArgumentList.Add("--homedir");
            psi.ArgumentList.Add(gpgHomeDir);
            foreach (var arg in args)
            {
                psi.ArgumentList.Add(arg);
            }

            try
            {
                using var process = Process.Start(psi);
                if (process is not null && !process.WaitForExit((int)timeout.TotalMilliseconds))
                {
                    try
                    {
                        process.Kill(entireProcessTree: false);
                    }
                    catch
                    {
                        // Process may have exited concurrently.
                    }
                }
            }
            catch
            {
                // Best-effort daemon control.
            }
        }

        private static GpgRunResult ExecuteProcess(ProcessStartInfo psi, TimeSpan timeout)
        {
            using var process = Process.Start(psi)
                ?? throw new InvalidOperationException($"Failed to start process '{psi.FileName}'.");

            if (psi.RedirectStandardInput)
            {
                process.StandardInput.Close();
            }

            using var stdoutBuffer = new MemoryStream();
            var stdoutTask = process.StandardOutput.BaseStream.CopyToAsync(stdoutBuffer);
            var stderrTask = process.StandardError.ReadToEndAsync();

            if (!process.WaitForExit((int)timeout.TotalMilliseconds))
            {
                try
                {
                    // Kill only gpg itself, not the shared gpg-agent daemon torn down in Dispose().
                    process.Kill(entireProcessTree: false);
                }
                catch
                {
                    // Process may have exited concurrently.
                }

                throw new TimeoutException(
                    $"Process '{psi.FileName}' timed out after {timeout.TotalSeconds:0.#}s.");
            }

            // Ensure async stream readers flush remaining buffered data after exit.
            if (!Task.WaitAll([stdoutTask, stderrTask], TimeSpan.FromSeconds(5)))
            {
                throw new TimeoutException($"Timed out draining output streams from '{psi.FileName}'.");
            }

            return new GpgRunResult(process.ExitCode, stdoutBuffer.ToArray(), stderrTask.Result);
        }

        private static void DeleteDirectoryBestEffort(string path)
        {
            for (var attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    if (Directory.Exists(path))
                    {
                        Directory.Delete(path, recursive: true);
                    }

                    return;
                }
                catch (IOException) when (attempt < 4)
                {
                    Thread.Sleep(50);
                }
                catch (UnauthorizedAccessException) when (attempt < 4)
                {
                    Thread.Sleep(50);
                }
                catch
                {
                    return;
                }
            }
        }
    }
}
