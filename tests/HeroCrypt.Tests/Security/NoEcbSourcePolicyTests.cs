using HeroCrypt.Primitives.Common;

namespace HeroCrypt.Tests.Security;

/// <summary>
/// Enforces the repository security policy prohibiting <c>CipherMode.ECB</c> in library source
/// and verifies stateful single-block CBC emulation helpers.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class NoEcbSourcePolicyTests
{
    [Fact]
    public void SourceTree_ContainsZeroCipherModeEcbUsages()
    {
        var repoRoot = FindRepositoryRoot();
        var srcHeroCryptDir = Path.Combine(repoRoot, "src", "HeroCrypt");
        Assert.True(Directory.Exists(srcHeroCryptDir), $"Expected source directory not found: {srcHeroCryptDir}");

        var matches = new List<string>();
        var scannedFileCount = 0;

        foreach (var filePath in EnumerateSourceFiles(srcHeroCryptDir))
        {
            scannedFileCount++;
            var relativePath = Path.GetRelativePath(repoRoot, filePath).Replace('\\', '/');
            var lines = File.ReadAllLines(filePath);

            for (var i = 0; i < lines.Length; i++)
            {
                if (lines[i].Contains("CipherMode.ECB", StringComparison.Ordinal))
                {
                    matches.Add($"{relativePath}:{i + 1}: {lines[i].Trim()}");
                }
            }
        }

        Assert.True(scannedFileCount > 0, $"No C# source files were scanned under {srcHeroCryptDir}.");
        Assert.True(
            matches.Count == 0,
            $"Found {matches.Count} prohibited CipherMode.ECB occurrence(s) under src/HeroCrypt/:{Environment.NewLine}{string.Join(Environment.NewLine, matches)}");
    }

    [Fact]
    public void SingleBlockCipher_Aes128NistVector_SequentialCallsStayStateless()
    {
        // NIST FIPS 197 Appendix B test vector
        var key = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        var plaintext = Convert.FromHexString("3243f6a8885a308d313198a2e0370734");
        var expectedCiphertext = Convert.FromHexString("3925841d02dc09fbdc118597196a0b32");

        var distinctBlock = Convert.FromHexString("00112233445566778899aabbccddeeff");
        var encryptScratch = new byte[SingleBlockCipher.AesScratchSize];
        var decryptScratch = new byte[SingleBlockCipher.AesScratchSize];

        using var aes = SingleBlockCipher.CreateSingleBlockAes();
        using var encryptor = aes.CreateEncryptor(key, SingleBlockCipher.ZeroIv16);
        using var decryptor = aes.CreateDecryptor(key, SingleBlockCipher.ZeroIv16);

        var cipher1 = new byte[SingleBlockCipher.AesBlockSize];
        var cipher2 = new byte[SingleBlockCipher.AesBlockSize];
        var cipher3 = new byte[SingleBlockCipher.AesBlockSize];

        // Encrypt NIST vector, a different block, then the NIST vector again on the same stateful transform
        SingleBlockCipher.EncryptSingleBlock16(encryptor, plaintext, cipher1, encryptScratch);
        SingleBlockCipher.EncryptSingleBlock16(encryptor, distinctBlock, cipher2, encryptScratch);
        SingleBlockCipher.EncryptSingleBlock16(encryptor, plaintext, cipher3, encryptScratch);

        Assert.Equal(expectedCiphertext, cipher1);
        Assert.Equal(expectedCiphertext, cipher3);
        Assert.NotEqual(expectedCiphertext, cipher2);

        // Decrypt all three blocks sequentially on a single stateful decryptor
        var plain1 = new byte[SingleBlockCipher.AesBlockSize];
        var plain2 = new byte[SingleBlockCipher.AesBlockSize];
        var plain3 = new byte[SingleBlockCipher.AesBlockSize];

        SingleBlockCipher.DecryptSingleBlock16(decryptor, cipher1, plain1, decryptScratch);
        SingleBlockCipher.DecryptSingleBlock16(decryptor, cipher2, plain2, decryptScratch);
        SingleBlockCipher.DecryptSingleBlock16(decryptor, cipher3, plain3, decryptScratch);

        Assert.Equal(plaintext, plain1);
        Assert.Equal(distinctBlock, plain2);
        Assert.Equal(plaintext, plain3);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void SingleBlockCipher_AesAllKeySizes_InPlaceMultiBlockRoundTrip(int keyLength)
    {
        var key = new byte[keyLength];
        for (var i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(i * 13 + 7);
        }

        var encryptScratch = new byte[SingleBlockCipher.AesScratchSize];
        var decryptScratch = new byte[SingleBlockCipher.AesScratchSize];

        using var aes = SingleBlockCipher.CreateSingleBlockAes();
        using var encryptor = aes.CreateEncryptor(key, SingleBlockCipher.ZeroIv16);
        using var decryptor = aes.CreateDecryptor(key, SingleBlockCipher.ZeroIv16);

        for (var blockIndex = 0; blockIndex < 8; blockIndex++)
        {
            var original = new byte[SingleBlockCipher.AesBlockSize];
            for (var i = 0; i < original.Length; i++)
            {
                original[i] = (byte)(blockIndex * 31 + i);
            }

            var buffer = (byte[])original.Clone();
            SingleBlockCipher.EncryptSingleBlock16(encryptor, buffer, buffer, encryptScratch);
            Assert.NotEqual(original, buffer);

            SingleBlockCipher.DecryptSingleBlock16(decryptor, buffer, buffer, decryptScratch);
            Assert.Equal(original, buffer);
        }
    }

    [Fact]
    public void SingleBlockCipher_TripleDes_SequentialCallsStayStateless()
    {
        var key = Convert.FromHexString("0123456789abcdef23456789abcdef01456789abcdef0123");
        var blockA = Convert.FromHexString("0123456789abcdef");
        var blockB = Convert.FromHexString("fedcba9876543210");
        var scratch = new byte[SingleBlockCipher.TripleDesScratchSize];

        using var des3 = SingleBlockCipher.CreateSingleBlockTripleDes();
        using var encryptor = des3.CreateEncryptor(key, SingleBlockCipher.ZeroIv8);

        var outA1 = new byte[SingleBlockCipher.TripleDesBlockSize];
        var outB = new byte[SingleBlockCipher.TripleDesBlockSize];
        var outA2 = new byte[SingleBlockCipher.TripleDesBlockSize];

        SingleBlockCipher.EncryptSingleBlock8(encryptor, blockA, outA1, scratch);
        SingleBlockCipher.EncryptSingleBlock8(encryptor, blockB, outB, scratch);
        SingleBlockCipher.EncryptSingleBlock8(encryptor, blockA, outA2, scratch);

        Assert.Equal(outA1, outA2);
        Assert.NotEqual(outA1, outB);

        // Verify exact match against a fresh independent single-block CBC transform with zero IV
        using var independentEncryptor = des3.CreateEncryptor(key, SingleBlockCipher.ZeroIv8);
        var independentOutB = new byte[SingleBlockCipher.TripleDesBlockSize];
        independentEncryptor.TransformBlock(blockB, 0, SingleBlockCipher.TripleDesBlockSize, independentOutB, 0);
        Assert.Equal(independentOutB, outB);
    }

    private static string FindRepositoryRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "HeroCrypt.slnx")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new InvalidOperationException(
            $"Could not locate HeroCrypt.slnx walking parent directories from '{AppContext.BaseDirectory}'.");
    }

    private static IEnumerable<string> EnumerateSourceFiles(string rootDirectory)
    {
        foreach (var file in Directory.EnumerateFiles(rootDirectory, "*.cs", SearchOption.TopDirectoryOnly))
        {
            yield return file;
        }

        foreach (var subDir in Directory.EnumerateDirectories(rootDirectory, "*", SearchOption.TopDirectoryOnly))
        {
            var dirName = Path.GetFileName(subDir);
            if (string.Equals(dirName, "obj", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(dirName, "bin", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var file in EnumerateSourceFiles(subDir))
            {
                yield return file;
            }
        }
    }
}
