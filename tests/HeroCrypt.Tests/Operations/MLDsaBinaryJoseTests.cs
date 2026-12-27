using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// HeroSD-JWT P0.5 / P1.1 / P1.2 / P1.3 tests for stateless binary ML-DSA operations
/// (<see cref="MLDsaOperations"/> and <see cref="MLDsaBinaryKeyPair"/>).
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.FAST)]
public class MLDsaBinaryJoseTests
{
    [Fact]
    public void IsSupported_ReturnsTrueAcrossAllTargetFrameworks()
    {
        Assert.True(MLDsaOperations.IsSupported());

        // Validation still runs for invalid enum/empty arguments
        Assert.Throws<ArgumentOutOfRangeException>(() => MLDsaOperations.GenerateKeyPair((MLDsaSecurityLevel)99));
        Assert.Throws<ArgumentException>(() => MLDsaOperations.Sign([], "msg"u8));
        Assert.Throws<ArgumentException>(() => MLDsaOperations.Verify([], "msg"u8, [1]));
    }

    [Theory]
    [InlineData(MLDsaSecurityLevel.MLDsa44, 2420, 1312)]
    [InlineData(MLDsaSecurityLevel.MLDsa65, 3309, 1952)]
    [InlineData(MLDsaSecurityLevel.MLDsa87, 4627, 2592)]
    public void BinaryKeyGen_Sign_Verify_RoundTrip_AcrossDerAndRawFormats(
        MLDsaSecurityLevel level,
        int expectedSignatureLength,
        int expectedRawPublicKeyLength)
    {
        Assert.True(MLDsaOperations.IsSupported());

        using var keyPair = MLDsaOperations.GenerateKeyPair(level);
        Assert.Equal(level, keyPair.Level);
        Assert.Equal(expectedSignatureLength, keyPair.SignatureSizeInBytes);
        Assert.Equal(expectedRawPublicKeyLength, keyPair.PublicKey.Length);
        Assert.Equal(32, keyPair.PrivateSeed.Length);
        Assert.NotEmpty(keyPair.Pkcs8PrivateKey);
        Assert.NotEmpty(keyPair.SubjectPublicKeyInfo);

        var message = Encoding.UTF8.GetBytes("eyJhbGciOiJNTC1EU0EtNjUifQ.payload");
        var context = "sd-jwt-kb"u8;

        // 1. KeyPair direct Sign + TrySign
        var sigFromKeyPair = keyPair.Sign(message, context);
        Assert.Equal(expectedSignatureLength, sigFromKeyPair.Length);

        var tooSmall = new byte[16];
        Assert.False(keyPair.TrySign(message, tooSmall, out var writtenSmall, context));
        Assert.Equal(0, writtenSmall);

        var sigBuf = new byte[expectedSignatureLength];
        Assert.True(keyPair.TrySign(message, sigBuf, out var writtenExact, context));
        Assert.Equal(expectedSignatureLength, writtenExact);

        // 2. Stateless PKCS#8 DER Sign & TrySign -> SPKI DER & raw public key Verify
        var sigFromPkcs8 = MLDsaOperations.Sign(keyPair.Pkcs8PrivateKey, message, context, level);
        Assert.Equal(expectedSignatureLength, sigFromPkcs8.Length);
        Assert.True(MLDsaOperations.Verify(keyPair.SubjectPublicKeyInfo, message, sigFromPkcs8, context));
        Assert.True(MLDsaOperations.Verify(keyPair.SubjectPublicKeyInfo, message, sigFromPkcs8, context, level));
        Assert.True(MLDsaOperations.Verify(keyPair.PublicKey, message, sigFromPkcs8, context, level));

        Assert.False(MLDsaOperations.TrySign(keyPair.Pkcs8PrivateKey, message, tooSmall, out var statSmall, context, level));
        Assert.Equal(0, statSmall);
        Assert.True(MLDsaOperations.TrySign(keyPair.Pkcs8PrivateKey, message, sigBuf, out var statWritten, context, level));
        Assert.Equal(expectedSignatureLength, statWritten);
        Assert.True(MLDsaOperations.Verify(keyPair.SubjectPublicKeyInfo, message, sigBuf, context, level));

        // 3. Stateless raw 32-byte seed Sign -> SPKI DER & raw public key Verify
        var sigFromSeed = MLDsaOperations.Sign(keyPair.PrivateSeed, message, context, level);
        Assert.True(MLDsaOperations.Verify(keyPair.SubjectPublicKeyInfo, message, sigFromSeed, context, level));
        Assert.True(MLDsaOperations.Verify(keyPair.PublicKey, message, sigFromSeed, context, level));

        // 4. Empty message is valid in FIPS 204
        var emptySig = MLDsaOperations.Sign(keyPair.Pkcs8PrivateKey, [], expectedLevel: level);
        Assert.True(MLDsaOperations.Verify(keyPair.SubjectPublicKeyInfo, [], emptySig, expectedLevel: level));
    }

    [Theory]
    [InlineData(MLDsaSecurityLevel.MLDsa65)]
    [InlineData(MLDsaSecurityLevel.MLDsa87)]
    public void DerKeys_WithTrailingOrMalformedBytes_AreRejected(MLDsaSecurityLevel level)
    {
        Assert.True(MLDsaOperations.IsSupported());

        using var keyPair = MLDsaOperations.GenerateKeyPair(level);
        var data = "trailing-der-check"u8.ToArray();
        var validSig = keyPair.Sign(data);

        byte[] pkcs8Trailing = [.. keyPair.Pkcs8PrivateKey, 0x00];
        byte[] spkiTrailing = [.. keyPair.SubjectPublicKeyInfo, 0x00];
        byte[] pkcs8Truncated = keyPair.Pkcs8PrivateKey[..^1];
        byte[] spkiTruncated = keyPair.SubjectPublicKeyInfo[..^1];
        byte[] indefiniteDer = [0x30, 0x80, 0x00, 0x00];
        byte[] nonCanonicalDer = [0x30, 0x81, 0x02, 0x05, 0x00];

        Assert.Throws<CryptographicException>(() => MLDsaOperations.Sign(pkcs8Trailing, data));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Sign(pkcs8Trailing, data, expectedLevel: level));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.TrySign(pkcs8Trailing, data, new byte[keyPair.SignatureSizeInBytes], out _));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Sign(pkcs8Truncated, data));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Sign(indefiniteDer, data));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Sign(nonCanonicalDer, data));

        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify(spkiTrailing, data, validSig));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify(spkiTrailing, data, validSig, expectedLevel: level));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify(spkiTruncated, data, validSig));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify(indefiniteDer, data, validSig));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify(nonCanonicalDer, data, validSig));

        // Core DER importers also reject trailing bytes
        var dsaCore = new MLDsaCore();
        Assert.Throws<CryptographicException>(() => dsaCore.ImportPublicKeyFromDer(spkiTrailing));
        Assert.Throws<CryptographicException>(() => dsaCore.ImportPrivateKeyFromDer(pkcs8Trailing));

        if (new MLKemCore().IsSupported())
        {
            var kemCore = new MLKemCore();
            using var kemKp = kemCore.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem768);
            byte[] kemSpkiTrailing = [.. kemKp.ExportSubjectPublicKeyInfo(), 0x00];
            var kemPkcs8 = kemKp.ExportPkcs8PrivateKey();
            try
            {
                byte[] kemPkcs8Trailing = [.. kemPkcs8, 0x00];
                Assert.Throws<CryptographicException>(() => kemCore.ImportPublicKeyFromDer(kemSpkiTrailing));
                Assert.Throws<CryptographicException>(() => kemCore.ImportPrivateKeyFromDer(kemPkcs8Trailing));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kemPkcs8);
            }
        }
    }

    [Fact]
    public void StrictExceptionContract_InvalidKeyThrows_InvalidSignatureReturnsFalse()
    {
        Assert.True(MLDsaOperations.IsSupported());

        using var key65 = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa65);
        using var key87 = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa87);
        var data = "contract-test"u8.ToArray();
        var sig65 = key65.Sign(data);

        // --- Invalid keys MUST THROW ---
        Assert.Throws<ArgumentException>(() => MLDsaOperations.Verify([], data, sig65));
        Assert.Throws<ArgumentException>(() => MLDsaOperations.Sign([], data));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify([0x01, 0x02, 0x03], data, sig65));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify(new byte[64], data, sig65, expectedLevel: MLDsaSecurityLevel.MLDsa65));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, sig65, expectedLevel: MLDsaSecurityLevel.MLDsa87));
        Assert.Throws<CryptographicException>(() => MLDsaOperations.Sign(key65.Pkcs8PrivateKey, data, expectedLevel: MLDsaSecurityLevel.MLDsa87));
        Assert.Throws<ArgumentOutOfRangeException>(() => MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, sig65, expectedLevel: (MLDsaSecurityLevel)99));
        Assert.Throws<ArgumentException>(() => MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, sig65, context: new byte[256]));

        // --- Valid key + invalid/mismatched signature MUST RETURN FALSE ---
        var tamperedSig = (byte[])sig65.Clone();
        tamperedSig[0] ^= 0x01;
        Assert.False(MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, tamperedSig, expectedLevel: MLDsaSecurityLevel.MLDsa65));
        Assert.False(MLDsaOperations.Verify(key65.PublicKey, data, tamperedSig, expectedLevel: MLDsaSecurityLevel.MLDsa65));

        // Tampered data, wrong context, wrong key of same/other level
        Assert.False(MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, "other-data"u8, sig65, expectedLevel: MLDsaSecurityLevel.MLDsa65));
        Assert.False(MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, sig65, context: "wrong-ctx"u8, expectedLevel: MLDsaSecurityLevel.MLDsa65));
        Assert.False(MLDsaOperations.Verify(key87.SubjectPublicKeyInfo, data, sig65, expectedLevel: MLDsaSecurityLevel.MLDsa87));

        // Empty, truncated, and oversized signatures return false (never throw)
        Assert.False(MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, [], expectedLevel: MLDsaSecurityLevel.MLDsa65));
        Assert.False(MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, sig65.AsSpan(0, 100), expectedLevel: MLDsaSecurityLevel.MLDsa65));
        byte[] oversizedSig = [.. sig65, 0x00];
        Assert.False(MLDsaOperations.Verify(key65.SubjectPublicKeyInfo, data, oversizedSig, expectedLevel: MLDsaSecurityLevel.MLDsa65));
    }

    [Fact]
    public void BinaryKeyPair_Dispose_ClearsPrivateBuffersAndBlocksFurtherUse()
    {
        Assert.True(MLDsaOperations.IsSupported());

        byte[] pkcs8Ref;
        byte[] seedRef;
        MLDsaBinaryKeyPair disposedKeyPair;

        using (var kp = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa65))
        {
            disposedKeyPair = kp;
            pkcs8Ref = kp.Pkcs8PrivateKey;
            seedRef = kp.PrivateSeed;

            Assert.Contains(pkcs8Ref, b => b != 0);
            Assert.Contains(seedRef, b => b != 0);
        }

        // Backing arrays must be completely zeroed after Dispose()
        Assert.All(pkcs8Ref, b => Assert.Equal((byte)0, b));
        Assert.All(seedRef, b => Assert.Equal((byte)0, b));

        // All private material access and signing must throw ObjectDisposedException
        Assert.Throws<ObjectDisposedException>(() => _ = disposedKeyPair.Pkcs8PrivateKey);
        Assert.Throws<ObjectDisposedException>(() => _ = disposedKeyPair.PrivateSeed);
        Assert.Throws<ObjectDisposedException>(() => disposedKeyPair.Sign("data"u8));
        Assert.Throws<ObjectDisposedException>(() => disposedKeyPair.TrySign("data"u8, new byte[3309], out _));
    }
}
