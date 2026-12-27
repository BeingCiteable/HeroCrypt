using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;
#if NET10_0_OR_GREATER
using HeroCrypt.Primitives.SlhDsa;
#endif

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Security hardening tests for post-quantum primitives (ML-KEM, ML-DSA, SLH-DSA):
/// parameter-set downgrade rejection, strict PEM label validation, lazy secret key export,
/// disposal safety, caller-buffer aliasing protection, raw/DER/Span parity, and SLH-DSA SHAKE support.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.FAST)]
public class PqcHardeningTests
{
    public class MLDsaDowngradeAndPemTests
    {
        [Theory]
        [InlineData(MLDsaCore.SecurityLevel.MLDsa44, 192)]
        [InlineData(MLDsaCore.SecurityLevel.MLDsa44, 256)]
        [InlineData(MLDsaCore.SecurityLevel.MLDsa65, 128)]
        [InlineData(MLDsaCore.SecurityLevel.MLDsa65, 256)]
        [InlineData(MLDsaCore.SecurityLevel.MLDsa87, 128)]
        [InlineData(MLDsaCore.SecurityLevel.MLDsa87, 192)]
        public void Sign_RejectsMismatchedSecurityBits(MLDsaCore.SecurityLevel actualLevel, int requestedBits)
        {
            var core = new MLDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-DSA is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(actualLevel);
            var data = "downgrade-check"u8.ToArray();

            Assert.Throws<CryptographicException>(() =>
                core.Sign(keyPair.SecretKeyPem, data, requestedBits));
        }

        [Fact]
        public void Sign_RejectsNonPositiveSecurityBits()
        {
            var core = new MLDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-DSA is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa65);
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                core.Sign(keyPair.SecretKeyPem, "data"u8.ToArray(), 0));
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                core.Sign(keyPair.SecretKeyPem, "data"u8.ToArray(), -128));
        }

        [Fact]
        public void Verify_And_ImportPublicKey_RejectParameterSetDowngrade()
        {
            var core = new MLDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-DSA is unavailable on this platform.");

            using var key44 = core.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa44);
            var data = "payload"u8.ToArray();
            var sig44 = key44.Sign(data);

            Assert.True(core.Verify(key44.PublicKeyPem, data, sig44, MLDsaCore.SecurityLevel.MLDsa44));
            Assert.Throws<CryptographicException>(() =>
                core.Verify(key44.PublicKeyPem, data, sig44, MLDsaCore.SecurityLevel.MLDsa87));
            Assert.Throws<CryptographicException>(() =>
                core.Verify(key44.PublicKeyPem, data.AsSpan(), sig44.AsSpan(), MLDsaCore.SecurityLevel.MLDsa65));
            Assert.Throws<CryptographicException>(() =>
                core.ImportPublicKey(key44.PublicKeyPem, MLDsaCore.SecurityLevel.MLDsa87));

            using var verifyBuilder = MLDsaBuilder.Create()
                .WithSecurityLevel(MLDsaCore.SecurityLevel.MLDsa87)
                .WithPublicKey(key44.PublicKeyPem)
                .WithData(data);
            Assert.Throws<CryptographicException>(() => verifyBuilder.Verify(sig44));

            using var signBuilder = MLDsaBuilder.Create()
                .WithSecurityLevel(MLDsaCore.SecurityLevel.MLDsa87)
                .WithKeyPair(key44)
                .WithData(data);
            Assert.Throws<CryptographicException>(signBuilder.Sign);
        }

        [Fact]
        public void PemValidation_RejectsWrongLabelsAndMalformedBlocks()
        {
            var core = new MLDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-DSA is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa65);
            var data = "pem-test"u8.ToArray();
            var sig = keyPair.Sign(data);

            // Private key PEM must be rejected by public key operations
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(keyPair.SecretKeyPem));
            Assert.Throws<ArgumentException>(() => core.Verify(keyPair.SecretKeyPem, data, sig));

            // Public key PEM must be rejected by private key operations
            Assert.Throws<ArgumentException>(() => core.ImportPrivateKey(keyPair.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => core.Sign(keyPair.PublicKeyPem, data, 192));

            // Wrong label / trailing junk / duplicate PEM blocks
            var certPem = keyPair.PublicKeyPem.Replace("PUBLIC KEY", "CERTIFICATE", StringComparison.Ordinal);
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(certPem));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(keyPair.PublicKeyPem + "\nextra"));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(keyPair.PublicKeyPem + keyPair.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey("-----BEGIN PUBLIC KEY-----\nnot*valid\n-----END PUBLIC KEY-----"));
        }

        [Fact]
        public void Builder_DoesNotWipeCallerOwnedBuffersOnDispose()
        {
            var core = new MLDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-DSA is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa65);
            var message = Encoding.UTF8.GetBytes("caller-owned-message-must-survive");
            var expectedMessage = (byte[])message.Clone();
            var context = Encoding.UTF8.GetBytes("caller-owned-context");
            var expectedContext = (byte[])context.Clone();

            byte[] signature;
            using (var builder = MLDsaBuilder.Create()
                .WithKeyPair(keyPair)
                .WithData(message)
                .WithContext(context))
            {
                signature = builder.Sign();
            }

            Assert.Equal(expectedMessage, message);
            Assert.Equal(expectedContext, context);
            Assert.True(core.Verify(keyPair.PublicKeyPem, message, signature, context));
        }

        [Fact]
        public void Disposal_ThrowsObjectDisposedExceptionOnKeyPairAndBuilder()
        {
            var core = new MLDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-DSA is unavailable on this platform.");

            var keyPair = core.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa65);
            keyPair.Dispose();

            Assert.Throws<ObjectDisposedException>(() => _ = keyPair.SecretKeyPem);
            Assert.Throws<ObjectDisposedException>(keyPair.ExportSecretKeyPem);
            Assert.Throws<ObjectDisposedException>(keyPair.ExportPkcs8PrivateKey);
            Assert.Throws<ObjectDisposedException>(keyPair.ExportSubjectPublicKeyInfo);
            Assert.Throws<ObjectDisposedException>(keyPair.ExportPublicKey);
            Assert.Throws<ObjectDisposedException>(() => keyPair.Sign("data"u8.ToArray()));

            var builder = MLDsaBuilder.Create();
            builder.Dispose();

            Assert.Throws<ObjectDisposedException>(() => builder.WithSecurityLevel(MLDsaCore.SecurityLevel.MLDsa87));
            Assert.Throws<ObjectDisposedException>(() => builder.WithData("data"u8.ToArray()));
            Assert.Throws<ObjectDisposedException>(builder.GenerateKeyPair);
        }

        [Fact]
        public void RawKey_Der_And_SpanTryParity_RoundTrip()
        {
            var core = new MLDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-DSA is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa65);
            var data = "span-and-raw-roundtrip"u8.ToArray();
            var context = "ctx"u8.ToArray();

            // TrySign with too-small buffer returns false
            var smallBuf = new byte[16];
            Assert.False(keyPair.TrySign(data, smallBuf, out var writtenSmall, context));
            Assert.Equal(0, writtenSmall);

            // TrySign with exact buffer succeeds
            var sigBuf = new byte[keyPair.SignatureSizeInBytes];
            Assert.True(keyPair.TrySign(data, sigBuf, out var written, context));
            Assert.Equal(keyPair.SignatureSizeInBytes, written);

            // Raw public key verify
            var rawPublic = keyPair.ExportPublicKey();
            Assert.Equal(keyPair.PublicKeySizeInBytes, rawPublic.Length);
            Assert.True(core.VerifyRaw(MLDsaCore.SecurityLevel.MLDsa65, rawPublic, data, sigBuf, context));

            // Builder raw public key verify
            using (var builder = MLDsaBuilder.Create()
                .WithSecurityLevel(MLDsaCore.SecurityLevel.MLDsa65)
                .WithRawPublicKey(rawPublic)
                .WithData(data)
                .WithContext(context))
            {
                Assert.True(builder.Verify(sigBuf));
            }

            // DER SPKI + PKCS#8 import roundtrip
            var spki = keyPair.ExportSubjectPublicKeyInfo();
            var pkcs8 = keyPair.ExportPkcs8PrivateKey();
            try
            {
                using var importedPub = core.ImportPublicKeyFromDer(spki, MLDsaCore.SecurityLevel.MLDsa65);
                Assert.True(importedPub.VerifyData(data, sigBuf, context));

                using var importedPriv = core.ImportPrivateKeyFromDer(pkcs8, MLDsaCore.SecurityLevel.MLDsa65);
                var sig2 = importedPriv.Sign(data, context);
                Assert.True(core.Verify(keyPair.PublicKeyPem, data, sig2, MLDsaCore.SecurityLevel.MLDsa65, context));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }

            // Seed import roundtrip
            var seed = keyPair.ExportPrivateSeed();
            try
            {
                using var fromSeed = core.ImportPrivateSeed(MLDsaCore.SecurityLevel.MLDsa65, seed);
                Assert.Equal(rawPublic, fromSeed.ExportPublicKey());
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
    }

    public class MLKemHardeningTests
    {
        [Fact]
        public void PemValidation_RejectsPrivateKeyAndMalformedBlocks()
        {
            var core = new MLKemCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem768);

            // Private key PEM must NOT be accepted for public import or encapsulation
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(keyPair.SecretKeyPem));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(keyPair.SecretKeyPem, MLKemCore.SecurityLevel.MLKem768));
            Assert.Throws<ArgumentException>(() => core.Encapsulate(keyPair.SecretKeyPem));

            // Public key PEM must NOT be accepted for private import
            Assert.Throws<ArgumentException>(() => core.ImportPrivateKey(keyPair.PublicKeyPem));

            // Wrong PEM label / concatenated blocks / trailing data
            var certPem = keyPair.PublicKeyPem.Replace("PUBLIC KEY", "CERTIFICATE", StringComparison.Ordinal);
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(certPem));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(keyPair.PublicKeyPem + keyPair.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(keyPair.PublicKeyPem + "trailing"));
        }

        [Fact]
        public void Builder_EnforcesExplicitSecurityLevelAndThrowsWhenDisposed()
        {
            var core = new MLKemCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

            using var key512 = core.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem512);
            using (var mismatchBuilder = MLKemBuilder.Create()
                .WithSecurityLevel(MLKemCore.SecurityLevel.MLKem1024)
                .WithPublicKey(key512.PublicKeyPem))
            {
                Assert.Throws<CryptographicException>(mismatchBuilder.Encapsulate);
            }

            var keyPair = core.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem768);
            keyPair.Dispose();
            Assert.Throws<ObjectDisposedException>(() => _ = keyPair.SecretKeyPem);
            Assert.Throws<ObjectDisposedException>(keyPair.ExportSecretKeyPem);
            Assert.Throws<ObjectDisposedException>(keyPair.ExportEncapsulationKey);
            Assert.Throws<ObjectDisposedException>(() => keyPair.Decapsulate(new byte[keyPair.CiphertextSizeInBytes]));

            var builder = MLKemBuilder.Create();
            builder.Dispose();
            Assert.Throws<ObjectDisposedException>(() => builder.WithSecurityLevel(MLKemCore.SecurityLevel.MLKem512));
            Assert.Throws<ObjectDisposedException>(builder.GenerateKeyPair);
        }

        [Fact]
        public void RawKey_Der_And_SpanTryParity_RoundTrip()
        {
            var core = new MLKemCore();
            Assert.SkipUnless(core.IsSupported(), "Native ML-KEM is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem768);
            var ek = keyPair.ExportEncapsulationKey();
            Assert.Equal(keyPair.EncapsulationKeySizeInBytes, ek.Length);

            // TryEncapsulate with too-small buffer returns false
            Assert.False(core.TryEncapsulate(keyPair.PublicKeyPem, new byte[10], new byte[32], out var ctW, out var ssW));
            Assert.Equal(0, ctW);
            Assert.Equal(0, ssW);

            // TryEncapsulate + TryDecapsulate
            var ct = new byte[keyPair.CiphertextSizeInBytes];
            var ss1 = new byte[keyPair.SharedSecretSizeInBytes];
            Assert.True(core.TryEncapsulate(keyPair.PublicKeyPem, ct, ss1, out ctW, out ssW, MLKemCore.SecurityLevel.MLKem768));
            Assert.Equal(keyPair.CiphertextSizeInBytes, ctW);
            Assert.Equal(keyPair.SharedSecretSizeInBytes, ssW);

            Assert.False(keyPair.TryDecapsulate(ct, new byte[8], out var decSmall));
            Assert.Equal(0, decSmall);

            var ss2 = new byte[keyPair.SharedSecretSizeInBytes];
            Assert.True(keyPair.TryDecapsulate(ct, ss2, out var decWritten));
            Assert.Equal(32, decWritten);
            Assert.Equal(ss1, ss2);

            // Raw encapsulation key roundtrip
            using var rawEnc = core.Encapsulate(MLKemCore.SecurityLevel.MLKem768, ek);
            Assert.Equal(rawEnc.SharedSecret, keyPair.Decapsulate(rawEnc.Ciphertext));

            // Seed import roundtrip
            var seed = keyPair.ExportPrivateSeed();
            try
            {
                using var fromSeed = core.ImportPrivateSeed(MLKemCore.SecurityLevel.MLKem768, seed);
                Assert.Equal(ek, fromSeed.ExportEncapsulationKey());
                Assert.Equal(rawEnc.SharedSecret, fromSeed.Decapsulate(rawEnc.Ciphertext));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }

            // PKCS#8 PEM import roundtrip
            using var fromPem = core.ImportPrivateKey(keyPair.SecretKeyPem, MLKemCore.SecurityLevel.MLKem768);
            Assert.Equal(rawEnc.SharedSecret, fromPem.Decapsulate(rawEnc.Ciphertext));
        }
    }

#if NET10_0_OR_GREATER
    public class SlhDsaShakeAndHardeningTests
    {
        [Theory]
        [InlineData(128, true, SlhDsaCore.SecurityLevel.SlhDsaShake128s)]
        [InlineData(128, false, SlhDsaCore.SecurityLevel.SlhDsaShake128f)]
        [InlineData(192, true, SlhDsaCore.SecurityLevel.SlhDsaShake192s)]
        [InlineData(192, false, SlhDsaCore.SecurityLevel.SlhDsaShake192f)]
        [InlineData(256, true, SlhDsaCore.SecurityLevel.SlhDsaShake256s)]
        [InlineData(256, false, SlhDsaCore.SecurityLevel.SlhDsaShake256f)]
        public void ShakeVariants_RecommendationAndMetadataMatchFips205(
            int bits, bool preferSmall, SlhDsaCore.SecurityLevel expected)
        {
            Assert.Equal(expected, SlhDsaCore.GetRecommendedShakeLevel(bits, preferSmall));

            var (secBits, sigSize, desc) = SlhDsaCore.GetLevelInfo(expected);
            Assert.Equal(bits, secBits);
            Assert.True(sigSize > 0);
            Assert.Contains("SHAKE", desc, StringComparison.Ordinal);

            var alg = SlhDsaCore.ToSlhDsaAlgorithm(expected);
            Assert.Equal(expected, SlhDsaCore.ToSecurityLevel(alg));
            Assert.Equal(sigSize, alg.SignatureSizeInBytes);
        }

        [Fact]
        public void ImportPublicKey_RejectsMalformedPemEvenBeforePlatformCheck()
        {
            var core = new SlhDsaCore();
            Assert.Throws<ArgumentNullException>(() => core.ImportPublicKey(null!));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey(""));
            Assert.Throws<ArgumentException>(() => core.ImportPublicKey("not a pem"));
            Assert.Throws<ArgumentException>(() =>
                core.ImportPublicKey("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"));
        }

        [Fact]
        public void Builder_DoesNotWipeCallerOwnedBuffersAndEnforcesDisposal()
        {
            var core = new SlhDsaCore();
            Assert.SkipUnless(core.IsSupported(), "Native SLH-DSA is unavailable on this platform.");

            using var keyPair = core.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsaShake128f);
            var message = Encoding.UTF8.GetBytes("slh-dsa-caller-buffer");
            var expectedMessage = (byte[])message.Clone();
            var context = Encoding.UTF8.GetBytes("slh-ctx");
            var expectedContext = (byte[])context.Clone();

            byte[] signature;
            using (var builder = SlhDsaBuilder.Create()
                .WithKeyPair(keyPair)
                .WithData(message)
                .WithContext(context))
            {
                signature = builder.Sign();
            }

            Assert.Equal(expectedMessage, message);
            Assert.Equal(expectedContext, context);
            Assert.True(core.Verify(keyPair.PublicKeyPem, message, signature, SlhDsaCore.SecurityLevel.SlhDsaShake128f, context));
            Assert.Throws<CryptographicException>(() =>
                core.Verify(keyPair.PublicKeyPem, message, signature, SlhDsaCore.SecurityLevel.SlhDsa128s, context));
        }
    }
#endif
}
