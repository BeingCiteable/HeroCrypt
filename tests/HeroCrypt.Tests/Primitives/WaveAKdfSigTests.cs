using System.Reflection;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Bcrypt;
using HeroCrypt.Primitives.Ed448;
using HeroCrypt.Security;
using HeroCrypt.Tests.Infrastructure;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
#if NET10_0_OR_GREATER
using HeroCrypt.Primitives.SlhDsa;
#endif

namespace HeroCrypt.Tests.Primitives;

/// <summary>
/// Comprehensive KAT, cross-implementation (BouncyCastle), security-policy, and edge-case tests
/// for Wave A KDF and Signature algorithms: bcrypt, Ed448, HMAC-SHA1, and SLH-DSA.
/// </summary>
public class WaveAKdfSigTests
{
    /// <summary>
    /// Verifies that zero [NotImplemented] attributes remain on KeyDerivationAlgorithm and SignatureAlgorithm.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class ImplementationCompletenessTests
    {
        [Fact]
        public void KeyDerivationAlgorithm_HasZeroNotImplementedItems()
        {
            var remaining = typeof(KeyDerivationAlgorithm)
                .GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(f => f.GetCustomAttribute<NotImplementedAttribute>() is not null)
                .Select(f => f.Name)
                .ToArray();

            Assert.Empty(remaining);
        }

        [Fact]
        public void SignatureAlgorithm_HasZeroNotImplementedItems()
        {
            var remaining = typeof(SignatureAlgorithm)
                .GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(f => f.GetCustomAttribute<NotImplementedAttribute>() is not null)
                .Select(f => f.Name)
                .ToArray();

            Assert.Empty(remaining);
        }
    }

    /// <summary>
    /// OpenBSD bcrypt / Eksblowfish KAT vectors, BouncyCastle cross-checks, 72-byte boundary,
    /// malformed MCF rejection, KeyDerivationBuilder wiring, and SecurityPolicy tests.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class BcryptTests
    {
        // Official OpenBSD / crypt_blowfish KAT vectors
        [Theory]
        [InlineData("", "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")]
        [InlineData("", "$2a$08$HqWuK6/Ng6sg9gQzbLrgb.Tl.ZHfXLhvt/SgVyWhQqgqcZ7ZuUtye")]
        [InlineData("a", "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe")]
        [InlineData("a", "$2a$08$cfcvVd2aQ8CMvoMpP2EBfeodLEkkFJ9umNEfPD18.hUF62qqlC/V.")]
        [InlineData("abc", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i")]
        [InlineData("abc", "$2a$08$Ro0CUfOqk6cXEKf3dyaM7OhSCvnwM9s4wIX9JeLapehKK5YdLxKcm")]
        [InlineData("abcdefghijklmnopqrstuvwxyz", "$2a$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC")]
        [InlineData("abcdefghijklmnopqrstuvwxyz", "$2a$08$aTsUwsyowQuzRrDqFflhgekJ8d9/7Z3GV3UcgvzQW3J5zMyrTvlz.")]
        [InlineData("~!@#$%^&*()      ~!@#$%^&*()PNBFRD", "$2a$06$fPIsBO8qRqkjj273rfaOI.HtSV9jLDpTbZn782DC6/t7qT67P6FfO")]
        [InlineData("ππππππππ", "$2a$10$.TtQJ4Jr6isd4Hp.mVfZeuh6Gws4rOQ/vdBczhDx.19NFK0Y84Dle")]
        public void OfficialOpenBsdKatVectors_VerifyAndReproduceExactMcf(string password, string expectedMcf)
        {
            Assert.True(BcryptBuilder.Verify(password, expectedMcf));
            Assert.False(BcryptBuilder.Verify(password + "x", expectedMcf));

            // Cross-check against BouncyCastle OpenBsdBCrypt
            Assert.True(OpenBsdBCrypt.CheckPassword(expectedMcf, password.ToCharArray()));

            // Extract salt & cost and verify exact MCF reproduction
            var salt = new byte[BcryptCore.SaltSize];
            var hash = new byte[BcryptCore.HashSize];
            Assert.True(BcryptCore.TryParseMcf(expectedMcf, out var version, out var cost, salt, hash));

            using var builder = HeroCryptBuilder.Bcrypt()
                .WithPassword(password)
                .WithSalt(salt)
                .WithCost(cost)
                .WithVersion(version);
            var reproduced = builder.Hash();

            Assert.Equal(expectedMcf, reproduced);
        }

        [Theory]
        [InlineData(BcryptVersion.V2b, "2b", 4)]
        [InlineData(BcryptVersion.V2a, "2a", 6)]
        [InlineData(BcryptVersion.V2y, "2y", 8)]
        [InlineData(BcryptVersion.V2b, "2b", 10)]
        public void CrossCheckWithBouncyCastle_MatchesByteForByte(BcryptVersion version, string bcVersion, int cost)
        {
            var password = "HeroCrypt-bcrypt-interop-password-123!@#";
            var salt = TestHelpers.RandomBytes(BcryptCore.SaltSize);

            using var builder = HeroCryptBuilder.Bcrypt()
                .WithPassword(password)
                .WithSalt(salt)
                .WithCost(cost)
                .WithVersion(version);
            var hcHash = builder.Hash();
            var bcHash = OpenBsdBCrypt.Generate(bcVersion, password.ToCharArray(), salt, cost);

            Assert.Equal(bcHash, hcHash);
            Assert.StartsWith($"${bcVersion}${cost:D2}$", hcHash, StringComparison.Ordinal);
            Assert.Equal(60, hcHash.Length);
            Assert.True(BcryptBuilder.Verify(password, bcHash));
            Assert.True(OpenBsdBCrypt.CheckPassword(hcHash, password.ToCharArray()));
        }

        [Fact]
        public void DefaultHash_Uses2bVersionAndRandomSaltRoundTrip()
        {
            using var builder = HeroCryptBuilder.Bcrypt()
                .WithPassword("correct horse battery staple")
                .WithCost(6);
            var hash1 = builder.Hash();

            using var builder2 = HeroCryptBuilder.Bcrypt()
                .WithPassword("correct horse battery staple")
                .WithCost(6);
            var hash2 = builder2.Hash();

            Assert.StartsWith("$2b$06$", hash1, StringComparison.Ordinal);
            Assert.Equal(60, hash1.Length);
            Assert.NotEqual(hash1, hash2);
            Assert.True(BcryptBuilder.Verify("correct horse battery staple", hash1));
            Assert.True(BcryptBuilder.Verify("correct horse battery staple", hash2));
            Assert.False(BcryptBuilder.Verify("wrong password", hash1));
        }

        [Fact]
        public void Password72ByteTruncation_ExactBoundaryBehavior()
        {
            var salt = TestHelpers.RandomBytes(BcryptCore.SaltSize);
            var pw71 = new string('A', 71);
            var pw72a = new string('A', 71) + "B";
            var pw72b = new string('A', 71) + "C";
            var pw73 = pw72a + "Z";
            var pw100 = pw72a + new string('X', 28);

            var core = new BcryptCore();
            var h71 = core.Hash(pw71, salt, cost: 4);
            var h72a = core.Hash(pw72a, salt, cost: 4);
            var h72b = core.Hash(pw72b, salt, cost: 4);
            var h73 = core.Hash(pw73, salt, cost: 4);
            var h100 = core.Hash(pw100, salt, cost: 4);

            // 71 != 72 (72nd byte is NUL vs 'B')
            Assert.NotEqual(h71, h72a);
            // Distinct 72nd byte produces distinct hashes
            Assert.NotEqual(h72a, h72b);
            // Bytes beyond 72 are truncated per OpenBSD $2b$ spec
            Assert.Equal(h72a, h73);
            Assert.Equal(h72a, h100);

            // Cross-check 72-byte boundary with BouncyCastle
            var bc72 = OpenBsdBCrypt.Generate("2b", pw72a.ToCharArray(), salt, 4);
            Assert.Equal(bc72, h72a);
            Assert.True(BcryptBuilder.Verify(pw73, bc72));
        }

        [Theory]
        [InlineData("")]
        [InlineData("not-a-bcrypt-hash")]
        [InlineData("$2b$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s")] // 59 chars (truncated)
        [InlineData("$2b$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.x")] // 61 chars (trailing)
        [InlineData("$2x$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // unsupported version $2x$
        [InlineData("$2c$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // invalid version $2c$
        [InlineData("$1a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // invalid scheme $1a$
        [InlineData("$2b$03$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // cost < 4
        [InlineData("$2b$32$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // cost > 31
        [InlineData("$2b$00$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // cost 00
        [InlineData("$2b$ab$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // non-digit cost
        [InlineData("$2b$06#DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // missing delimiter
        [InlineData("$2b$06$DCq7YPn5Rq63x1Lad4cll!TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // invalid Base64 char '!'
        [InlineData("$2b$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s=")] // standard Base64 '=' invalid in bcrypt
        [InlineData("$2a$06$DCq7YPn5Rq63x1Lad4cll/TV4S6ytwfsfvkgY8jIucDrjc8deX1s.")] // non-canonical trailing salt bits
        [InlineData("$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s/")] // non-canonical trailing hash bits
        public void MalformedMcfStrings_AreRejected(string malformedMcf)
        {
            Assert.False(BcryptBuilder.Verify("", malformedMcf));
        }

        [Fact]
        public void InvalidParameters_ThrowExpectedExceptions()
        {
            using var builder = HeroCryptBuilder.Bcrypt();

            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithCost(3));
            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithCost(32));
            Assert.Throws<ArgumentException>(() => builder.WithSalt(new byte[15]));
            Assert.Throws<ArgumentException>(() => builder.WithSalt(new byte[17]));
            Assert.Throws<InvalidOperationException>(builder.Hash);
        }

        [Fact]
        public void SecurityPolicy_BlocksStrictAndCompliance_AllowsStandardAndNone()
        {
            var salt = TestHelpers.RandomBytes(BcryptCore.SaltSize);

            // Standard: allowed
            var standardCore = new BcryptCore(SecurityPolicyOptions.Default);
            var mcf = standardCore.Hash("secret", salt, cost: 4);
            Assert.True(standardCore.Verify("secret", mcf));

            // None: allowed
            var noneCore = new BcryptCore(SecurityPolicyOptions.Testing);
            Assert.True(noneCore.Verify("secret", mcf));

            // Strict: blocked
            var strictCore = new BcryptCore(SecurityPolicyOptions.Strict);
            Assert.Throws<SecurityPolicyException>(() => strictCore.Hash("secret", salt, cost: 4));
            Assert.Throws<SecurityPolicyException>(() => strictCore.Verify("secret", mcf));

            // Compliance: blocked
            var complianceCore = new BcryptCore(SecurityPolicyOptions.Compliance);
            Assert.Throws<SecurityPolicyException>(() => complianceCore.Hash("secret", salt, cost: 4));
            Assert.Throws<SecurityPolicyException>(() => complianceCore.Verify("secret", mcf));
        }

        [Fact]
        public void KeyDerivationBuilder_WithBcrypt_ProducesExact23ByteRawHash()
        {
            var password = Encoding.UTF8.GetBytes("builder-password");
            var salt = TestHelpers.RandomBytes(BcryptCore.SaltSize);

            using var kdf = HeroCryptBuilder.DeriveKey()
                .WithBcrypt()
                .WithPassword(password)
                .WithSalt(salt);
            var derived = kdf.DeriveKey();

            var expected = new BcryptCore().ComputeRawHash(password, salt, BcryptCore.DefaultCost);
            Assert.Equal(BcryptCore.HashSize, derived.Length);
            CryptoAssertions.AssertBytesEqual(expected, derived);

            // TryDeriveKey with 23-byte destination succeeds
            var dest = new byte[BcryptCore.HashSize];
            Assert.True(kdf.TryDeriveKey(dest));
            CryptoAssertions.AssertBytesEqual(expected, dest);

            // Too-small destination returns false
            Assert.False(kdf.TryDeriveKey(new byte[BcryptCore.HashSize - 1]));

            // Explicit non-23 output length throws ArgumentOutOfRangeException
            using var badLenKdf = HeroCryptBuilder.DeriveKey()
                .WithBcrypt()
                .WithPassword(password)
                .WithSalt(salt)
                .WithOutputLength(32);
            Assert.Throws<ArgumentOutOfRangeException>(badLenKdf.DeriveKey);

            // Strict policy blocks KeyDerivationBuilder.WithBcrypt
            using var strictKdf = HeroCryptBuilder.DeriveKey()
                .WithBcrypt()
                .WithSecurityPolicy(SecurityPolicyOptions.Strict)
                .WithPassword(password)
                .WithSalt(salt);
            Assert.Throws<SecurityPolicyException>(strictKdf.DeriveKey);
        }
    }

    /// <summary>
    /// RFC 8032 §7.4 Ed448 official KAT vectors, BouncyCastle Ed448Signer cross-checks,
    /// RFC 8410 DER PKCS#8 / SPKI support, strict canonical decoding, anti-malleability,
    /// small-order point rejection, and builder / Crypto facade integration.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class Ed448Tests
    {
        // RFC 8032 §7.4 official Ed448 test vectors
        private const string Vec1Sk = "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b";
        private const string Vec1Pk = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180";
        private const string Vec1Sig =
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f" +
            "2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a" +
            "9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db" +
            "b61149f05a7363268c71d95808ff2e652600";

        private const string Vec2Sk = "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e";
        private const string Vec2Pk = "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480";
        private const string Vec2Msg = "03";
        private const string Vec2Sig =
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435" +
            "2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb" +
            "cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f" +
            "f3348ab21aa4adafd1d234441cf807c03a00";

        private const string Vec3Ctx = "666f6f"; // "foo"
        private const string Vec3Sig =
            "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2" +
            "151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da" +
            "1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d" +
            "5428407e85dcbc98a49155c13764e66c3c00";

        private const string Vec4Sk = "cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffdf60500553abc0e05cd02184bdb89c4ccd67e187951267eb328";
        private const string Vec4Pk = "dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e365fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400";
        private const string Vec4Msg = "0c3e544074ec63b0265e0c";
        private const string Vec4Sig =
            "1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d3" +
            "89dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbdeea6d3b05" +
            "1068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5" +
            "028961c9bf8ffd973fe5d5c206492b140e00";

        [Theory]
        [InlineData(Vec1Sk, Vec1Pk, "", "", Vec1Sig)]
        [InlineData(Vec2Sk, Vec2Pk, Vec2Msg, "", Vec2Sig)]
        [InlineData(Vec2Sk, Vec2Pk, Vec2Msg, Vec3Ctx, Vec3Sig)]
        [InlineData(Vec4Sk, Vec4Pk, Vec4Msg, "", Vec4Sig)]
        public void Rfc8032Section74_OfficialKatVectors_MatchExactly(
            string skHex,
            string expectedPkHex,
            string msgHex,
            string ctxHex,
            string expectedSigHex)
        {
            var sk = Convert.FromHexString(skHex);
            var expectedPk = Convert.FromHexString(expectedPkHex);
            var msg = Convert.FromHexString(msgHex);
            var ctx = Convert.FromHexString(ctxHex);
            var expectedSig = Convert.FromHexString(expectedSigHex);

            var core = new Ed448Core();

            // 1. Public key derivation
            var derivedPk = core.DerivePublicKey(sk);
            CryptoAssertions.AssertBytesEqual(expectedPk, derivedPk);

            // 2. Deterministic signature generation
            var sig = core.Sign(msg, sk, ctx);
            CryptoAssertions.AssertBytesEqual(expectedSig, sig);

            // 3. Verification succeeds
            Assert.True(core.Verify(msg, sig, expectedPk, ctx));

            // 4. Context mismatch fails verification
            var wrongCtx = ctx.Length == 0 ? new byte[] { 0x01 } : [];
            Assert.False(core.Verify(msg, sig, expectedPk, wrongCtx));

            // 5. Tampered signature fails verification
            var tamperedSig = TestHelpers.TamperLast(sig);
            Assert.False(core.Verify(msg, tamperedSig, expectedPk, ctx));
        }

        [Theory]
        [InlineData(0, 0)]
        [InlineData(1, 0)]
        [InlineData(2, 0)]
        [InlineData(2, 3)]
        [InlineData(64, 16)]
        [InlineData(1023, 0)]
        [InlineData(1023, 255)]
        public void CrossCheckWithBouncyCastle_Ed448Signer_MatchesByteForByte(int messageLength, int contextLength)
        {
            var (seed, pk) = Crypto.GenerateEd448KeyPair();
            var message = TestHelpers.RandomBytes(messageLength);
            var context = TestHelpers.RandomBytes(contextLength);

            // Derive public key in BouncyCastle and compare
            var bcPriv = new Ed448PrivateKeyParameters(seed, 0);
            var bcPub = bcPriv.GeneratePublicKey();
            CryptoAssertions.AssertBytesEqual(bcPub.GetEncoded(), pk);

            // Sign with HeroCrypt & BouncyCastle -> must produce identical deterministic 114-byte signature
            var hcSig = Crypto.SignEd448(seed, message, context);
            var bcSigner = new Ed448Signer(context);
            bcSigner.Init(forSigning: true, bcPriv);
            bcSigner.BlockUpdate(message, 0, message.Length);
            var bcSig = bcSigner.GenerateSignature();

            Assert.Equal(Ed448Core.SIGNATURE_SIZE, hcSig.Length);
            CryptoAssertions.AssertBytesEqual(bcSig, hcSig);

            // Cross-verify in both directions
            Assert.True(Crypto.VerifyEd448(pk, message, bcSig, context));

            var bcVerifier = new Ed448Signer(context);
            bcVerifier.Init(forSigning: false, bcPub);
            bcVerifier.BlockUpdate(message, 0, message.Length);
            Assert.True(bcVerifier.VerifySignature(hcSig));

            // Zero-allocation TrySignEd448
            var dest = new byte[Ed448Core.SIGNATURE_SIZE];
            Assert.True(Crypto.TrySignEd448(seed, message, dest, out var bytesWritten, context));
            Assert.Equal(Ed448Core.SIGNATURE_SIZE, bytesWritten);
            CryptoAssertions.AssertBytesEqual(hcSig, dest);
            Assert.False(Crypto.TrySignEd448(seed, message, new byte[Ed448Core.SIGNATURE_SIZE - 1], out var zeroWritten, context));
            Assert.Equal(0, zeroWritten);
        }

        [Fact]
        public void Rfc8410DerPkcs8AndSpki_RoundTripAndStrictValidation()
        {
            var (seed, rawPk) = Crypto.GenerateEd448KeyPair();
            var msg = Encoding.UTF8.GetBytes("RFC 8410 Ed448 DER key test");

            var pkcs8 = Ed448Builder.ExportPkcs8PrivateKey(seed);
            var spki = Ed448Builder.ExportSubjectPublicKeyInfo(rawPk);
            var expanded = Ed448Builder.ExportExpandedPrivateKey(seed);

            Assert.Equal(Ed448Core.PKCS8_PRIVATE_KEY_SIZE, pkcs8.Length);
            Assert.Equal(Ed448Core.SPKI_PUBLIC_KEY_SIZE, spki.Length);
            Assert.Equal(Ed448Core.EXPANDED_PRIVATE_KEY_SIZE, expanded.Length);

            // Sign with PKCS#8 DER, raw seed, and expanded key -> identical deterministic signatures
            var sigSeed = Crypto.SignEd448(seed, msg);
            var sigPkcs8 = Crypto.SignEd448(pkcs8, msg);
            var sigExpanded = Crypto.SignEd448(expanded, msg);
            CryptoAssertions.AssertBytesEqual(sigSeed, sigPkcs8);
            CryptoAssertions.AssertBytesEqual(sigSeed, sigExpanded);

            // Verify with raw public key and SPKI DER
            Assert.True(Crypto.VerifyEd448(rawPk, msg, sigPkcs8));
            Assert.True(Crypto.VerifyEd448(spki, msg, sigSeed));

            // Reject trailing bytes in PKCS#8 and SPKI
            var pkcs8Trailing = new byte[pkcs8.Length + 1];
            pkcs8.CopyTo(pkcs8Trailing, 0);
            Assert.Throws<KeyFormatException>(() => Crypto.SignEd448(pkcs8Trailing, msg));

            var spkiTrailing = new byte[spki.Length + 1];
            spki.CopyTo(spkiTrailing, 0);
            Assert.Throws<KeyFormatException>(() => Crypto.VerifyEd448(spkiTrailing, msg, sigSeed));

            // Reject wrong OID (Ed25519 OID 1.3.101.112 = 2B 65 70 instead of 2B 65 71)
            var wrongOidSpki = (byte[])spki.Clone();
            wrongOidSpki[8] = 0x70;
            Assert.Throws<KeyFormatException>(() => Crypto.VerifyEd448(wrongOidSpki, msg, sigSeed));

            var wrongOidPkcs8 = (byte[])pkcs8.Clone();
            wrongOidPkcs8[11] = 0x70;
            Assert.Throws<KeyFormatException>(() => Crypto.SignEd448(wrongOidPkcs8, msg));
        }

        [Fact]
        public void StrictCanonicalDecoding_AntiMalleability_AndSmallOrderRejection()
        {
            var (seed, pk) = Crypto.GenerateEd448KeyPair();
            var msg = Encoding.UTF8.GetBytes("Strict RFC 8032 checks");
            var validSig = Crypto.SignEd448(seed, msg);

            // 1. Non-canonical y == p (FF..FF FE FF..FF) in public key must throw KeyFormatException
            var nonCanonicalP = new byte[57];
            Array.Fill(nonCanonicalP, (byte)0xFF, 0, 56);
            nonCanonicalP[28] = 0xFE;
            Assert.Throws<KeyFormatException>(() => Crypto.VerifyEd448(nonCanonicalP, msg, validSig));

            // 2. Non-canonical unused bits in byte 56 (bits 0..6 non-zero) must throw KeyFormatException
            var badUnusedBits = (byte[])pk.Clone();
            badUnusedBits[56] |= 0x01;
            Assert.Throws<KeyFormatException>(() => Crypto.VerifyEd448(badUnusedBits, msg, validSig));

            // 3. Non-canonical x == 0 with sign bit 1: (0, 1) has y = 1, sign = 1 -> must throw KeyFormatException
            var zeroXSign1 = new byte[57];
            zeroXSign1[0] = 0x01;
            zeroXSign1[56] = 0x80;
            Assert.Throws<KeyFormatException>(() => Crypto.VerifyEd448(zeroXSign1, msg, validSig));

            // 4. Small-order public keys (0, 1) and (0, -1) are on-curve canonical encodings but MUST be rejected by Verify
            var neutralPoint = new byte[57];
            neutralPoint[0] = 0x01; // (0, 1)
            Assert.False(Crypto.VerifyEd448(neutralPoint, msg, validSig));

            var order2Point = new byte[57];
            Array.Fill(order2Point, (byte)0xFF, 0, 56);
            order2Point[0] = 0xFE; // p - 1 = -1 mod p -> (0, -1)
            order2Point[28] = 0xFE;
            Assert.False(Crypto.VerifyEd448(order2Point, msg, validSig));

            // 5. Anti-malleability: S == L must be rejected
            var sEqualsL = (byte[])validSig.Clone();
            var groupOrderL = Convert.FromHexString(
                "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f00");
            groupOrderL.CopyTo(sEqualsL, 57);
            Assert.False(Crypto.VerifyEd448(pk, msg, sEqualsL));

            // 6. Anti-malleability: S >= 2^448 (byte 56 non-zero in S) must be rejected
            var sOverflow = (byte[])validSig.Clone();
            sOverflow[113] = 0x01;
            Assert.False(Crypto.VerifyEd448(pk, msg, sOverflow));

            // 7. Context > 255 bytes must throw ArgumentException
            var oversizedCtx = new byte[256];
            Assert.Throws<ArgumentException>(() => Crypto.SignEd448(seed, msg, oversizedCtx));
            Assert.Throws<ArgumentException>(() => Crypto.VerifyEd448(pk, msg, validSig, oversizedCtx));
        }

        [Fact]
        public void BuildersAndSecurityPolicy_WorkEndToEnd()
        {
            var msg = Encoding.UTF8.GetBytes("Builder and facade test message");
            var ctx = Encoding.UTF8.GetBytes("test-context");

            // HeroCryptBuilder.Ed448()
            using var ed = HeroCryptBuilder.Ed448();
            var (sk, pk) = ed.GenerateKeyPair();
            var sig1 = ed.WithPrivateKey(sk).WithMessage(msg).WithContext(ctx).Sign();
            Assert.True(ed.WithPublicKey(pk).WithMessage(msg).WithContext(ctx).WithSignature(sig1).Verify());

            // SignatureBuilder & VerificationBuilder
            using var signer = HeroCryptBuilder.Sign().WithEd448().WithPrivateKey(sk);
            var sig2 = signer.Sign(msg);
            using var verifier = HeroCryptBuilder.Verify().WithEd448().WithPublicKey(pk).WithSignature(sig2);
            Assert.True(verifier.Verify(msg));
            Assert.False(verifier.Verify(Encoding.UTF8.GetBytes("tampered")));

            // Compliance (FIPS) blocks Ed448
            using var complianceSigner = HeroCryptBuilder.Sign()
                .WithEd448()
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance)
                .WithPrivateKey(sk);
            Assert.Throws<SecurityPolicyException>(() => complianceSigner.Sign(msg));
        }
    }

    /// <summary>
    /// RFC 2202 HMAC-SHA1 KAT vectors, SignatureBuilder / VerificationBuilder wiring,
    /// constant-time verification, and strict SecurityPolicy gating.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class HmacSha1Tests
    {
        // RFC 2202 Section 3 HMAC-SHA1 official test vectors
        [Theory]
        [InlineData("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "4869205468657265", "b617318655057264e28bc0b6fb378c8ef146be00")]
        [InlineData("4a656665", "7768617420646f2079612077616e7420666f72206e6f7468696e673f", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")]
        [InlineData(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3")]
        [InlineData(
            "0102030405060708090a0b0c0d0e0f10111213141516171819",
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            "4c9007f4026250c6bc8414f9bf50c86c2d7235da")]
        public void Rfc2202_HmacSha1KatVectors_MatchUnderLegacyPolicy(string keyHex, string dataHex, string expectedMacHex)
        {
            var key = Convert.FromHexString(keyHex);
            var data = Convert.FromHexString(dataHex);
            var expectedMac = Convert.FromHexString(expectedMacHex);

            using var signer = HeroCryptBuilder.Sign()
                .WithHmacSha1()
                .WithSecurityPolicy(SecurityPolicyOptions.Testing)
                .WithKey(key);
            var mac = signer.Sign(data);

            Assert.Equal(20, mac.Length);
            CryptoAssertions.AssertBytesEqual(expectedMac, mac);

            using var verifier = HeroCryptBuilder.Verify()
                .WithHmacSha1()
                .WithSecurityPolicy(SecurityPolicyOptions.Testing)
                .WithKey(key)
                .WithSignature(mac);
            Assert.True(verifier.Verify(data));
            Assert.False(verifier.Verify(data.Length > 0 ? TestHelpers.TamperFirst(data) : [0x01]));
        }

        [Fact]
        public void HmacSha1_IsBlockedInStandardStrictCompliance_AllowedInLegacyScope()
        {
            var key = TestHelpers.RandomBytes(32);
            var data = Encoding.UTF8.GetBytes("HMAC-SHA1 policy gate test");

            // Standard (default): blocked
            using var standardSigner = HeroCryptBuilder.Sign().WithHmacSha1().WithKey(key);
            Assert.Throws<SecurityPolicyException>(() => standardSigner.Sign(data));

            // Strict: blocked
            using var strictSigner = HeroCryptBuilder.Sign()
                .WithHmacSha1()
                .WithSecurityPolicy(SecurityPolicyOptions.Strict)
                .WithKey(key);
            Assert.Throws<SecurityPolicyException>(() => strictSigner.Sign(data));

            // Compliance: blocked
            using var complianceSigner = HeroCryptBuilder.Sign()
                .WithHmacSha1()
                .WithSecurityPolicy(SecurityPolicyOptions.Compliance)
                .WithKey(key);
            Assert.Throws<SecurityPolicyException>(() => complianceSigner.Sign(data));

            // LegacyScope (SecurityLevel.None): allowed
            using (SecurityPolicy.LegacyScope())
            {
                using var legacySigner = HeroCryptBuilder.Sign().WithHmacSha1().WithKey(key);
                var mac = legacySigner.Sign(data);

                using var legacyVerifier = HeroCryptBuilder.Verify()
                    .WithHmacSha1()
                    .WithKey(key)
                    .WithSignature(mac);
                Assert.True(legacyVerifier.Verify(data));
            }
        }
    }

#if NET10_0_OR_GREATER
    /// <summary>
    /// SLH-DSA-SHA2 (128f/128s/192f/192s/256f/256s) SignatureBuilder &amp; VerificationBuilder tests.
    /// Automatically skipped on platforms where native SLH-DSA is unavailable (e.g. macOS).
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.SLOW)]
    public class SlhDsaBuilderTests
    {
        [Theory]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_128f, SlhDsaCore.SecurityLevel.SlhDsa128f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_128s, SlhDsaCore.SecurityLevel.SlhDsa128s)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_192f, SlhDsaCore.SecurityLevel.SlhDsa192f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_192s, SlhDsaCore.SecurityLevel.SlhDsa192s)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_256f, SlhDsaCore.SecurityLevel.SlhDsa256f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_256s, SlhDsaCore.SecurityLevel.SlhDsa256s)]
        public void SignAndVerify_AllSixSha2Variants_WorkViaSignatureAndVerificationBuilders(
            SignatureAlgorithm algorithm,
            SlhDsaCore.SecurityLevel level)
        {
            var slhCore = new SlhDsaCore();
            Assert.SkipUnless(slhCore.IsSupported(), "SLH-DSA is not supported on this platform.");

            var message = Encoding.UTF8.GetBytes("Post-quantum SLH-DSA builder verification message");
            using var keyPair = slhCore.GenerateKeyPair(level);

            // PEM format (matching MLDsa pattern)
            var privPemBytes = Encoding.UTF8.GetBytes(keyPair.ExportSecretKeyPem());
            var pubPemBytes = Encoding.UTF8.GetBytes(keyPair.PublicKeyPem);

            using var signer = HeroCryptBuilder.Sign()
                .WithAlgorithm(algorithm)
                .WithPrivateKey(privPemBytes);
            var sig = signer.Sign(message);
            Assert.Equal(keyPair.SignatureSizeInBytes, sig.Length);

            using var verifier = HeroCryptBuilder.Verify()
                .WithAlgorithm(algorithm)
                .WithPublicKey(pubPemBytes)
                .WithSignature(sig);
            Assert.True(verifier.Verify(message));
            Assert.False(verifier.Verify(Encoding.UTF8.GetBytes("tampered message")));

            // DER format
            var privDer = keyPair.ExportPkcs8PrivateKey();
            var pubDer = keyPair.ExportSubjectPublicKeyInfo();
            using var derSigner = HeroCryptBuilder.Sign().WithAlgorithm(algorithm).WithPrivateKey(privDer);
            var derSig = derSigner.Sign(message);
            using var derVerifier = HeroCryptBuilder.Verify().WithAlgorithm(algorithm).WithPublicKey(pubDer).WithSignature(derSig);
            Assert.True(derVerifier.Verify(message));

            // Raw key format
            var privRaw = keyPair.ExportPrivateKey();
            var pubRaw = keyPair.ExportPublicKey();
            using var rawSigner = HeroCryptBuilder.Sign().WithAlgorithm(algorithm).WithPrivateKey(privRaw);
            var rawSig = rawSigner.Sign(message);
            using var rawVerifier = HeroCryptBuilder.Verify().WithAlgorithm(algorithm).WithPublicKey(pubRaw).WithSignature(rawSig);
            Assert.True(rawVerifier.Verify(message));
        }

        [Fact]
        public void FluentMethods_AllSixSlhDsaSha2Helpers_RoundTrip()
        {
            var slhCore = new SlhDsaCore();
            Assert.SkipUnless(slhCore.IsSupported(), "SLH-DSA is not supported on this platform.");

            var message = Encoding.UTF8.GetBytes("SLH-DSA fluent helper check");
            using var kp = slhCore.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsa128f);
            var priv = kp.ExportPkcs8PrivateKey();
            var pub = kp.ExportSubjectPublicKeyInfo();

            using var signer = HeroCryptBuilder.Sign().WithSlhDsaSha2_128f().WithPrivateKey(priv);
            var sig = signer.Sign(message);

            using var verifier = HeroCryptBuilder.Verify().WithSlhDsaSha2_128f().WithPublicKey(pub).WithSignature(sig);
            Assert.True(verifier.Verify(message));

            // Wrong parameter set rejects verification
            using var wrongLevelVerifier = HeroCryptBuilder.Verify().WithSlhDsaSha2_128s().WithPublicKey(pub).WithSignature(sig);
            Assert.False(wrongLevelVerifier.Verify(message));
        }

        [Theory]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_128f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_128s)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_192f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_192s)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_256f)]
        [InlineData(SignatureAlgorithm.SlhDsaSha2_256s)]
        public void AllSixSlhDsaSha2Variants_AreWiredIntoBuilderDispatch(SignatureAlgorithm algorithm)
        {
            var slhCore = new SlhDsaCore();
            if (slhCore.IsSupported())
            {
                return;
            }

            // Even on platforms without native SLH-DSA, SignatureBuilder must route through SlhDsaCore
            // (throwing PlatformNotSupportedException) rather than throwing NotImplementedException/NotSupportedException.
            var dummyDerKey = new byte[] { 0x30, 0x00 };
            using var signer = HeroCryptBuilder.Sign().WithAlgorithm(algorithm).WithPrivateKey(dummyDerKey);
            Assert.Throws<PlatformNotSupportedException>(() => signer.Sign("test"));
        }
    }
#endif
}
