using System.Text;
using HeroCrypt.Primitives.Scrypt;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Primitives.Scrypt;

/// <summary>
/// Comprehensive tests for Scrypt KDF implementation.
/// Follows HeroCrypt testing conventions - see TESTING_CONVENTIONS.md
/// </summary>
public class ScryptCoreTests
{
    private const int N = 16;
    private const int R = 1;
    private const int P = 1;
    private const int OUTPUT_LEN = 32;

    /// <summary>
    /// Basic functionality tests for normal operations.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class BasicFunctionality
    {
        private readonly ScryptCore core = new();

        [Fact]
        public void DeriveKey_WithValidParameters_ReturnsCorrectLength()
        {
            // Arrange
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Encoding.UTF8.GetBytes("salt");

            // Act
            var key = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);

            // Assert
            Assert.Equal(OUTPUT_LEN, key.Length);
        }

        [Fact]
        public void DeriveKey_IsDeterministic()
        {
            // Arrange
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Encoding.UTF8.GetBytes("salt");

            // Act
            var key1 = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);
            var key2 = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);

            // Assert
            CryptoAssertions.AssertBytesEqual(key1, key2);
        }

        [Fact]
        public void DeriveKey_DifferentSalt_ProducesDifferentKeys()
        {
            // Arrange
            var password = Encoding.UTF8.GetBytes("password");
            var salt1 = Encoding.UTF8.GetBytes("salt1");
            var salt2 = Encoding.UTF8.GetBytes("salt2");

            // Act
            var key1 = core.DeriveKey(password, salt1, N, R, P, OUTPUT_LEN);
            var key2 = core.DeriveKey(password, salt2, N, R, P, OUTPUT_LEN);

            // Assert
            Assert.NotEqual(key1, key2);
        }
    }

    /// <summary>
    /// Edge case tests for boundary conditions.
    /// </summary>
    [Trait("Category", TestCategories.EDGE_CASE)]
    [Trait("Category", TestCategories.FAST)]
    public class EdgeCases
    {
        private readonly ScryptCore core = new();

        [Fact]
        public void DeriveKey_EmptyPassword_Success()
        {
            // Arrange
            var password = Array.Empty<byte>();
            var salt = Encoding.UTF8.GetBytes("salt");

            // Act
            var key = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);

            // Assert
            Assert.Equal(OUTPUT_LEN, key.Length);
        }

        [Fact]
        public void DeriveKey_EmptySalt_Success()
        {
            // Arrange
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Array.Empty<byte>();

            // Act
            var key = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);

            // Assert
            Assert.Equal(OUTPUT_LEN, key.Length);
        }
    }

    /// <summary>
    /// Security-focused tests for cryptographic properties.
    /// </summary>
    [Trait("Category", TestCategories.SECURITY)]
    [Trait("Category", TestCategories.FAST)]
    public class Security
    {
        private readonly ScryptCore core = new();

        [Fact]
        public void DeriveKey_CorrectPassword_Matches()
        {
            var password = Encoding.UTF8.GetBytes("test_password");
            var salt = TestHelpers.RandomBytes(16);

            var key1 = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);
            var key2 = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);

            CryptoAssertions.AssertBytesEqual(key1, key2);
        }

        [Fact]
        public void DeriveKey_WrongPassword_DoesNotMatch()
        {
            var password = Encoding.UTF8.GetBytes("test_password");
            var wrongPassword = Encoding.UTF8.GetBytes("wrong_password");
            var salt = TestHelpers.RandomBytes(16);

            var key1 = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);
            var key2 = core.DeriveKey(wrongPassword, salt, N, R, P, OUTPUT_LEN);

            Assert.NotEqual(key1, key2);
        }

        [Fact]
        public void DeriveKey_OutputAppearsRandom()
        {
            var password = Encoding.UTF8.GetBytes("test_password");
            var salt = TestHelpers.RandomBytes(16);

            var key = core.DeriveKey(password, salt, N, R, P, OUTPUT_LEN);

            CryptoAssertions.AssertAppearsRandom(key);
        }

        [Fact]
        public void DeriveKey_SingleBitDifference_CompletelyDifferentOutput()
        {
            var password1 = Encoding.UTF8.GetBytes("password1");
            var password2 = Encoding.UTF8.GetBytes("password2");
            var salt = TestHelpers.RandomBytes(16);

            var key1 = core.DeriveKey(password1, salt, N, R, P, OUTPUT_LEN);
            var key2 = core.DeriveKey(password2, salt, N, R, P, OUTPUT_LEN);

            Assert.NotEqual(key1, key2);
            int diffBits = 0;
            for (int i = 0; i < key1.Length; i++)
            {
                diffBits += System.Numerics.BitOperations.PopCount((uint)(key1[i] ^ key2[i]));
            }
            int totalBits = key1.Length * 8;
            Assert.InRange(diffBits, totalBits / 4, totalBits * 3 / 4);
        }
    }

    /// <summary>
    /// Parameter validation tests.
    /// </summary>
    [Trait("Category", TestCategories.UNIT)]
    [Trait("Category", TestCategories.FAST)]
    public class ParameterValidation
    {
        private readonly ScryptCore core = new();

        [Fact]
        public void DeriveKey_InvalidN_ThrowsArgumentException()
        {
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Encoding.UTF8.GetBytes("salt");

            // N must be power of 2
            Assert.Throws<ArgumentException>(() =>
                core.DeriveKey(password, salt, 14, R, P, OUTPUT_LEN));

            // N must be positive
            Assert.Throws<ArgumentException>(() =>
               core.DeriveKey(password, salt, 0, R, P, OUTPUT_LEN));
        }

        [Fact]
        public void DeriveKey_InvalidR_ThrowsArgumentException()
        {
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Encoding.UTF8.GetBytes("salt");

            Assert.Throws<ArgumentException>(() =>
                core.DeriveKey(password, salt, N, 0, P, OUTPUT_LEN));
        }

        [Fact]
        public void DeriveKey_InvalidP_ThrowsArgumentException()
        {
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Encoding.UTF8.GetBytes("salt");

            Assert.Throws<ArgumentException>(() =>
                core.DeriveKey(password, salt, N, R, 0, OUTPUT_LEN));
        }

        [Fact]
        public void DeriveKey_InvalidOutputLength_ThrowsArgumentException()
        {
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Encoding.UTF8.GetBytes("salt");

            Assert.Throws<ArgumentException>(() =>
                core.DeriveKey(password, salt, N, R, P, 0));
        }
    }

    /// <summary>
    /// Known Answer Tests using official vectors.
    /// </summary>
    [Trait("Category", TestCategories.KNOWN_ANSWER)]
    [Trait("Category", TestCategories.COMPLIANCE)]
    [Trait("Category", TestCategories.FAST)]
    public class KnownAnswerTests
    {
        private readonly ScryptCore core = new();

        [Fact]
        public void RFC7914_TestVector1()
        {
            var password = Array.Empty<byte>();
            var salt = Array.Empty<byte>();

            // Vector 1 parameters: N=16, r=1, p=1
            var key = core.DeriveKey(password, salt, 16, 1, 1, 64);

            var expected = Convert.FromHexString("77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");

            Assert.Equal(expected, key);
        }

        [Fact]
        public void RFC7914_TestVector2()
        {
            var password = Encoding.UTF8.GetBytes("password");
            var salt = Encoding.UTF8.GetBytes("NaCl");

            // Vector 2 parameters: N=1024, r=8, p=16
            var key = core.DeriveKey(password, salt, 1024, 8, 16, 64);

            var expected = Convert.FromHexString("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");

            Assert.Equal(expected, key);
        }

        [Fact]
        public void RFC7914_TestVector3()
        {
            var password = Encoding.UTF8.GetBytes("pleaseletmein");
            var salt = Encoding.UTF8.GetBytes("SodiumChloride");

            // Vector 3 parameters: N=16384, r=8, p=1
            var key = core.DeriveKey(password, salt, 16384, 8, 1, 64);

            var expected = Convert.FromHexString("7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887");

            Assert.Equal(expected, key);
        }

        [Fact]
        public void SensitivePreset_StaysWithinDefaultMaxMemory()
        {
            using var builder = ScryptBuilder.Create()
                .WithSensitivePreset()
                .WithPassword("test-password")
                .WithSalt(new byte[16]);

            Assert.True(builder.CalculateMemoryUsage() <= ScryptCore.DEFAULT_MAX_MEMORY);
        }

#if NET8_0_OR_GREATER
        [Theory]
        [InlineData(16, 1)]
        [InlineData(64, 4)]
        [InlineData(128, 8)]
        public void ROMix_Sse2MatchesScalarBitForBit(int n, int r)
        {
            if (!System.Runtime.Intrinsics.X86.Sse2.IsSupported)
            {
                return;
            }

            var rng = new Random(54321 + r);
            var scalarBuf = new byte[128 * r];
            rng.NextBytes(scalarBuf);
            var sse2Buf = (byte[])scalarBuf.Clone();

            ScryptCore.ROMixScalar(scalarBuf, n);
            ScryptCore.ROMixSse2(sse2Buf, n);

            CryptoAssertions.AssertBytesEqual(scalarBuf, sse2Buf);
        }
#endif
    }
}
