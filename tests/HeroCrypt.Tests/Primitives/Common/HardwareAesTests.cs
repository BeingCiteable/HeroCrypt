#if NET8_0_OR_GREATER
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Hkdf;

namespace HeroCrypt.Tests.Primitives.Common;

/// <summary>
/// Correctness (NIST FIPS 197 + BCL parity) tests for <see cref="HardwareAes"/>
/// and steady-state zero-allocation tests for hardware-accelerated AEADs and HKDF.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
public class HardwareAesTests
{
    [Fact]
    public void Fips197_AppendixB_And_AppendixC_Vectors_Match()
    {
        if (!HardwareAes.IsSupported)
        {
            return;
        }

        // FIPS 197 Appendix B (AES-128)
        VerifyKat(
            Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c"),
            Convert.FromHexString("3243f6a8885a308d313198a2e0370734"),
            Convert.FromHexString("3925841d02dc09fbdc118597196a0b32"));

        // FIPS 197 Appendix C.1 (AES-128)
        VerifyKat(
            Convert.FromHexString("000102030405060708090a0b0c0d0e0f"),
            Convert.FromHexString("00112233445566778899aabbccddeeff"),
            Convert.FromHexString("69c4e0d86a7b0430d8cdb78070b4c55a"));

        // FIPS 197 Appendix C.2 (AES-192)
        VerifyKat(
            Convert.FromHexString("000102030405060708090a0b0c0d0e0f1011121314151617"),
            Convert.FromHexString("00112233445566778899aabbccddeeff"),
            Convert.FromHexString("dda97ca4864cdfe06eaf70a0ec0d7191"));

        // FIPS 197 Appendix C.3 (AES-256)
        VerifyKat(
            Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            Convert.FromHexString("00112233445566778899aabbccddeeff"),
            Convert.FromHexString("8ea2b7ca516745bfeafc49904b496089"));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void SingleAndFourBlock_EncryptDecrypt_MatchBclAes(int keySize)
    {
        if (!HardwareAes.IsSupported)
        {
            return;
        }

        var rng = new Random(197 + keySize);
        var key = new byte[keySize];
        var plain = new byte[64];
        var cipherHw = new byte[64];
        var roundTrip = new byte[64];
        rng.NextBytes(key);
        rng.NextBytes(plain);

        using var bcl = Aes.Create();
        bcl.Key = key;
        bcl.Mode = CipherMode.CBC;
        bcl.Padding = PaddingMode.None;
        using var enc = bcl.CreateEncryptor(key, new byte[16]);

        var expected = new byte[64];
        var blockScratch = new byte[32];
        for (var i = 0; i < 4; i++)
        {
            SingleBlockCipher.EncryptSingleBlock16(enc, plain.AsSpan(i * 16, 16), expected.AsSpan(i * 16, 16), blockScratch);
        }

        using var hw = new HardwareAes(key, prepareDecrypt: true);

        // Single-block check
        for (var i = 0; i < 4; i++)
        {
            hw.EncryptBlock(plain.AsSpan(i * 16, 16), cipherHw.AsSpan(i * 16, 16));
            hw.DecryptBlock(cipherHw.AsSpan(i * 16, 16), roundTrip.AsSpan(i * 16, 16));
        }
        Assert.Equal(expected, cipherHw);
        Assert.Equal(plain, roundTrip);

        // 4-block interleaved check
        var b0 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(plain.AsSpan(0, 16)));
        var b1 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(plain.AsSpan(16, 16)));
        var b2 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(plain.AsSpan(32, 16)));
        var b3 = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(plain.AsSpan(48, 16)));
        hw.EncryptBlocks4(ref b0, ref b1, ref b2, ref b3);

        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(cipherHw.AsSpan(0, 16)), b0);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(cipherHw.AsSpan(16, 16)), b1);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(cipherHw.AsSpan(32, 16)), b2);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(cipherHw.AsSpan(48, 16)), b3);
        Assert.Equal(expected, cipherHw);

        hw.DecryptBlocks4(ref b0, ref b1, ref b2, ref b3);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(roundTrip.AsSpan(0, 16)), b0);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(roundTrip.AsSpan(16, 16)), b1);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(roundTrip.AsSpan(32, 16)), b2);
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(roundTrip.AsSpan(48, 16)), b3);
        Assert.Equal(plain, roundTrip);
    }

    [Fact]
    public void SteadyState_HardwareAeadsAndHkdf_AllocateZeroBytes()
    {
        if (!HardwareAes.IsSupported)
        {
            return;
        }

        var rng = new Random(2028);
        var key32 = new byte[32];
        var key64 = new byte[64];
        var nonce12 = new byte[12];
        var nonce16 = new byte[16];
        var aad = new byte[16];
        var salt = new byte[16];
        var info = new byte[16];
        var pt = new byte[1024];
        var ct = new byte[1024];
        var dec = new byte[1024];
        var tag16 = new byte[16];
        var okm32 = new byte[32];
        rng.NextBytes(key32);
        rng.NextBytes(key64);
        rng.NextBytes(nonce12);
        rng.NextBytes(nonce16);
        rng.NextBytes(aad);
        rng.NextBytes(salt);
        rng.NextBytes(info);
        rng.NextBytes(pt);

        using var hkdf = HkdfBuilder.Create()
            .WithInputKeyMaterial(pt)
            .WithSalt(salt)
            .WithInfo(info)
            .WithOutputLength(32)
            .WithHashAlgorithm(HashAlgorithmName.SHA256);

        // Warm up
        for (var i = 0; i < 8; i++)
        {
            Assert.True(Crypto.TryEncryptAesGcmSiv(ct, tag16, pt, key32, nonce12, aad));
            Assert.True(Crypto.TryDecryptAesGcmSiv(dec, ct, tag16, key32, nonce12, aad));
            Assert.True(Crypto.TryEncryptAesOcb(ct, tag16, pt, key32, nonce12, aad));
            Assert.True(Crypto.TryDecryptAesOcb(dec, ct, tag16, key32, nonce12, aad));
            Assert.True(Crypto.TryEncryptAesEax(ct, tag16, pt, key32, nonce16, aad));
            Assert.True(Crypto.TryDecryptAesEax(dec, ct, tag16, key32, nonce16, aad));
            Assert.True(Crypto.TryEncryptAesCcm(ct, tag16, pt, key32, nonce12, aad));
            Assert.True(Crypto.TryDecryptAesCcm(dec, ct, tag16, key32, nonce12, aad));
            Assert.True(Crypto.TryEncryptAesSiv(ct, tag16, pt, key64, nonce16, aad));
            Assert.True(Crypto.TryDecryptAesSiv(dec, ct, tag16, key64, nonce16, aad));
            Assert.True(hkdf.TryDeriveKey(okm32, out _));
        }

        AssertZeroAlloc("AesGcmSiv", () =>
        {
            _ = Crypto.TryEncryptAesGcmSiv(ct, tag16, pt, key32, nonce12, aad);
            _ = Crypto.TryDecryptAesGcmSiv(dec, ct, tag16, key32, nonce12, aad);
        });
        AssertZeroAlloc("AesOcb", () =>
        {
            _ = Crypto.TryEncryptAesOcb(ct, tag16, pt, key32, nonce12, aad);
            _ = Crypto.TryDecryptAesOcb(dec, ct, tag16, key32, nonce12, aad);
        });
        AssertZeroAlloc("AesEax", () =>
        {
            _ = Crypto.TryEncryptAesEax(ct, tag16, pt, key32, nonce16, aad);
            _ = Crypto.TryDecryptAesEax(dec, ct, tag16, key32, nonce16, aad);
        });
        AssertZeroAlloc("AesCcm", () =>
        {
            _ = Crypto.TryEncryptAesCcm(ct, tag16, pt, key32, nonce12, aad);
            _ = Crypto.TryDecryptAesCcm(dec, ct, tag16, key32, nonce12, aad);
        });
        AssertZeroAlloc("AesSiv", () =>
        {
            _ = Crypto.TryEncryptAesSiv(ct, tag16, pt, key64, nonce16, aad);
            _ = Crypto.TryDecryptAesSiv(dec, ct, tag16, key64, nonce16, aad);
        });
        AssertZeroAlloc("HkdfBuilder.TryDeriveKey", () => _ = hkdf.TryDeriveKey(okm32, out _));
    }

    private static void VerifyKat(byte[] key, byte[] plaintext, byte[] expectedCiphertext)
    {
        using var hw = new HardwareAes(key, prepareDecrypt: true);
        var actualCiphertext = new byte[16];
        var actualPlaintext = new byte[16];
        hw.EncryptBlock(plaintext, actualCiphertext);
        hw.DecryptBlock(actualCiphertext, actualPlaintext);
        Assert.Equal(expectedCiphertext, actualCiphertext);
        Assert.Equal(plaintext, actualPlaintext);
    }

    private static void AssertZeroAlloc(string name, Action action)
    {
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 32; i++)
        {
            action();
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated == 0L, $"{name} allocated {allocated} bytes across 32 iterations.");
    }
}
#endif
