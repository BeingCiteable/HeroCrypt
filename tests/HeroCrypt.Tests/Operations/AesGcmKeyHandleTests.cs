using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Security;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Unit, policy, allocation, and concurrency stress tests for <see cref="AesGcmKeyHandle"/>
/// and <see cref="Crypto.ImportAesGcmKeyHandle"/>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
public class AesGcmKeyHandleTests
{
    private static readonly byte[] SamplePlaintext =
        Encoding.UTF8.GetBytes("HeroCrypt reusable AES-GCM key handle round-trip payload!");

    private static readonly byte[] SampleAad =
        Encoding.UTF8.GetBytes("herocrypt-aes-gcm-aad");

    [Theory]
    [InlineData(16, 16)]
    [InlineData(24, 16)]
    [InlineData(32, 16)]
    [InlineData(32, 12)]
    [InlineData(32, 13)]
    [InlineData(32, 14)]
    [InlineData(32, 15)]
    public void RoundTrip_AllKeyAndTagSizes_Succeeds(int keySize, int tagSize)
    {
        var key = new byte[keySize];
        var nonce = new byte[12];
        var rng = new Random(100 + keySize + tagSize);
        rng.NextBytes(key);
        rng.NextBytes(nonce);

        using var handle = Crypto.ImportAesGcmKeyHandle(key, tagSize);
        Assert.Equal(keySize * 8, handle.KeySizeInBits);
        Assert.Equal(tagSize, handle.TagSizeInBytes);

        var ct = new byte[SamplePlaintext.Length];
        var tag = new byte[tagSize];
        var pt = new byte[SamplePlaintext.Length];

        Assert.True(handle.TryEncrypt(ct, tag, SamplePlaintext, nonce, SampleAad));
        Assert.True(handle.TryDecrypt(pt, ct, tag, nonce, SampleAad));
        Assert.Equal(SamplePlaintext, pt);

#if !NETSTANDARD
        if (AesGcm.IsSupported)
        {
            using var bcl = new AesGcm(key, 16);
            var bclCt = new byte[SamplePlaintext.Length];
            var bclTag = new byte[16];
            bcl.Encrypt(nonce, SamplePlaintext, bclCt, bclTag, SampleAad);
            Assert.Equal(bclCt, ct);
            Assert.Equal(bclTag.AsSpan(0, tagSize).ToArray(), tag);
        }
#endif
        if (tagSize == 16)
        {
            var oneShotCt = new byte[SamplePlaintext.Length];
            var oneShotTag = new byte[16];
            Assert.True(Crypto.TryEncryptAesGcm(oneShotCt, oneShotTag, SamplePlaintext, key, nonce, SampleAad));
            Assert.Equal(oneShotCt, ct);
            Assert.Equal(oneShotTag, tag);
        }
    }

    [Fact]
    public void RoundTrip_EmptyPlaintext_Succeeds()
    {
        var key = new byte[32];
        var nonce = new byte[12];
        new Random(7).NextBytes(key);
        new Random(8).NextBytes(nonce);

        using var handle = Crypto.ImportAesGcmKeyHandle(key);
        var tag = new byte[16];
        Assert.True(handle.TryEncrypt([], tag, [], nonce, SampleAad));
        Assert.True(handle.TryDecrypt([], [], tag, nonce, SampleAad));
    }

    [Fact]
    public void TryDecrypt_TamperedInputs_ReturnsFalseAndClearsPlaintext()
    {
        var key = new byte[32];
        var nonce = new byte[12];
        new Random(42).NextBytes(key);
        new Random(43).NextBytes(nonce);

        using var handle = AesGcmKeyHandle.ImportKey(key);
        var ct = new byte[SamplePlaintext.Length];
        var tag = new byte[16];
        Assert.True(handle.TryEncrypt(ct, tag, SamplePlaintext, nonce, SampleAad));

        var pt = new byte[SamplePlaintext.Length];

        // Flipped ciphertext
        var badCt = (byte[])ct.Clone();
        badCt[0] ^= 0x01;
        pt.AsSpan().Fill(0xAA);
        Assert.False(handle.TryDecrypt(pt, badCt, tag, nonce, SampleAad));
        Assert.All(pt, b => Assert.Equal(0, b));

        // Flipped tag
        var badTag = (byte[])tag.Clone();
        badTag[^1] ^= 0x80;
        pt.AsSpan().Fill(0xAA);
        Assert.False(handle.TryDecrypt(pt, ct, badTag, nonce, SampleAad));
        Assert.All(pt, b => Assert.Equal(0, b));

        // Flipped AAD
        var badAad = (byte[])SampleAad.Clone();
        badAad[0] ^= 0x02;
        pt.AsSpan().Fill(0xAA);
        Assert.False(handle.TryDecrypt(pt, ct, tag, nonce, badAad));
        Assert.All(pt, b => Assert.Equal(0, b));

        // Flipped nonce
        var badNonce = (byte[])nonce.Clone();
        badNonce[0] ^= 0x04;
        pt.AsSpan().Fill(0xAA);
        Assert.False(handle.TryDecrypt(pt, ct, tag, badNonce, SampleAad));
        Assert.All(pt, b => Assert.Equal(0, b));

        // Wrong tag length
        pt.AsSpan().Fill(0xAA);
        Assert.False(handle.TryDecrypt(pt, ct, tag.AsSpan(0, 15), nonce, SampleAad));
        Assert.All(pt, b => Assert.Equal(0, b));
    }

    [Fact]
    public void BufferTooSmall_AndInvalidArguments_BehaveAsDocumented()
    {
        var key = new byte[32];
        var nonce = new byte[12];
        new Random(99).NextBytes(key);
        new Random(100).NextBytes(nonce);

        Assert.Throws<ArgumentException>(() => AesGcmKeyHandle.ImportKey(new byte[15]));
        Assert.Throws<ArgumentOutOfRangeException>(() => AesGcmKeyHandle.ImportKey(key, tagSizeInBytes: 11));
        Assert.Throws<ArgumentOutOfRangeException>(() => AesGcmKeyHandle.ImportKey(key, tagSizeInBytes: 17));

        var strict = new SecurityPolicyOptions { Level = SecurityLevel.Strict };
        Assert.Throws<SecurityPolicyException>(() => AesGcmKeyHandle.ImportKey(new byte[16], 16, strict));

        using var handle = AesGcmKeyHandle.ImportKey(key);
        var ct = new byte[SamplePlaintext.Length];
        var tag = new byte[16];

        Assert.False(handle.TryEncrypt(new byte[SamplePlaintext.Length - 1], tag, SamplePlaintext, nonce));
        Assert.False(handle.TryEncrypt(ct, new byte[15], SamplePlaintext, nonce));
        Assert.False(handle.TryDecrypt(new byte[SamplePlaintext.Length - 1], ct, tag, nonce));
        Assert.Throws<ArgumentException>(() => handle.TryEncrypt(ct, tag, SamplePlaintext, new byte[11]));
        Assert.Throws<ArgumentException>(() => handle.TryDecrypt(ct, ct, tag, new byte[11]));
    }

    [Fact]
    public void Dispose_IsIdempotentAndRejectsSubsequentCalls()
    {
        var key = new byte[32];
        var nonce = new byte[12];
        new Random(123).NextBytes(key);
        var handle = AesGcmKeyHandle.ImportKey(key);
        handle.Dispose();
        handle.Dispose();

        var buf = new byte[16];
        Assert.Throws<ObjectDisposedException>(() => handle.TryEncrypt(buf, buf, buf, nonce));
        Assert.Throws<ObjectDisposedException>(() => handle.TryDecrypt(buf, buf, buf, nonce));
    }

    [Fact]
    [Trait("Category", TestCategories.THREAD_SAFETY)]
    public async Task ConcurrentEncryptDecryptAndDispose_NeverCorruptsOrThrowsUnexpectedExceptionAsync()
    {
        var key = new byte[32];
        new Random(2027).NextBytes(key);
        var ct = TestContext.Current.CancellationToken;

        for (var round = 0; round < 30; round++)
        {
            var handle = AesGcmKeyHandle.ImportKey(key);
            using var start = new ManualResetEventSlim(false);
            var tasks = new List<Task>();

            for (var w = 0; w < 4; w++)
            {
                var workerId = w;
                tasks.Add(Task.Run(() =>
                {
                    var nonce = new byte[12];
                    nonce[0] = (byte)workerId;
                    var enc = new byte[SamplePlaintext.Length];
                    var tag = new byte[16];
                    var dec = new byte[SamplePlaintext.Length];
                    start.Wait(ct);

                    for (var i = 0; i < 60; i++)
                    {
                        nonce[1] = (byte)i;
                        try
                        {
                            Assert.True(handle.TryEncrypt(enc, tag, SamplePlaintext, nonce, SampleAad));
                            Assert.True(handle.TryDecrypt(dec, enc, tag, nonce, SampleAad));
                            Assert.Equal(SamplePlaintext, dec);
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }
                    }
                }, ct));
            }

            tasks.Add(Task.Run(() =>
            {
                start.Wait(ct);
                Thread.SpinWait(50);
                handle.Dispose();
            }, ct));

            start.Set();
            await Task.WhenAll(tasks);
            handle.Dispose();
        }
    }

#if NET8_0_OR_GREATER
    [Fact]
    [Trait("Category", TestCategories.UNIT)]
    public void SteadyState_TryEncryptAndTryDecrypt_AllocateZeroBytes()
    {
        var key = new byte[32];
        var nonce = new byte[12];
        var plaintext = new byte[1024];
        var ciphertext = new byte[1024];
        var decrypted = new byte[1024];
        var tag = new byte[16];
        var aad = new byte[16];
        new Random(77).NextBytes(key);
        new Random(78).NextBytes(nonce);
        new Random(79).NextBytes(plaintext);

        using var handle = Crypto.ImportAesGcmKeyHandle(key);

        // Warm up
        for (var i = 0; i < 16; i++)
        {
            Assert.True(handle.TryEncrypt(ciphertext, tag, plaintext, nonce, aad));
            Assert.True(handle.TryDecrypt(decrypted, ciphertext, tag, nonce, aad));
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 64; i++)
        {
            _ = handle.TryEncrypt(ciphertext, tag, plaintext, nonce, aad);
            _ = handle.TryDecrypt(decrypted, ciphertext, tag, nonce, aad);
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(0L, allocated);
    }
#endif
}
