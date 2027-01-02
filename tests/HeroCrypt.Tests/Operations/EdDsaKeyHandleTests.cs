using HeroCrypt.Operations;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Ed448;
#if NET8_0_OR_GREATER
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.Common;
#endif
using System.Text;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Unit, key-format parity, tamper, concurrency, and zero-allocation tests for
/// <see cref="Ed25519KeyHandle"/>, <see cref="Ed448KeyHandle"/>, and hardware-accelerated
/// <see cref="ManagedAesGcm"/>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
public class EdDsaKeyHandleTests
{
    private static readonly byte[] SampleMessage =
        Encoding.UTF8.GetBytes("HeroCrypt Wave 5 reusable Ed25519/Ed448 key handle message!");

    private static readonly byte[] SampleContext =
        Encoding.UTF8.GetBytes("herocrypt-ed448-ctx");

    [Fact]
    public void Ed25519KeyHandle_AllKeyFormats_MatchStatelessCryptoAndRejectTamper()
    {
        var (seed, pub) = Crypto.GenerateEd25519KeyPair();
        var expanded = Ed25519Core.ExportExpandedPrivateKey(seed);
        var tamperedExpanded = (byte[])expanded.Clone();
        // Flip every byte of the trailing 32-byte public suffix; handle MUST derive solely from seed[0..32].
        for (var i = 32; i < 64; i++)
        {
            tamperedExpanded[i] ^= 0xFF;
        }

        var pkcs8 = Ed25519Core.ExportPkcs8PrivateKey(seed);
        var spki = Ed25519Core.ExportSubjectPublicKeyInfo(pub);
        var expectedSig = Crypto.SignEd25519(seed, SampleMessage);

        using var hSeed = Crypto.ImportEd25519PrivateKeyHandle(seed);
        using var hExpanded = Crypto.ImportEd25519PrivateKeyHandle(tamperedExpanded);
        using var hPkcs8 = Crypto.ImportEd25519PrivateKeyHandle(pkcs8);
        using var hPubRaw = Crypto.ImportEd25519PublicKeyHandle(pub);
        using var hPubSpki = Crypto.ImportEd25519PublicKeyHandle(spki);

        Assert.True(hSeed.HasPrivateKey);
        Assert.False(hPubRaw.HasPrivateKey);
        Assert.Equal(64, hSeed.SignatureSizeInBytes);
        Assert.Equal(32, hSeed.PublicKeySizeInBytes);

        Assert.Equal(pub, hSeed.ExportPublicKey());
        Assert.Equal(pub, hExpanded.ExportPublicKey());
        Assert.Equal(pub, hPkcs8.ExportPublicKey());

        var sigSeed = hSeed.Sign(SampleMessage);
        Assert.Equal(expectedSig, sigSeed);
        Assert.Equal(expectedSig, hExpanded.Sign(SampleMessage));
        Assert.Equal(expectedSig, hPkcs8.Sign(SampleMessage));

        Assert.True(hSeed.Verify(SampleMessage, expectedSig));
        Assert.True(hPubRaw.Verify(SampleMessage, expectedSig));
        Assert.True(hPubSpki.Verify(SampleMessage, expectedSig));
        Assert.True(Crypto.VerifyEd25519(pub, SampleMessage, sigSeed));

        // Wrong output buffer size
        Assert.False(hSeed.TrySign(SampleMessage, new byte[63], out var written));
        Assert.Equal(0, written);

        // Public-key-only handle rejects signing
        Assert.Throws<InvalidOperationException>(() => hPubRaw.Sign(SampleMessage));

        // Tampered signature / message / wrong length rejected
        var badSig = (byte[])expectedSig.Clone();
        badSig[0] ^= 0x01;
        Assert.False(hPubRaw.Verify(SampleMessage, badSig));
        Assert.False(hPubRaw.Verify(Encoding.UTF8.GetBytes("tampered"), expectedSig));
        Assert.False(hPubRaw.Verify(SampleMessage, expectedSig.AsSpan(0, 63)));

        // ExportPublicKey buffer check
        var exported = new byte[32];
        hPubSpki.ExportPublicKey(exported);
        Assert.Equal(pub, exported);
        Assert.Throws<ArgumentException>(() => hPubSpki.ExportPublicKey(new byte[31]));
    }

    [Fact]
    public void Ed448KeyHandle_AllKeyFormatsAndContext_MatchStatelessCryptoAndRejectTamper()
    {
        var (seed, pub) = Crypto.GenerateEd448KeyPair();
        var expanded = Ed448Core.ExportExpandedPrivateKey(seed);
        var tamperedExpanded = (byte[])expanded.Clone();
        for (var i = 57; i < 114; i++)
        {
            tamperedExpanded[i] ^= 0xAA;
        }

        var pkcs8 = Ed448Core.ExportPkcs8PrivateKey(seed);
        var spki = Ed448Core.ExportSubjectPublicKeyInfo(pub);
        var expectedSig = Crypto.SignEd448(seed, SampleMessage);
        var expectedCtxSig = Crypto.SignEd448(seed, SampleMessage, SampleContext);

        using var hSeed = Crypto.ImportEd448PrivateKeyHandle(seed);
        using var hExpanded = Crypto.ImportEd448PrivateKeyHandle(tamperedExpanded);
        using var hPkcs8 = Crypto.ImportEd448PrivateKeyHandle(pkcs8);
        using var hPubRaw = Crypto.ImportEd448PublicKeyHandle(pub);
        using var hPubSpki = Crypto.ImportEd448PublicKeyHandle(spki);

        Assert.True(hSeed.HasPrivateKey);
        Assert.False(hPubRaw.HasPrivateKey);
        Assert.Equal(114, hSeed.SignatureSizeInBytes);
        Assert.Equal(57, hSeed.PublicKeySizeInBytes);

        Assert.Equal(pub, hSeed.ExportPublicKey());
        Assert.Equal(pub, hExpanded.ExportPublicKey());
        Assert.Equal(pub, hPkcs8.ExportPublicKey());

        Assert.Equal(expectedSig, hSeed.Sign(SampleMessage));
        Assert.Equal(expectedSig, hExpanded.Sign(SampleMessage));
        Assert.Equal(expectedSig, hPkcs8.Sign(SampleMessage));
        Assert.Equal(expectedCtxSig, hSeed.Sign(SampleMessage, SampleContext));

        Assert.True(hSeed.Verify(SampleMessage, expectedSig));
        Assert.True(hPubRaw.Verify(SampleMessage, expectedSig));
        Assert.True(hPubSpki.Verify(SampleMessage, expectedSig));
        Assert.True(hPubSpki.Verify(SampleMessage, expectedCtxSig, SampleContext));
        Assert.False(hPubSpki.Verify(SampleMessage, expectedCtxSig));
        Assert.False(hPubSpki.Verify(SampleMessage, expectedSig, SampleContext));

        Assert.False(hSeed.TrySign(SampleMessage, new byte[113], out var written));
        Assert.Equal(0, written);
        Assert.Throws<InvalidOperationException>(() => hPubRaw.Sign(SampleMessage));
        Assert.Throws<ArgumentException>(() => hSeed.Sign(SampleMessage, new byte[256]));
        Assert.Throws<ArgumentException>(() => hPubRaw.Verify(SampleMessage, expectedSig, new byte[256]));

        var badSig = (byte[])expectedSig.Clone();
        badSig[0] ^= 0x01;
        Assert.False(hPubRaw.Verify(SampleMessage, badSig));
        Assert.False(hPubRaw.Verify(SampleMessage, expectedSig.AsSpan(0, 113)));

        var exported = new byte[57];
        hPubSpki.ExportPublicKey(exported);
        Assert.Equal(pub, exported);
        Assert.Throws<ArgumentException>(() => hPubSpki.ExportPublicKey(new byte[56]));
    }

    [Fact]
    public void Handles_RejectInvalidPublicKeys_AndDisposeIsIdempotent()
    {
        // Invalid Ed25519 non-canonical key (y = p = 2^255 - 19)
        var nonCanonical25519 = new byte[32];
        nonCanonical25519[0] = 0xED;
        nonCanonical25519.AsSpan(1, 30).Fill(0xFF);
        nonCanonical25519[31] = 0x7F;
        Assert.Throws<KeyFormatException>(() => Crypto.ImportEd25519PublicKeyHandle(nonCanonical25519));

        // Invalid Ed448 non-canonical key (all 0xFF except top byte)
        var nonCanonical448 = new byte[57];
        nonCanonical448.AsSpan(0, 56).Fill(0xFF);
        Assert.Throws<KeyFormatException>(() => Crypto.ImportEd448PublicKeyHandle(nonCanonical448));

        var (seed25519, _) = Crypto.GenerateEd25519KeyPair();
        var h25519 = Crypto.ImportEd25519PrivateKeyHandle(seed25519);
        h25519.Dispose();
        h25519.Dispose();
        Assert.Throws<ObjectDisposedException>(() => h25519.Sign(SampleMessage));
        Assert.Throws<ObjectDisposedException>(() => h25519.Verify(SampleMessage, new byte[64]));
        Assert.Throws<ObjectDisposedException>(h25519.ExportPublicKey);

        var (seed448, _) = Crypto.GenerateEd448KeyPair();
        var h448 = Crypto.ImportEd448PrivateKeyHandle(seed448);
        h448.Dispose();
        h448.Dispose();
        Assert.Throws<ObjectDisposedException>(() => h448.Sign(SampleMessage));
        Assert.Throws<ObjectDisposedException>(() => h448.Verify(SampleMessage, new byte[114]));
        Assert.Throws<ObjectDisposedException>(h448.ExportPublicKey);
    }

    [Fact]
    [Trait("Category", TestCategories.THREAD_SAFETY)]
    public async Task ConcurrentSignVerifyAndDispose_NeverCorruptsOrThrowsUnexpectedExceptionAsync()
    {
        var (seed25519, _) = Crypto.GenerateEd25519KeyPair();
        var (seed448, _) = Crypto.GenerateEd448KeyPair();
        var ct = TestContext.Current.CancellationToken;

        for (var round = 0; round < 10; round++)
        {
            var h25519 = Crypto.ImportEd25519PrivateKeyHandle(seed25519);
            var h448 = Crypto.ImportEd448PrivateKeyHandle(seed448);
            using var start = new ManualResetEventSlim(false);
            var tasks = new List<Task>();

            for (var w = 0; w < 4; w++)
            {
                tasks.Add(Task.Run(() =>
                {
                    var sig25519 = new byte[64];
                    var sig448 = new byte[114];
                    start.Wait(ct);

                    for (var i = 0; i < 15; i++)
                    {
                        try
                        {
                            Assert.True(h25519.TrySign(SampleMessage, sig25519, out _));
                            Assert.True(h25519.Verify(SampleMessage, sig25519));
                            Assert.True(h448.TrySign(SampleMessage, sig448, out _, SampleContext));
                            Assert.True(h448.Verify(SampleMessage, sig448, SampleContext));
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
                h25519.Dispose();
                h448.Dispose();
            }, ct));

            start.Set();
            await Task.WhenAll(tasks);
            h25519.Dispose();
            h448.Dispose();
        }
    }

#if NET8_0_OR_GREATER
    [Fact]
    public void SteadyState_EdDsaHandlesAndManagedAesGcm_AllocateZeroBytes()
    {
        var (seed25519, _) = Crypto.GenerateEd25519KeyPair();
        var (seed448, _) = Crypto.GenerateEd448KeyPair();
        using var h25519 = Crypto.ImportEd25519PrivateKeyHandle(seed25519);
        using var h448 = Crypto.ImportEd448PrivateKeyHandle(seed448);

        var sig25519 = new byte[64];
        var sig448 = new byte[114];

        // Warm up
        for (var i = 0; i < 4; i++)
        {
            Assert.True(h25519.TrySign(SampleMessage, sig25519, out _));
            Assert.True(h25519.Verify(SampleMessage, sig25519));
            Assert.True(h448.TrySign(SampleMessage, sig448, out _, SampleContext));
            Assert.True(h448.Verify(SampleMessage, sig448, SampleContext));
        }

        AssertZeroAlloc("Ed25519KeyHandle.TrySign", () => _ = h25519.TrySign(SampleMessage, sig25519, out _));
        AssertZeroAlloc("Ed25519KeyHandle.Verify", () => _ = h25519.Verify(SampleMessage, sig25519));
        AssertZeroAlloc("Ed448KeyHandle.TrySign", () => _ = h448.TrySign(SampleMessage, sig448, out _, SampleContext));
        AssertZeroAlloc("Ed448KeyHandle.Verify", () => _ = h448.Verify(SampleMessage, sig448, SampleContext));

        if (HardwareAes.IsSupported)
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var pt = new byte[1024];
            var ct = new byte[1024];
            var dec = new byte[1024];
            var tag = new byte[12];
            var aad = new byte[16];
            new Random(55).NextBytes(key);
            new Random(56).NextBytes(nonce);
            new Random(57).NextBytes(pt);

            ManagedAesGcm.Encrypt(key, nonce, pt, ct, tag, aad);
            Assert.True(ManagedAesGcm.TryDecrypt(key, nonce, ct, tag, dec, aad));
            Assert.Equal(pt, dec);

            AssertZeroAlloc("ManagedAesGcm.Encrypt", () => ManagedAesGcm.Encrypt(key, nonce, pt, ct, tag, aad));
            AssertZeroAlloc("ManagedAesGcm.TryDecrypt", () => _ = ManagedAesGcm.TryDecrypt(key, nonce, ct, tag, dec, aad));
        }
    }

    private static void AssertZeroAlloc(string name, Action action)
    {
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 16; i++)
        {
            action();
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(allocated == 0L, $"{name} allocated {allocated} bytes across 16 iterations.");
    }
#endif
}
