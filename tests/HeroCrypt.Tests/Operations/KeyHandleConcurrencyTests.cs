using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Unit and concurrency stress tests for <see cref="HandleRefCount"/> and reference-counted
/// disposal protection across <see cref="EcdsaKeyHandle"/>, <see cref="RsaKeyHandle"/>,
/// <see cref="MLDsaKeyHandle"/>, and <see cref="MLDsaBinaryKeyPair"/>.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.THREAD_SAFETY)]
public class KeyHandleConcurrencyTests
{
    private static readonly byte[] SamplePayload =
        Encoding.UTF8.GetBytes("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiaXNzIjoiSGVyb0NyeXB0In0");

    private static readonly byte[] SampleContext =
        Encoding.UTF8.GetBytes("herocrypt-concurrency-test");

    [Fact]
    public void HandleRefCount_ImmediateRequestDispose_IsIdempotentAndBlocksFutureAddRef()
    {
        var refCount = HandleRefCount.Create();

        Assert.False(refCount.IsDisposed);
        Assert.True(refCount.RequestDispose());
        Assert.True(refCount.IsDisposed);

        // Subsequent dispose and add-ref calls must be no-ops / rejected
        Assert.False(refCount.RequestDispose());
        Assert.False(refCount.TryAddRef());
    }

    [Fact]
    public void HandleRefCount_DeferredDispose_ReleasesWhenLastInFlightReferenceCompletes()
    {
        var refCount = HandleRefCount.Create();

        Assert.True(refCount.TryAddRef());
        Assert.True(refCount.TryAddRef());

        // Dispose while 2 active operations hold references -> deferred
        Assert.False(refCount.RequestDispose());
        Assert.True(refCount.IsDisposed);
        Assert.False(refCount.TryAddRef());
        Assert.False(refCount.RequestDispose());

        // First release still has 1 active operation remaining
        Assert.False(refCount.Release());

        // Final release triggers resource cleanup
        Assert.True(refCount.Release());
        Assert.False(refCount.TryAddRef());
        Assert.False(refCount.RequestDispose());
    }

    [Fact]
    public async Task HandleRefCount_ConcurrentAddRefReleaseAndDispose_ReleasesStrictlyOnceAsync()
    {
        const int rounds = 50;
        const int workerCount = 4;
        const int disposerCount = 2;
        var ct = TestContext.Current.CancellationToken;

        for (var round = 0; round < rounds; round++)
        {
            var box = new RefCountBox();
            var releaseCount = 0;
            var entered = 0;
            using var start = new ManualResetEventSlim(false);
            var tasks = new Task[workerCount + disposerCount];

            for (var w = 0; w < workerCount; w++)
            {
                tasks[w] = Task.Run(() =>
                {
                    start.Wait(ct);
                    for (var i = 0; i < 500; i++)
                    {
                        if (!box.RefCount.TryAddRef())
                        {
                            break;
                        }

                        try
                        {
                            Interlocked.Increment(ref entered);
                            Thread.SpinWait(10);
                        }
                        finally
                        {
                            if (box.RefCount.Release())
                            {
                                Interlocked.Increment(ref releaseCount);
                            }
                        }
                    }
                }, ct);
            }

            for (var d = 0; d < disposerCount; d++)
            {
                var disposerIndex = d;
                tasks[workerCount + d] = Task.Run(() =>
                {
                    start.Wait(ct);
                    var spin = new SpinWait();
                    while (Volatile.Read(ref entered) < 1 && spin.Count < 1000)
                    {
                        spin.SpinOnce();
                    }

                    Thread.SpinWait(disposerIndex * 5);
                    if (box.RefCount.RequestDispose())
                    {
                        Interlocked.Increment(ref releaseCount);
                    }
                }, ct);
            }

            start.Set();
            await Task.WhenAll(tasks);

            Assert.Equal(1, Volatile.Read(ref releaseCount));
            Assert.True(box.RefCount.IsDisposed);
            Assert.False(box.RefCount.TryAddRef());
            Assert.False(box.RefCount.RequestDispose());
        }
    }

    [Fact]
    public async Task EcdsaKeyHandle_ConcurrentOperationsAndDispose_IsSafeAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pkcs8, spki) = CryptoKeyGenerator.GenerateEcdsaKeyPair(256);
        using var verifier = EcdsaKeyHandle.ImportPublicKey(spki, 256);
        byte[] validSignature;
        using (var initHandle = EcdsaKeyHandle.ImportPrivateKey(pkcs8, 256))
        {
            validSignature = initHandle.Sign(SamplePayload);
            Assert.True(verifier.Verify(SamplePayload, validSignature));
        }

        const int rounds = 12;
        const int workerCount = 4;
        const int disposerCount = 2;

        for (var round = 0; round < rounds; round++)
        {
            using var handle = EcdsaKeyHandle.ImportPrivateKey(pkcs8, 256);
            var failures = new ConcurrentBag<string>();
            var startedOps = 0;
            using var start = new ManualResetEventSlim(false);
            var tasks = new Task[workerCount + disposerCount];

            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                tasks[w] = Task.Run(() =>
                {
                    var buffer = new byte[handle.SignatureSizeInBytes];
                    start.Wait(ct);

                    for (var i = 0; i < 200; i++)
                    {
                        try
                        {
                            Interlocked.Increment(ref startedOps);
                            switch ((workerId + i) % 3)
                            {
                                case 0:
                                    var sig = handle.Sign(SamplePayload);
                                    if (!verifier.Verify(SamplePayload, sig))
                                    {
                                        failures.Add("EcdsaKeyHandle.Sign produced an invalid signature.");
                                    }

                                    break;
                                case 1:
                                    if (!handle.TrySign(SamplePayload, buffer, out var written) ||
                                        written != handle.SignatureSizeInBytes ||
                                        !verifier.Verify(SamplePayload, buffer.AsSpan(0, written)))
                                    {
                                        failures.Add("EcdsaKeyHandle.TrySign produced an invalid signature.");
                                    }

                                    break;
                                default:
                                    if (!handle.Verify(SamplePayload, validSignature))
                                    {
                                        failures.Add("EcdsaKeyHandle.Verify returned false for a valid signature.");
                                    }

                                    break;
                            }
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }
                        catch (Exception ex)
                        {
                            failures.Add($"Unexpected {ex.GetType().Name}: {ex.Message}");
                            break;
                        }
                    }
                }, ct);
            }

            for (var d = 0; d < disposerCount; d++)
            {
                tasks[workerCount + d] = Task.Run(() =>
                {
                    start.Wait(ct);
                    WaitForStartedOps(ref startedOps);
                    try
                    {
                        handle.Dispose();
                    }
                    catch (Exception ex)
                    {
                        failures.Add($"Dispose threw {ex.GetType().Name}: {ex.Message}");
                    }
                }, ct);
            }

            start.Set();
            await Task.WhenAll(tasks);

            Assert.Empty(failures);
            Assert.Throws<ObjectDisposedException>(() => handle.Sign(SamplePayload));
            Assert.Throws<ObjectDisposedException>(() => handle.TrySign(SamplePayload, new byte[handle.SignatureSizeInBytes], out _));
            Assert.Throws<ObjectDisposedException>(() => handle.Verify(SamplePayload, validSignature));
        }
    }

    [Fact]
    public async Task RsaKeyHandle_ConcurrentOperationsAndDispose_IsSafeAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var (pkcs8, spki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
        using var verifier = RsaKeyHandle.ImportPublicKey(spki);
        byte[] validSignature;
        using (var initHandle = RsaKeyHandle.ImportPrivateKey(pkcs8))
        {
            validSignature = initHandle.Sign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            Assert.True(verifier.Verify(SamplePayload, validSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        const int rounds = 8;
        const int workerCount = 4;
        const int disposerCount = 2;

        for (var round = 0; round < rounds; round++)
        {
            using var handle = RsaKeyHandle.ImportPrivateKey(pkcs8);
            var failures = new ConcurrentBag<string>();
            var startedOps = 0;
            using var start = new ManualResetEventSlim(false);
            var tasks = new Task[workerCount + disposerCount];

            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                tasks[w] = Task.Run(() =>
                {
                    var buffer = new byte[handle.SignatureSizeInBytes];
                    start.Wait(ct);

                    for (var i = 0; i < 100; i++)
                    {
                        try
                        {
                            Interlocked.Increment(ref startedOps);
                            switch ((workerId + i) % 3)
                            {
                                case 0:
                                    var sig = handle.Sign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                                    if (!verifier.Verify(SamplePayload, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                                    {
                                        failures.Add("RsaKeyHandle.Sign produced an invalid signature.");
                                    }

                                    break;
                                case 1:
                                    if (!handle.TrySign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, buffer, out var written) ||
                                        written != handle.SignatureSizeInBytes ||
                                        !verifier.Verify(SamplePayload, buffer.AsSpan(0, written), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                                    {
                                        failures.Add("RsaKeyHandle.TrySign produced an invalid signature.");
                                    }

                                    break;
                                default:
                                    if (!handle.Verify(SamplePayload, validSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                                    {
                                        failures.Add("RsaKeyHandle.Verify returned false for a valid signature.");
                                    }

                                    break;
                            }
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }
                        catch (Exception ex)
                        {
                            failures.Add($"Unexpected {ex.GetType().Name}: {ex.Message}");
                            break;
                        }
                    }
                }, ct);
            }

            for (var d = 0; d < disposerCount; d++)
            {
                tasks[workerCount + d] = Task.Run(() =>
                {
                    start.Wait(ct);
                    WaitForStartedOps(ref startedOps);
                    try
                    {
                        handle.Dispose();
                    }
                    catch (Exception ex)
                    {
                        failures.Add($"Dispose threw {ex.GetType().Name}: {ex.Message}");
                    }
                }, ct);
            }

            start.Set();
            await Task.WhenAll(tasks);

            Assert.Empty(failures);
            Assert.Throws<ObjectDisposedException>(() => handle.Sign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            Assert.Throws<ObjectDisposedException>(() => handle.TrySign(SamplePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, new byte[handle.SignatureSizeInBytes], out _));
            Assert.Throws<ObjectDisposedException>(() => handle.Verify(SamplePayload, validSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
    }

    [Fact]
    public async Task MLDsaKeyHandle_ConcurrentOperationsAndDispose_IsSafeAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        byte[] pkcs8;
        byte[] spki;
        using (var keyPair = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa65))
        {
            pkcs8 = (byte[])keyPair.Pkcs8PrivateKey.Clone();
            spki = (byte[])keyPair.SubjectPublicKeyInfo.Clone();
        }

        using var verifier = MLDsaKeyHandle.ImportPublicKey(spki, MLDsaSecurityLevel.MLDsa65);
        byte[] validSignature;
        using (var initHandle = MLDsaKeyHandle.ImportPrivateKey(pkcs8, MLDsaSecurityLevel.MLDsa65))
        {
            validSignature = initHandle.Sign(SamplePayload, SampleContext);
            Assert.True(verifier.Verify(SamplePayload, validSignature, SampleContext));
        }

        const int rounds = 10;
        const int workerCount = 4;
        const int disposerCount = 2;

        for (var round = 0; round < rounds; round++)
        {
            using var handle = MLDsaKeyHandle.ImportPrivateKey(pkcs8, MLDsaSecurityLevel.MLDsa65);
            var failures = new ConcurrentBag<string>();
            var startedOps = 0;
            using var start = new ManualResetEventSlim(false);
            var tasks = new Task[workerCount + disposerCount];

            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                tasks[w] = Task.Run(() =>
                {
                    var buffer = new byte[handle.SignatureSizeInBytes];
                    start.Wait(ct);

                    for (var i = 0; i < 100; i++)
                    {
                        try
                        {
                            Interlocked.Increment(ref startedOps);
                            switch ((workerId + i) % 3)
                            {
                                case 0:
                                    var sig = handle.Sign(SamplePayload, SampleContext);
                                    if (!verifier.Verify(SamplePayload, sig, SampleContext))
                                    {
                                        failures.Add("MLDsaKeyHandle.Sign produced an invalid signature.");
                                    }

                                    break;
                                case 1:
                                    if (!handle.TrySign(SamplePayload, buffer, out var written, SampleContext) ||
                                        written != handle.SignatureSizeInBytes ||
                                        !verifier.Verify(SamplePayload, buffer.AsSpan(0, written), SampleContext))
                                    {
                                        failures.Add("MLDsaKeyHandle.TrySign produced an invalid signature.");
                                    }

                                    break;
                                default:
                                    if (!handle.Verify(SamplePayload, validSignature, SampleContext))
                                    {
                                        failures.Add("MLDsaKeyHandle.Verify returned false for a valid signature.");
                                    }

                                    break;
                            }
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }
                        catch (Exception ex)
                        {
                            failures.Add($"Unexpected {ex.GetType().Name}: {ex.Message}");
                            break;
                        }
                    }
                }, ct);
            }

            for (var d = 0; d < disposerCount; d++)
            {
                tasks[workerCount + d] = Task.Run(() =>
                {
                    start.Wait(ct);
                    WaitForStartedOps(ref startedOps);
                    try
                    {
                        handle.Dispose();
                    }
                    catch (Exception ex)
                    {
                        failures.Add($"Dispose threw {ex.GetType().Name}: {ex.Message}");
                    }
                }, ct);
            }

            start.Set();
            await Task.WhenAll(tasks);

            Assert.Empty(failures);
            Assert.Throws<ObjectDisposedException>(() => handle.Sign(SamplePayload, SampleContext));
            Assert.Throws<ObjectDisposedException>(() => handle.TrySign(SamplePayload, new byte[handle.SignatureSizeInBytes], out _, SampleContext));
            Assert.Throws<ObjectDisposedException>(() => handle.Verify(SamplePayload, validSignature, SampleContext));
        }
    }

    [Fact]
    public async Task MLDsaBinaryKeyPair_ConcurrentOperationsAndDispose_IsSafeAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        const int rounds = 10;
        const int workerCount = 4;
        const int disposerCount = 2;

        for (var round = 0; round < rounds; round++)
        {
            using var keyPair = MLDsaOperations.GenerateKeyPair(MLDsaSecurityLevel.MLDsa65);
            using var verifier = MLDsaKeyHandle.ImportPublicKey(keyPair.SubjectPublicKeyInfo, MLDsaSecurityLevel.MLDsa65);
            var validSignature = keyPair.Sign(SamplePayload, SampleContext);
            Assert.True(verifier.Verify(SamplePayload, validSignature, SampleContext));

            var expectedPkcs8Length = keyPair.Pkcs8PrivateKey.Length;
            var expectedSeedLength = keyPair.PrivateSeed.Length;
            var failures = new ConcurrentBag<string>();
            var startedOps = 0;
            using var start = new ManualResetEventSlim(false);
            var tasks = new Task[workerCount + disposerCount];

            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                tasks[w] = Task.Run(() =>
                {
                    var buffer = new byte[keyPair.SignatureSizeInBytes];
                    start.Wait(ct);

                    for (var i = 0; i < 100; i++)
                    {
                        try
                        {
                            Interlocked.Increment(ref startedOps);
                            switch ((workerId + i) % 5)
                            {
                                case 0:
                                    var sig = keyPair.Sign(SamplePayload, SampleContext);
                                    if (!verifier.Verify(SamplePayload, sig, SampleContext))
                                    {
                                        failures.Add("MLDsaBinaryKeyPair.Sign produced an invalid signature.");
                                    }

                                    break;
                                case 1:
                                    if (!keyPair.TrySign(SamplePayload, buffer, out var written, SampleContext) ||
                                        written != keyPair.SignatureSizeInBytes ||
                                        !verifier.Verify(SamplePayload, buffer.AsSpan(0, written), SampleContext))
                                    {
                                        failures.Add("MLDsaBinaryKeyPair.TrySign produced an invalid signature.");
                                    }

                                    break;
                                case 2:
                                    if (!keyPair.Verify(SamplePayload, validSignature, SampleContext))
                                    {
                                        failures.Add("MLDsaBinaryKeyPair.Verify returned false for a valid signature.");
                                    }

                                    break;
                                case 3:
                                    var pkcs8Bytes = keyPair.Pkcs8PrivateKey;
                                    if (pkcs8Bytes is null || pkcs8Bytes.Length != expectedPkcs8Length)
                                    {
                                        failures.Add("MLDsaBinaryKeyPair.Pkcs8PrivateKey returned null or unexpected length.");
                                    }

                                    break;
                                default:
                                    var seedBytes = keyPair.PrivateSeed;
                                    if (seedBytes is null || seedBytes.Length != expectedSeedLength)
                                    {
                                        failures.Add("MLDsaBinaryKeyPair.PrivateSeed returned null or unexpected length.");
                                    }

                                    break;
                            }
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }
                        catch (Exception ex)
                        {
                            failures.Add($"Unexpected {ex.GetType().Name}: {ex.Message}");
                            break;
                        }
                    }
                }, ct);
            }

            for (var d = 0; d < disposerCount; d++)
            {
                tasks[workerCount + d] = Task.Run(() =>
                {
                    start.Wait(ct);
                    WaitForStartedOps(ref startedOps);
                    try
                    {
                        keyPair.Dispose();
                    }
                    catch (Exception ex)
                    {
                        failures.Add($"Dispose threw {ex.GetType().Name}: {ex.Message}");
                    }
                }, ct);
            }

            start.Set();
            await Task.WhenAll(tasks);

            Assert.Empty(failures);
            Assert.Throws<ObjectDisposedException>(() => keyPair.Sign(SamplePayload, SampleContext));
            Assert.Throws<ObjectDisposedException>(() => keyPair.TrySign(SamplePayload, new byte[keyPair.SignatureSizeInBytes], out _, SampleContext));
            Assert.Throws<ObjectDisposedException>(() => keyPair.Verify(SamplePayload, validSignature, SampleContext));
            Assert.Throws<ObjectDisposedException>(() => _ = keyPair.Pkcs8PrivateKey);
            Assert.Throws<ObjectDisposedException>(() => _ = keyPair.PrivateSeed);
        }
    }

    private static void WaitForStartedOps(ref int startedOps)
    {
        var spin = new SpinWait();
        while (Volatile.Read(ref startedOps) < 1 && spin.Count < 2000)
        {
            spin.SpinOnce();
        }
    }

    private sealed class RefCountBox
    {
        public HandleRefCount RefCount = HandleRefCount.Create();
    }
}
