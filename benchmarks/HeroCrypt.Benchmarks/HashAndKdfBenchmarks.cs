using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HeroCrypt.Primitives.Hkdf;

namespace HeroCrypt.Benchmarks;

/// <summary>
/// Benchmarks for HeroCrypt hashing, HMAC, and HKDF operations.
/// </summary>
[MemoryDiagnoser]
public class HashAndKdfBenchmarks
{
    private readonly byte[] key = new byte[32];
    private readonly byte[] salt = new byte[32];
    private readonly byte[] info = new byte[16];
    private readonly byte[] digest32 = new byte[32];
    private readonly byte[] digest64 = new byte[64];

    private byte[] payload = [];
    private HkdfBuilder hkdfBuilder = null!;

    [Params(64, 1024)]
    public int PayloadSize { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        var rng = new Random(42);
        rng.NextBytes(key);
        rng.NextBytes(salt);
        rng.NextBytes(info);

        payload = new byte[PayloadSize];
        rng.NextBytes(payload);

        hkdfBuilder = HkdfBuilder.Create()
            .WithInputKeyMaterial(payload)
            .WithSalt(salt)
            .WithInfo(info)
            .WithOutputLength(32)
            .WithHashAlgorithm(HashAlgorithmName.SHA256);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        hkdfBuilder.Dispose();
    }

    [Benchmark]
    public int Sha256()
    {
        _ = Crypto.TryHashSha256(payload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Blake2b()
    {
        _ = Crypto.TryHashBlake2b(payload, digest64, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Blake3()
    {
        _ = Crypto.TryHashBlake3(payload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Sha3_256()
    {
        _ = Crypto.TryHashSha3_256(payload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int HmacSha256()
    {
        _ = Crypto.TryComputeHmacSha256(key, payload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int HkdfSha256()
    {
        _ = hkdfBuilder.TryDeriveKey(digest32, out var bytesWritten);
        return bytesWritten;
    }
}
