using BenchmarkDotNet.Attributes;
using HeroCrypt.Primitives.Argon2;
using HeroCrypt.Primitives.Scrypt;

namespace HeroCrypt.Benchmarks;

/// <summary>
/// Benchmarks for memory-hard password KDFs (Argon2id and scrypt).
/// </summary>
[MemoryDiagnoser]
public class PasswordKdfBenchmarks
{
    private readonly byte[] password = new byte[32];
    private readonly byte[] salt = new byte[16];
    private Argon2Builder argon2Builder = null!;
    private ScryptBuilder scryptBuilder = null!;

    [GlobalSetup]
    public void Setup()
    {
        var rng = new Random(42);
        rng.NextBytes(password);
        rng.NextBytes(salt);

        argon2Builder = Argon2Builder.Create()
            .WithPassword(password)
            .WithSalt(salt)
            .WithIterations(2)
            .WithMemorySize(1024)
            .WithParallelism(1)
            .WithOutputLength(32)
            .WithType(Argon2Type.Argon2id);

        scryptBuilder = ScryptBuilder.Create()
            .WithPassword(password)
            .WithSalt(salt)
            .WithN(1024)
            .WithR(8)
            .WithP(1)
            .WithOutputLength(32);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        argon2Builder.Dispose();
        scryptBuilder.Dispose();
    }

    [Benchmark]
    public int Argon2id_1MB() => argon2Builder.DeriveKey().Length;

    [Benchmark]
    public int Scrypt_N1024_R8_P1() => scryptBuilder.DeriveKey().Length;
}
