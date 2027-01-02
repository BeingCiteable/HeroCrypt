using BenchmarkDotNet.Attributes;
using HeroCrypt.Primitives.Hybrid;
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.MLKem;
using HeroCrypt.Primitives.SlhDsa;

namespace HeroCrypt.Benchmarks;

/// <summary>
/// Benchmarks for HeroCrypt post-quantum and hybrid post-quantum primitives.
/// </summary>
[MemoryDiagnoser]
public class PqcBenchmarks
{
    private readonly byte[] message = new byte[256];
    private readonly MLKemCore mlKemCore = new();
    private readonly MLDsaCore mlDsaCore = new();
    private readonly XWingCore xWingCore = new();
    private readonly SlhDsaCore slhDsaCore = new();

    private MLKemCore.MLKemKeyPair mlKemKeyPair = null!;
    private byte[] mlKemPublicKey = [];
    private byte[] mlKemCiphertext = [];
    private byte[] mlKemSharedSecret = [];

    private MLDsaCore.MLDsaKeyPair mlDsaKeyPair = null!;
    private byte[] mlDsaPublicKey = [];
    private byte[] mlDsaSignature = [];
    private byte[] mlDsaSigOutput = [];

    private XWingCore.XWingKeyPair xWingKeyPair = null!;
    private byte[] xWingPublicKey = [];
    private byte[] xWingCiphertext = [];
    private byte[] xWingSharedSecret = [];

    private SlhDsaCore.SlhDsaKeyPair slhDsaKeyPair = null!;
    private byte[] slhDsaPublicKey = [];
    private byte[] slhDsaSignature = [];
    private byte[] slhDsaSigOutput = [];

    private SlhDsaCore.SlhDsaKeyPair slhDsaShakeKeyPair = null!;
    private byte[] slhDsaShakePublicKey = [];
    private byte[] slhDsaShakeSignature = [];
    private byte[] slhDsaShakeSigOutput = [];

    [GlobalSetup]
    public void Setup()
    {
        var rng = new Random(42);
        rng.NextBytes(message);

        mlKemKeyPair = mlKemCore.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem768);
        mlKemPublicKey = mlKemKeyPair.ExportEncapsulationKey();
        mlKemCiphertext = new byte[mlKemKeyPair.CiphertextSizeInBytes];
        mlKemSharedSecret = new byte[mlKemKeyPair.SharedSecretSizeInBytes];
        mlKemCore.Encapsulate(MLKemCore.SecurityLevel.MLKem768, mlKemPublicKey, mlKemCiphertext, mlKemSharedSecret);

        mlDsaKeyPair = mlDsaCore.GenerateKeyPair(MLDsaCore.SecurityLevel.MLDsa65);
        mlDsaPublicKey = mlDsaKeyPair.ExportPublicKey();
        mlDsaSigOutput = new byte[mlDsaKeyPair.SignatureSizeInBytes];
        mlDsaSignature = mlDsaKeyPair.Sign(message);

        xWingKeyPair = xWingCore.GenerateKeyPair();
        xWingPublicKey = xWingKeyPair.ExportPublicKey();
        xWingCiphertext = new byte[XWingCore.CiphertextSize];
        xWingSharedSecret = new byte[XWingCore.SharedSecretSize];
        xWingCore.Encapsulate(xWingPublicKey, xWingCiphertext, xWingSharedSecret);

        slhDsaKeyPair = slhDsaCore.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsa128f);
        slhDsaPublicKey = slhDsaKeyPair.ExportPublicKey();
        slhDsaSigOutput = new byte[slhDsaKeyPair.SignatureSizeInBytes];
        slhDsaSignature = slhDsaKeyPair.Sign(message);

        slhDsaShakeKeyPair = slhDsaCore.GenerateKeyPair(SlhDsaCore.SecurityLevel.SlhDsaShake128f);
        slhDsaShakePublicKey = slhDsaShakeKeyPair.ExportPublicKey();
        slhDsaShakeSigOutput = new byte[slhDsaShakeKeyPair.SignatureSizeInBytes];
        slhDsaShakeSignature = slhDsaShakeKeyPair.Sign(message);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        mlKemKeyPair.Dispose();
        mlDsaKeyPair.Dispose();
        xWingKeyPair.Dispose();
        slhDsaKeyPair.Dispose();
        slhDsaShakeKeyPair.Dispose();
    }

    [Benchmark]
    public int MLKem768GenerateKeyPair()
    {
        using var kp = mlKemCore.GenerateKeyPair(MLKemCore.SecurityLevel.MLKem768);
        return kp.EncapsulationKeySizeInBytes;
    }

    [Benchmark]
    public int MLKem768Encapsulate()
    {
        mlKemCore.Encapsulate(MLKemCore.SecurityLevel.MLKem768, mlKemPublicKey, mlKemCiphertext, mlKemSharedSecret);
        return mlKemSharedSecret.Length;
    }

    [Benchmark]
    public int MLKem768Decapsulate()
    {
        _ = mlKemKeyPair.TryDecapsulate(mlKemCiphertext, mlKemSharedSecret, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int MLDsa65Sign()
    {
        _ = mlDsaKeyPair.TrySign(message, mlDsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool MLDsa65Verify() =>
        mlDsaCore.VerifyRaw(MLDsaCore.SecurityLevel.MLDsa65, mlDsaPublicKey, message, mlDsaSignature);

    [Benchmark]
    public int XWingGenerateKeyPair()
    {
        using var kp = xWingCore.GenerateKeyPair();
        return XWingCore.PublicKeySize;
    }

    [Benchmark]
    public int XWingEncapsulate()
    {
        _ = xWingCore.TryEncapsulate(xWingPublicKey, xWingCiphertext, xWingSharedSecret, out var ctWritten, out var ssWritten);
        return ctWritten + ssWritten;
    }

    [Benchmark]
    public int XWingDecapsulate()
    {
        _ = xWingKeyPair.TryDecapsulate(xWingCiphertext, xWingSharedSecret, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int SlhDsaSha2_128fSign()
    {
        _ = slhDsaKeyPair.TrySign(message, slhDsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool SlhDsaSha2_128fVerify() =>
        slhDsaCore.VerifyRaw(SlhDsaCore.SecurityLevel.SlhDsa128f, slhDsaPublicKey, message, slhDsaSignature);

    [Benchmark]
    public int SlhDsaShake_128fSign()
    {
        _ = slhDsaShakeKeyPair.TrySign(message, slhDsaShakeSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool SlhDsaShake_128fVerify() =>
        slhDsaCore.VerifyRaw(SlhDsaCore.SecurityLevel.SlhDsaShake128f, slhDsaShakePublicKey, message, slhDsaShakeSignature);
}
