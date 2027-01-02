using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HeroCrypt.Operations;

namespace HeroCrypt.Benchmarks;

/// <summary>
/// Benchmarks for HeroCrypt digital signature signing and verification operations.
/// </summary>
[MemoryDiagnoser]
public class SignatureBenchmarks
{
    private readonly byte[] message = new byte[256];

    private byte[] ed25519Signature = [];
    private byte[] ed25519SigOutput = [];
    private Ed25519KeyHandle ed25519PrivateHandle = null!;
    private Ed25519KeyHandle ed25519PublicHandle = null!;

    private byte[] ed448Signature = [];
    private byte[] ed448SigOutput = [];
    private Ed448KeyHandle ed448PrivateHandle = null!;
    private Ed448KeyHandle ed448PublicHandle = null!;

    private EcdsaKeyHandle ecdsaPrivateHandle = null!;
    private EcdsaKeyHandle ecdsaPublicHandle = null!;
    private byte[] ecdsaSignature = [];
    private byte[] ecdsaSigOutput = [];

    private RsaKeyHandle rsaPrivateHandle = null!;
    private RsaKeyHandle rsaPublicHandle = null!;
    private byte[] rsaSignature = [];
    private byte[] rsaSigOutput = [];

    private MLDsaBinaryKeyPair mlDsaKeyPair = null!;
    private MLDsaKeyHandle mlDsaPrivateHandle = null!;
    private MLDsaKeyHandle mlDsaPublicHandle = null!;
    private byte[] mlDsaSignature = [];
    private byte[] mlDsaSigOutput = [];

    [GlobalSetup]
    public void Setup()
    {
        var rng = new Random(42);
        rng.NextBytes(message);

        var (ed25519PrivateKey, ed25519PublicKey) = Crypto.GenerateEd25519KeyPair();
        ed25519SigOutput = new byte[64];
        ed25519Signature = Crypto.SignEd25519(ed25519PrivateKey, message);
        ed25519PrivateHandle = Crypto.ImportEd25519PrivateKeyHandle(ed25519PrivateKey);
        ed25519PublicHandle = Crypto.ImportEd25519PublicKeyHandle(ed25519PublicKey);

        var (ed448PrivateKey, ed448PublicKey) = Crypto.GenerateEd448KeyPair();
        ed448SigOutput = new byte[114];
        ed448Signature = Crypto.SignEd448(ed448PrivateKey, message);
        ed448PrivateHandle = Crypto.ImportEd448PrivateKeyHandle(ed448PrivateKey);
        ed448PublicHandle = Crypto.ImportEd448PublicKeyHandle(ed448PublicKey);

        var (ecdsaPrivDer, ecdsaPubSpki) = Crypto.GenerateEcdsaKeyPair(256);
        ecdsaPrivateHandle = Crypto.ImportEcdsaPrivateKeyHandle(ecdsaPrivDer, 256);
        ecdsaPublicHandle = Crypto.ImportEcdsaPublicKeyHandle(ecdsaPubSpki, 256);
        ecdsaSigOutput = new byte[ecdsaPrivateHandle.SignatureSizeInBytes];
        ecdsaSignature = ecdsaPrivateHandle.Sign(message);

        var (rsaPrivDer, rsaPubSpki) = Crypto.GenerateRsaKeyPair(2048);
        rsaPrivateHandle = Crypto.ImportRsaPrivateKeyHandle(rsaPrivDer);
        rsaPublicHandle = Crypto.ImportRsaPublicKeyHandle(rsaPubSpki);
        rsaSigOutput = new byte[rsaPrivateHandle.SignatureSizeInBytes];
        rsaSignature = rsaPrivateHandle.Sign(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        mlDsaKeyPair = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa65);
        mlDsaPrivateHandle = Crypto.ImportMlDsaPrivateKeyHandle(mlDsaKeyPair.PrivateSeed, MLDsaSecurityLevel.MLDsa65);
        mlDsaPublicHandle = Crypto.ImportMlDsaPublicKeyHandle(mlDsaKeyPair.PublicKey, MLDsaSecurityLevel.MLDsa65);
        mlDsaSigOutput = new byte[mlDsaPrivateHandle.SignatureSizeInBytes];
        mlDsaSignature = mlDsaPrivateHandle.Sign(message);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        ed25519PrivateHandle.Dispose();
        ed25519PublicHandle.Dispose();
        ed448PrivateHandle.Dispose();
        ed448PublicHandle.Dispose();
        ecdsaPrivateHandle.Dispose();
        ecdsaPublicHandle.Dispose();
        rsaPrivateHandle.Dispose();
        rsaPublicHandle.Dispose();
        mlDsaPrivateHandle.Dispose();
        mlDsaPublicHandle.Dispose();
        mlDsaKeyPair.Dispose();
    }

    [Benchmark]
    public int Ed25519Sign()
    {
        _ = ed25519PrivateHandle.TrySign(message, ed25519SigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool Ed25519Verify() =>
        ed25519PublicHandle.Verify(message, ed25519Signature);

    [Benchmark]
    public int Ed448Sign()
    {
        _ = ed448PrivateHandle.TrySign(message, ed448SigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool Ed448Verify() =>
        ed448PublicHandle.Verify(message, ed448Signature);

    [Benchmark]
    public int EcdsaP256Sign()
    {
        _ = ecdsaPrivateHandle.TrySign(message, ecdsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool EcdsaP256Verify() =>
        ecdsaPublicHandle.Verify(message, ecdsaSignature);

    [Benchmark]
    public int Rsa2048Sign()
    {
        _ = rsaPrivateHandle.TrySign(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, rsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool Rsa2048Verify() =>
        rsaPublicHandle.Verify(message, rsaSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    [Benchmark]
    public int MLDsa65Sign()
    {
        _ = mlDsaPrivateHandle.TrySign(message, mlDsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool MLDsa65Verify() =>
        mlDsaPublicHandle.Verify(message, mlDsaSignature);
}
