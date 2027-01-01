using BenchmarkDotNet.Attributes;

namespace HeroCrypt.Benchmarks;

/// <summary>
/// Benchmarks for HeroCrypt span-based AEAD encryption and decryption operations.
/// </summary>
/// <remarks>
/// <c>ManagedAesGcm</c> and <c>AesGcmCore</c> are <c>internal</c> to <c>HeroCrypt</c> and are only exposed
/// via <c>InternalsVisibleTo</c> to <c>HeroCrypt.Tests</c>, so this external suite benchmarks the public
/// <see cref="Crypto"/> AEAD entry points directly.
/// </remarks>
[MemoryDiagnoser]
public class AeadBenchmarks
{
    private const int TagSize = 16;

    private readonly byte[] key32 = new byte[32];
    private readonly byte[] key16 = new byte[16];
    private readonly byte[] key64 = new byte[64];
    private readonly byte[] nonce12 = new byte[12];
    private readonly byte[] nonce13 = new byte[13];
    private readonly byte[] nonce16 = new byte[16];
    private readonly byte[] nonce24 = new byte[24];
    private readonly byte[] aad = new byte[16];
    private readonly byte[] tag = new byte[TagSize];

    private byte[] plaintext = [];
    private byte[] output = [];
    private byte[] aesGcmCiphertext = [];
    private byte[] aesGcmTag = [];
    private byte[] chaChaCiphertext = [];
    private byte[] chaChaTag = [];
    private byte[] xChaChaCiphertext = [];
    private byte[] xChaChaTag = [];
    private byte[] aesGcmSivCiphertext = [];
    private byte[] aesGcmSivTag = [];
    private byte[] aesEaxCiphertext = [];
    private byte[] aesEaxTag = [];
    private byte[] aesOcbCiphertext = [];
    private byte[] aesOcbTag = [];
    private byte[] aesCcmCiphertext = [];
    private byte[] aesCcmTag = [];
    private byte[] aesSivCiphertext = [];
    private byte[] aesSivTag = [];
    private byte[] ascon128aCiphertext = [];
    private byte[] ascon128aTag = [];

    [Params(64, 1024)]
    public int PayloadSize { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        var rng = new Random(42);
        rng.NextBytes(key32);
        rng.NextBytes(key16);
        rng.NextBytes(key64);
        rng.NextBytes(nonce12);
        rng.NextBytes(nonce13);
        rng.NextBytes(nonce16);
        rng.NextBytes(nonce24);
        rng.NextBytes(aad);

        plaintext = new byte[PayloadSize];
        output = new byte[PayloadSize];
        rng.NextBytes(plaintext);

        aesGcmCiphertext = new byte[PayloadSize];
        aesGcmTag = new byte[TagSize];
        _ = Crypto.TryEncryptAesGcm(aesGcmCiphertext, aesGcmTag, plaintext, key32, nonce12, aad);

        chaChaCiphertext = new byte[PayloadSize];
        chaChaTag = new byte[TagSize];
        _ = Crypto.TryEncryptChaCha20Poly1305(chaChaCiphertext, chaChaTag, plaintext, key32, nonce12, aad);

        xChaChaCiphertext = new byte[PayloadSize];
        xChaChaTag = new byte[TagSize];
        _ = Crypto.TryEncryptXChaCha20Poly1305(xChaChaCiphertext, xChaChaTag, plaintext, key32, nonce24, aad);

        aesGcmSivCiphertext = new byte[PayloadSize];
        aesGcmSivTag = new byte[TagSize];
        _ = Crypto.TryEncryptAesGcmSiv(aesGcmSivCiphertext, aesGcmSivTag, plaintext, key32, nonce12, aad);

        aesEaxCiphertext = new byte[PayloadSize];
        aesEaxTag = new byte[TagSize];
        _ = Crypto.TryEncryptAesEax(aesEaxCiphertext, aesEaxTag, plaintext, key32, nonce16, aad);

        aesOcbCiphertext = new byte[PayloadSize];
        aesOcbTag = new byte[TagSize];
        _ = Crypto.TryEncryptAesOcb(aesOcbCiphertext, aesOcbTag, plaintext, key32, nonce12, aad);

        aesCcmCiphertext = new byte[PayloadSize];
        aesCcmTag = new byte[TagSize];
        _ = Crypto.TryEncryptAesCcm(aesCcmCiphertext, aesCcmTag, plaintext, key32, nonce13, aad);

        aesSivCiphertext = new byte[PayloadSize];
        aesSivTag = new byte[TagSize];
        _ = Crypto.TryEncryptAesSiv(aesSivCiphertext, aesSivTag, plaintext, key64, nonce16, aad);

        ascon128aCiphertext = new byte[PayloadSize];
        ascon128aTag = new byte[TagSize];
        _ = Crypto.TryEncryptAscon128a(ascon128aCiphertext, ascon128aTag, plaintext, key16, nonce16, aad);
    }

    [Benchmark]
    public bool AesGcmEncrypt() =>
        Crypto.TryEncryptAesGcm(output, tag, plaintext, key32, nonce12, aad);

    [Benchmark]
    public bool AesGcmDecrypt() =>
        Crypto.TryDecryptAesGcm(output, aesGcmCiphertext, aesGcmTag, key32, nonce12, aad);

    [Benchmark]
    public bool ChaCha20Poly1305Encrypt() =>
        Crypto.TryEncryptChaCha20Poly1305(output, tag, plaintext, key32, nonce12, aad);

    [Benchmark]
    public bool ChaCha20Poly1305Decrypt() =>
        Crypto.TryDecryptChaCha20Poly1305(output, chaChaCiphertext, chaChaTag, key32, nonce12, aad);

    [Benchmark]
    public bool XChaCha20Poly1305Encrypt() =>
        Crypto.TryEncryptXChaCha20Poly1305(output, tag, plaintext, key32, nonce24, aad);

    [Benchmark]
    public bool XChaCha20Poly1305Decrypt() =>
        Crypto.TryDecryptXChaCha20Poly1305(output, xChaChaCiphertext, xChaChaTag, key32, nonce24, aad);

    [Benchmark]
    public bool AesGcmSivEncrypt() =>
        Crypto.TryEncryptAesGcmSiv(output, tag, plaintext, key32, nonce12, aad);

    [Benchmark]
    public bool AesGcmSivDecrypt() =>
        Crypto.TryDecryptAesGcmSiv(output, aesGcmSivCiphertext, aesGcmSivTag, key32, nonce12, aad);

    [Benchmark]
    public bool AesEaxEncrypt() =>
        Crypto.TryEncryptAesEax(output, tag, plaintext, key32, nonce16, aad);

    [Benchmark]
    public bool AesEaxDecrypt() =>
        Crypto.TryDecryptAesEax(output, aesEaxCiphertext, aesEaxTag, key32, nonce16, aad);

    [Benchmark]
    public bool AesOcbEncrypt() =>
        Crypto.TryEncryptAesOcb(output, tag, plaintext, key32, nonce12, aad);

    [Benchmark]
    public bool AesOcbDecrypt() =>
        Crypto.TryDecryptAesOcb(output, aesOcbCiphertext, aesOcbTag, key32, nonce12, aad);

    [Benchmark]
    public bool AesCcmEncrypt() =>
        Crypto.TryEncryptAesCcm(output, tag, plaintext, key32, nonce13, aad);

    [Benchmark]
    public bool AesCcmDecrypt() =>
        Crypto.TryDecryptAesCcm(output, aesCcmCiphertext, aesCcmTag, key32, nonce13, aad);

    [Benchmark]
    public bool AesSivEncrypt() =>
        Crypto.TryEncryptAesSiv(output, tag, plaintext, key64, nonce16, aad);

    [Benchmark]
    public bool AesSivDecrypt() =>
        Crypto.TryDecryptAesSiv(output, aesSivCiphertext, aesSivTag, key64, nonce16, aad);

    [Benchmark]
    public bool Ascon128aEncrypt() =>
        Crypto.TryEncryptAscon128a(output, tag, plaintext, key16, nonce16, aad);

    [Benchmark]
    public bool Ascon128aDecrypt() =>
        Crypto.TryDecryptAscon128a(output, ascon128aCiphertext, ascon128aTag, key16, nonce16, aad);
}
