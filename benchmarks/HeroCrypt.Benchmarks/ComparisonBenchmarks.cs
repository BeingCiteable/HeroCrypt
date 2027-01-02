using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.MLKem;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using BcChaCha20Poly1305 = Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305;
using BclAesGcm = System.Security.Cryptography.AesGcm;
using BclChaCha20Poly1305 = System.Security.Cryptography.ChaCha20Poly1305;

namespace HeroCrypt.Benchmarks;

/// <summary>
/// Head-to-head comparison benchmarks: HeroCrypt vs .NET BCL vs BouncyCastle.Cryptography 2.7.0.
/// </summary>
/// <remarks>
/// <para>
/// Every group operates on identical keys, nonces, AAD, and payloads (<c>1024 B</c> for AEAD and
/// hashing, <c>256 B</c> for signatures, and <c>ML-KEM-768</c> for PQC KEM). Cross-implementation
/// parity is validated during <see cref="Setup"/> so any mismatch fails immediately.
/// </para>
/// <para>
/// Where implementations expose reusable handles or cipher instances (.NET BCL
/// <see cref="BclAesGcm"/> / <see cref="BclChaCha20Poly1305"/> / <see cref="ECDsa"/> / <see cref="RSA"/>,
/// HeroCrypt key handles, and BouncyCastle cipher/signer/KEM objects), those instances are created
/// once in <see cref="Setup"/> so steady-state numbers measure per-operation work. HeroCrypt's
/// stateless <c>Crypto.Try*</c> one-shot calls are compared directly against those reusable objects.
/// </para>
/// </remarks>
[MemoryDiagnoser]
public class ComparisonBenchmarks
{
    private const int AeadPayloadSize = 1024;
    private const int HashPayloadSize = 1024;
    private const int SignatureMessageSize = 256;
    private const int TagSize = 16;

    // Shared inputs
    private readonly byte[] key32 = new byte[32];
    private readonly byte[] nonce12 = new byte[12];
    private readonly byte[] aad = new byte[16];
    private readonly byte[] aeadPlaintext = new byte[AeadPayloadSize];
    private readonly byte[] aeadOutput = new byte[AeadPayloadSize];
    private readonly byte[] tagOutput = new byte[TagSize];
    private readonly byte[] bcCombinedOutput = new byte[AeadPayloadSize + TagSize];
    private readonly byte[] bcDecryptOutput = new byte[AeadPayloadSize + TagSize];

    private readonly byte[] hashPayload = new byte[HashPayloadSize];
    private readonly byte[] digest32 = new byte[32];
    private readonly byte[] digest64 = new byte[64];

    private readonly byte[] message = new byte[SignatureMessageSize];

    // Pre-encrypted AEAD buffers
    private readonly byte[] aesGcmCiphertext = new byte[AeadPayloadSize];
    private readonly byte[] aesGcmTag = new byte[TagSize];
    private readonly byte[] aesGcmCombined = new byte[AeadPayloadSize + TagSize];

    private readonly byte[] chaChaCiphertext = new byte[AeadPayloadSize];
    private readonly byte[] chaChaTag = new byte[TagSize];
    private readonly byte[] chaChaCombined = new byte[AeadPayloadSize + TagSize];

    // AEAD instances
    private AesGcmKeyHandle aesGcmHandle = null!;
    private BclAesGcm bclAesGcm = null!;
    private BclChaCha20Poly1305 bclChaCha = null!;

    // BouncyCastle AEAD instances & parameters
    private AeadParameters bcAeadParams = null!;
    private AeadParameters bcAeadParamsAlt = null!;
    private GcmBlockCipher bcAesGcm = null!;
    private BcChaCha20Poly1305 bcChaCha = null!;
    private bool bcGcmToggle;
    private bool bcChaChaToggle;

    // BouncyCastle digests
    private Sha256Digest bcSha256 = null!;
    private Blake2bDigest bcBlake2b = null!;
    private Blake3Digest bcBlake3 = null!;
    private Sha3Digest bcSha3_256 = null!;

    // Ed25519
    private byte[] ed25519Signature = [];
    private readonly byte[] ed25519SigOutput = new byte[64];
    private Ed25519KeyHandle ed25519PrivateHandle = null!;
    private Ed25519KeyHandle ed25519PublicHandle = null!;
    private Ed25519Signer bcEd25519Signer = null!;
    private Ed25519Signer bcEd25519Verifier = null!;

    // Ed448
    private byte[] ed448Signature = [];
    private readonly byte[] ed448SigOutput = new byte[114];
    private Ed448KeyHandle ed448PrivateHandle = null!;
    private Ed448KeyHandle ed448PublicHandle = null!;
    private Ed448Signer bcEd448Signer = null!;
    private Ed448Signer bcEd448Verifier = null!;

    // ECDSA P-256
    private EcdsaKeyHandle ecdsaPrivateHandle = null!;
    private EcdsaKeyHandle ecdsaPublicHandle = null!;
    private ECDsa bclEcdsa = null!;
    private byte[] ecdsaSignature = [];
    private byte[] ecdsaSigOutput = [];

    // RSA-2048
    private RsaKeyHandle rsaPrivateHandle = null!;
    private RsaKeyHandle rsaPublicHandle = null!;
    private RSA bclRsa = null!;
    private byte[] rsaSignature = [];
    private byte[] rsaSigOutput = [];

    // ML-DSA-65
    private MLDsaBinaryKeyPair mlDsaKeyPair = null!;
    private MLDsaKeyHandle mlDsaPrivateHandle = null!;
    private MLDsaKeyHandle mlDsaPublicHandle = null!;
    private byte[] mlDsaSignature = [];
    private byte[] mlDsaSigOutput = [];
    private MLDsaPrivateKeyParameters bcMlDsaPriv = null!;
    private MLDsaPublicKeyParameters bcMlDsaPub = null!;
    private MLDsaSigner bcMlDsaSigner = null!;
    private MLDsaSigner bcMlDsaVerifier = null!;
    private bool bcMlDsaSignerNeedsReinit;
    private bool bcMlDsaVerifierNeedsReinit;

    // ML-KEM-768
    private readonly MLKemCore mlKemCore = new();
    private MLKemCore.MLKemKeyPair mlKemKeyPair = null!;
#if NET10_0_OR_GREATER
    private MLKem mlKemPublicHandle = null!;
#else
    private MLKemCore.MLKemPublicKey mlKemPublicHandle = null!;
#endif
    private byte[] mlKemPublicKey = [];
    private byte[] mlKemCiphertext = [];
    private byte[] mlKemSharedSecret = [];
    private MLKemEncapsulator bcMlKemEncap = null!;
    private MLKemDecapsulator bcMlKemDecap = null!;
    private byte[] bcMlKemCtOutput = [];
    private byte[] bcMlKemSsOutput = [];

    [GlobalSetup]
    public void Setup()
    {
        var rng = new Random(42);
        rng.NextBytes(key32);
        rng.NextBytes(nonce12);
        rng.NextBytes(aad);
        rng.NextBytes(aeadPlaintext);
        rng.NextBytes(hashPayload);
        rng.NextBytes(message);

        // AEAD setup & parity verification
        aesGcmHandle = Crypto.ImportAesGcmKeyHandle(key32);
        bclAesGcm = new BclAesGcm(key32, TagSize);
        bclChaCha = new BclChaCha20Poly1305(key32);
        bcAeadParams = new AeadParameters(new KeyParameter(key32), TagSize * 8, nonce12, aad);
        var nonce12Alt = (byte[])nonce12.Clone();
        nonce12Alt[0] ^= 0x01;
        bcAeadParamsAlt = new AeadParameters(new KeyParameter(key32), TagSize * 8, nonce12Alt, aad);
        bcAesGcm = new GcmBlockCipher(new AesEngine());
        bcChaCha = new BcChaCha20Poly1305();

        if (!Crypto.TryEncryptAesGcm(aesGcmCiphertext, aesGcmTag, aeadPlaintext, key32, nonce12, aad))
        {
            throw new InvalidOperationException("HeroCrypt AES-GCM encryption failed in setup.");
        }

        aesGcmCiphertext.CopyTo(aesGcmCombined, 0);
        aesGcmTag.CopyTo(aesGcmCombined, AeadPayloadSize);

        bclAesGcm.Encrypt(nonce12, aeadPlaintext, aeadOutput, tagOutput, aad);
        AssertBytesEqual(aesGcmCiphertext, aeadOutput, "AES-GCM BCL ciphertext");
        AssertBytesEqual(aesGcmTag, tagOutput, "AES-GCM BCL tag");

        bcAesGcm.Init(forEncryption: true, bcAeadParams);
        var bcLen = bcAesGcm.ProcessBytes(aeadPlaintext, 0, aeadPlaintext.Length, bcCombinedOutput, 0);
        bcLen += bcAesGcm.DoFinal(bcCombinedOutput, bcLen);
        if (bcLen != aesGcmCombined.Length)
        {
            throw new InvalidOperationException($"AES-GCM BouncyCastle length mismatch: {bcLen}");
        }

        AssertBytesEqual(aesGcmCombined, bcCombinedOutput, "AES-GCM BouncyCastle output");

        if (!Crypto.TryEncryptChaCha20Poly1305(chaChaCiphertext, chaChaTag, aeadPlaintext, key32, nonce12, aad))
        {
            throw new InvalidOperationException("HeroCrypt ChaCha20-Poly1305 encryption failed in setup.");
        }

        chaChaCiphertext.CopyTo(chaChaCombined, 0);
        chaChaTag.CopyTo(chaChaCombined, AeadPayloadSize);

        bclChaCha.Encrypt(nonce12, aeadPlaintext, aeadOutput, tagOutput, aad);
        AssertBytesEqual(chaChaCiphertext, aeadOutput, "ChaCha20-Poly1305 BCL ciphertext");
        AssertBytesEqual(chaChaTag, tagOutput, "ChaCha20-Poly1305 BCL tag");

        bcChaCha.Init(forEncryption: true, bcAeadParams);
        bcLen = bcChaCha.ProcessBytes(aeadPlaintext, 0, aeadPlaintext.Length, bcCombinedOutput, 0);
        bcLen += bcChaCha.DoFinal(bcCombinedOutput, bcLen);
        if (bcLen != chaChaCombined.Length)
        {
            throw new InvalidOperationException($"ChaCha20-Poly1305 BouncyCastle length mismatch: {bcLen}");
        }

        AssertBytesEqual(chaChaCombined, bcCombinedOutput, "ChaCha20-Poly1305 BouncyCastle output");

        // Verify alternating nonce allows repeated encryption calls on BouncyCastle cipher instances.
        bcAesGcm.Init(forEncryption: true, bcAeadParamsAlt);
        var bcAltLen = bcAesGcm.ProcessBytes(aeadPlaintext, 0, aeadPlaintext.Length, bcCombinedOutput, 0);
        _ = bcAesGcm.DoFinal(bcCombinedOutput, bcAltLen);

        bcChaCha.Init(forEncryption: true, bcAeadParamsAlt);
        bcAltLen = bcChaCha.ProcessBytes(aeadPlaintext, 0, aeadPlaintext.Length, bcCombinedOutput, 0);
        _ = bcChaCha.DoFinal(bcCombinedOutput, bcAltLen);

        // Hashing setup & parity verification
        bcSha256 = new Sha256Digest();
        bcBlake2b = new Blake2bDigest(512);
        bcBlake3 = new Blake3Digest(256);
        bcSha3_256 = new Sha3Digest(256);

        _ = Crypto.TryHashSha256(hashPayload, digest32, out _);
        Span<byte> scratch32 = stackalloc byte[32];
        _ = SHA256.TryHashData(hashPayload, scratch32, out _);
        AssertBytesEqual(digest32, scratch32, "SHA-256 BCL");

        bcSha256.BlockUpdate(hashPayload, 0, hashPayload.Length);
        var bcDigest32 = new byte[32];
        bcSha256.DoFinal(bcDigest32, 0);
        AssertBytesEqual(digest32, bcDigest32, "SHA-256 BouncyCastle");

        _ = Crypto.TryHashBlake2b(hashPayload, digest64, out _);
        bcBlake2b.BlockUpdate(hashPayload, 0, hashPayload.Length);
        var bcDigest64 = new byte[64];
        bcBlake2b.DoFinal(bcDigest64, 0);
        AssertBytesEqual(digest64, bcDigest64, "BLAKE2b BouncyCastle");

        _ = Crypto.TryHashBlake3(hashPayload, digest32, out _);
        bcBlake3.BlockUpdate(hashPayload, 0, hashPayload.Length);
        bcBlake3.DoFinal(bcDigest32, 0);
        AssertBytesEqual(digest32, bcDigest32, "BLAKE3 BouncyCastle");

        _ = Crypto.TryHashSha3_256(hashPayload, digest32, out _);
        bcSha3_256.BlockUpdate(hashPayload, 0, hashPayload.Length);
        bcSha3_256.DoFinal(bcDigest32, 0);
        AssertBytesEqual(digest32, bcDigest32, "SHA3-256 BouncyCastle");

        // Ed25519 setup & parity verification
        var (ed25519PrivateKey, ed25519PublicKey) = Crypto.GenerateEd25519KeyPair();
        ed25519Signature = Crypto.SignEd25519(ed25519PrivateKey, message);
        ed25519PrivateHandle = Crypto.ImportEd25519PrivateKeyHandle(ed25519PrivateKey);
        ed25519PublicHandle = Crypto.ImportEd25519PublicKeyHandle(ed25519PublicKey);

        bcEd25519Signer = new Ed25519Signer();
        bcEd25519Signer.Init(forSigning: true, new Ed25519PrivateKeyParameters(ed25519PrivateKey));
        bcEd25519Signer.BlockUpdate(message, 0, message.Length);
        AssertBytesEqual(ed25519Signature, bcEd25519Signer.GenerateSignature(), "Ed25519 BouncyCastle sign");

        bcEd25519Verifier = new Ed25519Signer();
        bcEd25519Verifier.Init(forSigning: false, new Ed25519PublicKeyParameters(ed25519PublicKey));
        bcEd25519Verifier.BlockUpdate(message, 0, message.Length);
        if (!bcEd25519Verifier.VerifySignature(ed25519Signature))
        {
            throw new InvalidOperationException("Ed25519 BouncyCastle verification failed in setup.");
        }

        // Ed448 setup & parity verification
        var (ed448PrivateKey, ed448PublicKey) = Crypto.GenerateEd448KeyPair();
        ed448Signature = Crypto.SignEd448(ed448PrivateKey, message);
        ed448PrivateHandle = Crypto.ImportEd448PrivateKeyHandle(ed448PrivateKey);
        ed448PublicHandle = Crypto.ImportEd448PublicKeyHandle(ed448PublicKey);

        bcEd448Signer = new Ed448Signer([]);
        bcEd448Signer.Init(forSigning: true, new Ed448PrivateKeyParameters(ed448PrivateKey));
        bcEd448Signer.BlockUpdate(message, 0, message.Length);
        AssertBytesEqual(ed448Signature, bcEd448Signer.GenerateSignature(), "Ed448 BouncyCastle sign");

        bcEd448Verifier = new Ed448Signer([]);
        bcEd448Verifier.Init(forSigning: false, new Ed448PublicKeyParameters(ed448PublicKey));
        bcEd448Verifier.BlockUpdate(message, 0, message.Length);
        if (!bcEd448Verifier.VerifySignature(ed448Signature))
        {
            throw new InvalidOperationException("Ed448 BouncyCastle verification failed in setup.");
        }

        // ECDSA P-256 setup & parity verification
        var (ecdsaPrivDer, ecdsaPubSpki) = Crypto.GenerateEcdsaKeyPair(256);
        ecdsaPrivateHandle = Crypto.ImportEcdsaPrivateKeyHandle(ecdsaPrivDer, 256);
        ecdsaPublicHandle = Crypto.ImportEcdsaPublicKeyHandle(ecdsaPubSpki, 256);
        bclEcdsa = ECDsa.Create();
        bclEcdsa.ImportPkcs8PrivateKey(ecdsaPrivDer, out _);
        ecdsaSigOutput = new byte[ecdsaPrivateHandle.SignatureSizeInBytes];
        ecdsaSignature = ecdsaPrivateHandle.Sign(message);
        if (!bclEcdsa.VerifyData(message, ecdsaSignature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            throw new InvalidOperationException("ECDSA P-256 BCL verification failed in setup.");
        }

        // RSA-2048 setup & parity verification
        var (rsaPrivDer, rsaPubSpki) = Crypto.GenerateRsaKeyPair(2048);
        rsaPrivateHandle = Crypto.ImportRsaPrivateKeyHandle(rsaPrivDer);
        rsaPublicHandle = Crypto.ImportRsaPublicKeyHandle(rsaPubSpki);
        bclRsa = RSA.Create();
        bclRsa.ImportPkcs8PrivateKey(rsaPrivDer, out _);
        rsaSigOutput = new byte[rsaPrivateHandle.SignatureSizeInBytes];
        rsaSignature = rsaPrivateHandle.Sign(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (!bclRsa.VerifyData(message, rsaSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
        {
            throw new InvalidOperationException("RSA-2048 BCL verification failed in setup.");
        }

        // ML-DSA-65 setup & parity verification
        mlDsaKeyPair = Crypto.GenerateMlDsaKeyPair(MLDsaSecurityLevel.MLDsa65);
        mlDsaPrivateHandle = Crypto.ImportMlDsaPrivateKeyHandle(mlDsaKeyPair.PrivateSeed, MLDsaSecurityLevel.MLDsa65);
        mlDsaPublicHandle = Crypto.ImportMlDsaPublicKeyHandle(mlDsaKeyPair.PublicKey, MLDsaSecurityLevel.MLDsa65);
        mlDsaSigOutput = new byte[mlDsaPrivateHandle.SignatureSizeInBytes];
        mlDsaSignature = mlDsaPrivateHandle.Sign(message);

        bcMlDsaPriv = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, mlDsaKeyPair.PrivateSeed);
        bcMlDsaPub = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, mlDsaKeyPair.PublicKey);
        AssertBytesEqual(mlDsaKeyPair.PublicKey, bcMlDsaPriv.GetPublicKey().GetEncoded(), "ML-DSA-65 public key");

        bcMlDsaSigner = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
        bcMlDsaSigner.Init(forSigning: true, bcMlDsaPriv);
        bcMlDsaSigner.BlockUpdate(message, 0, message.Length);
        var bcMlDsaSig1 = bcMlDsaSigner.GenerateSignature();
        try
        {
            bcMlDsaSigner.BlockUpdate(message, 0, message.Length);
            _ = bcMlDsaSigner.GenerateSignature();
        }
        catch (InvalidOperationException)
        {
            bcMlDsaSignerNeedsReinit = true;
        }

        bcMlDsaVerifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: true);
        bcMlDsaVerifier.Init(forSigning: false, bcMlDsaPub);
        bcMlDsaVerifier.BlockUpdate(message, 0, message.Length);
        if (!bcMlDsaVerifier.VerifySignature(mlDsaSignature))
        {
            throw new InvalidOperationException("ML-DSA-65 BouncyCastle verification failed on HeroCrypt signature.");
        }

        if (!mlDsaPublicHandle.Verify(message, bcMlDsaSig1))
        {
            throw new InvalidOperationException("ML-DSA-65 HeroCrypt verification failed on BouncyCastle signature.");
        }

        try
        {
            bcMlDsaVerifier.BlockUpdate(message, 0, message.Length);
            _ = bcMlDsaVerifier.VerifySignature(mlDsaSignature);
        }
        catch (InvalidOperationException)
        {
            bcMlDsaVerifierNeedsReinit = true;
        }

        // ML-KEM-768 setup & parity verification
        var mlKemSeed = new byte[64];
        rng.NextBytes(mlKemSeed);
        mlKemKeyPair = mlKemCore.ImportPrivateSeed(MLKemCore.SecurityLevel.MLKem768, mlKemSeed);
        mlKemPublicKey = mlKemKeyPair.ExportEncapsulationKey();
        mlKemPublicHandle = mlKemCore.ImportEncapsulationKey(MLKemCore.SecurityLevel.MLKem768, mlKemPublicKey);
        mlKemCiphertext = new byte[mlKemKeyPair.CiphertextSizeInBytes];
        mlKemSharedSecret = new byte[mlKemKeyPair.SharedSecretSizeInBytes];
        mlKemCore.Encapsulate(MLKemCore.SecurityLevel.MLKem768, mlKemPublicKey, mlKemCiphertext, mlKemSharedSecret);

        var bcMlKemPriv = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, mlKemSeed);
        var bcMlKemPub = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, mlKemPublicKey);
        AssertBytesEqual(mlKemPublicKey, bcMlKemPriv.GetPublicKey().GetEncoded(), "ML-KEM-768 public key");

        bcMlKemEncap = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        bcMlKemEncap.Init(new ParametersWithRandom(bcMlKemPub, new SecureRandom()));
        bcMlKemDecap = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        bcMlKemDecap.Init(bcMlKemPriv);
        bcMlKemCtOutput = new byte[mlKemKeyPair.CiphertextSizeInBytes];
        bcMlKemSsOutput = new byte[mlKemKeyPair.SharedSecretSizeInBytes];

        bcMlKemDecap.Decapsulate(mlKemCiphertext, 0, mlKemCiphertext.Length, bcMlKemSsOutput, 0, bcMlKemSsOutput.Length);
        AssertBytesEqual(mlKemSharedSecret, bcMlKemSsOutput, "ML-KEM-768 BouncyCastle decap");
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        aesGcmHandle.Dispose();
        ed25519PrivateHandle.Dispose();
        ed25519PublicHandle.Dispose();
        ed448PrivateHandle.Dispose();
        ed448PublicHandle.Dispose();
        bclAesGcm.Dispose();
        bclChaCha.Dispose();
        ecdsaPrivateHandle.Dispose();
        ecdsaPublicHandle.Dispose();
        bclEcdsa.Dispose();
        rsaPrivateHandle.Dispose();
        rsaPublicHandle.Dispose();
        bclRsa.Dispose();
        mlDsaPrivateHandle.Dispose();
        mlDsaPublicHandle.Dispose();
        mlDsaKeyPair.Dispose();
        mlKemPublicHandle.Dispose();
        mlKemKeyPair.Dispose();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // AEAD (1024 B payload, 16 B AAD)
    // ─────────────────────────────────────────────────────────────────────────

    [Benchmark]
    public bool AesGcmEncrypt_HeroCrypt() =>
        aesGcmHandle.TryEncrypt(aeadOutput, tagOutput, aeadPlaintext, nonce12, aad);

    [Benchmark]
    public int AesGcmEncrypt_Bcl()
    {
        bclAesGcm.Encrypt(nonce12, aeadPlaintext, aeadOutput, tagOutput, aad);
        return aeadOutput.Length;
    }

    [Benchmark]
    public int AesGcmEncrypt_BouncyCastle()
    {
        bcGcmToggle = !bcGcmToggle;
        bcAesGcm.Init(forEncryption: true, bcGcmToggle ? bcAeadParams : bcAeadParamsAlt);
        var len = bcAesGcm.ProcessBytes(aeadPlaintext, 0, aeadPlaintext.Length, bcCombinedOutput, 0);
        return len + bcAesGcm.DoFinal(bcCombinedOutput, len);
    }

    [Benchmark]
    public bool AesGcmDecrypt_HeroCrypt() =>
        aesGcmHandle.TryDecrypt(aeadOutput, aesGcmCiphertext, aesGcmTag, nonce12, aad);

    [Benchmark]
    public int AesGcmDecrypt_Bcl()
    {
        bclAesGcm.Decrypt(nonce12, aesGcmCiphertext, aesGcmTag, aeadOutput, aad);
        return aeadOutput.Length;
    }

    [Benchmark]
    public int AesGcmDecrypt_BouncyCastle()
    {
        bcAesGcm.Init(forEncryption: false, bcAeadParams);
        var len = bcAesGcm.ProcessBytes(aesGcmCombined, 0, aesGcmCombined.Length, bcDecryptOutput, 0);
        return len + bcAesGcm.DoFinal(bcDecryptOutput, len);
    }

    [Benchmark]
    public bool ChaCha20Poly1305Encrypt_HeroCrypt() =>
        Crypto.TryEncryptChaCha20Poly1305(aeadOutput, tagOutput, aeadPlaintext, key32, nonce12, aad);

    [Benchmark]
    public int ChaCha20Poly1305Encrypt_Bcl()
    {
        bclChaCha.Encrypt(nonce12, aeadPlaintext, aeadOutput, tagOutput, aad);
        return aeadOutput.Length;
    }

    [Benchmark]
    public int ChaCha20Poly1305Encrypt_BouncyCastle()
    {
        bcChaChaToggle = !bcChaChaToggle;
        bcChaCha.Init(forEncryption: true, bcChaChaToggle ? bcAeadParams : bcAeadParamsAlt);
        var len = bcChaCha.ProcessBytes(aeadPlaintext, 0, aeadPlaintext.Length, bcCombinedOutput, 0);
        return len + bcChaCha.DoFinal(bcCombinedOutput, len);
    }

    [Benchmark]
    public bool ChaCha20Poly1305Decrypt_HeroCrypt() =>
        Crypto.TryDecryptChaCha20Poly1305(aeadOutput, chaChaCiphertext, chaChaTag, key32, nonce12, aad);

    [Benchmark]
    public int ChaCha20Poly1305Decrypt_Bcl()
    {
        bclChaCha.Decrypt(nonce12, chaChaCiphertext, chaChaTag, aeadOutput, aad);
        return aeadOutput.Length;
    }

    [Benchmark]
    public int ChaCha20Poly1305Decrypt_BouncyCastle()
    {
        bcChaCha.Init(forEncryption: false, bcAeadParams);
        var len = bcChaCha.ProcessBytes(chaChaCombined, 0, chaChaCombined.Length, bcDecryptOutput, 0);
        return len + bcChaCha.DoFinal(bcDecryptOutput, len);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Hashing (1024 B payload)
    // ─────────────────────────────────────────────────────────────────────────

    [Benchmark]
    public int Sha256_HeroCrypt()
    {
        _ = Crypto.TryHashSha256(hashPayload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Sha256_Bcl()
    {
        _ = SHA256.TryHashData(hashPayload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Sha256_BouncyCastle()
    {
        bcSha256.BlockUpdate(hashPayload, 0, hashPayload.Length);
        return bcSha256.DoFinal(digest32, 0);
    }

    [Benchmark]
    public int Blake2b_HeroCrypt()
    {
        _ = Crypto.TryHashBlake2b(hashPayload, digest64, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Blake2b_BouncyCastle()
    {
        bcBlake2b.BlockUpdate(hashPayload, 0, hashPayload.Length);
        return bcBlake2b.DoFinal(digest64, 0);
    }

    [Benchmark]
    public int Blake3_HeroCrypt()
    {
        _ = Crypto.TryHashBlake3(hashPayload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Blake3_BouncyCastle()
    {
        bcBlake3.BlockUpdate(hashPayload, 0, hashPayload.Length);
        return bcBlake3.DoFinal(digest32, 0);
    }

    [Benchmark]
    public int Sha3_256_HeroCrypt()
    {
        _ = Crypto.TryHashSha3_256(hashPayload, digest32, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Sha3_256_BouncyCastle()
    {
        bcSha3_256.BlockUpdate(hashPayload, 0, hashPayload.Length);
        return bcSha3_256.DoFinal(digest32, 0);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Signatures (256 B message)
    // ─────────────────────────────────────────────────────────────────────────

    [Benchmark]
    public int Ed25519Sign_HeroCrypt()
    {
        _ = ed25519PrivateHandle.TrySign(message, ed25519SigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public byte[] Ed25519Sign_BouncyCastle()
    {
        bcEd25519Signer.BlockUpdate(message, 0, message.Length);
        return bcEd25519Signer.GenerateSignature();
    }

    [Benchmark]
    public bool Ed25519Verify_HeroCrypt() =>
        ed25519PublicHandle.Verify(message, ed25519Signature);

    [Benchmark]
    public bool Ed25519Verify_BouncyCastle()
    {
        bcEd25519Verifier.BlockUpdate(message, 0, message.Length);
        return bcEd25519Verifier.VerifySignature(ed25519Signature);
    }

    [Benchmark]
    public int Ed448Sign_HeroCrypt()
    {
        _ = ed448PrivateHandle.TrySign(message, ed448SigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public byte[] Ed448Sign_BouncyCastle()
    {
        bcEd448Signer.BlockUpdate(message, 0, message.Length);
        return bcEd448Signer.GenerateSignature();
    }

    [Benchmark]
    public bool Ed448Verify_HeroCrypt() =>
        ed448PublicHandle.Verify(message, ed448Signature);

    [Benchmark]
    public bool Ed448Verify_BouncyCastle()
    {
        bcEd448Verifier.BlockUpdate(message, 0, message.Length);
        return bcEd448Verifier.VerifySignature(ed448Signature);
    }

    [Benchmark]
    public int EcdsaP256Sign_HeroCrypt()
    {
        _ = ecdsaPrivateHandle.TrySign(message, ecdsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int EcdsaP256Sign_Bcl()
    {
        _ = bclEcdsa.TrySignData(message, ecdsaSigOutput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool EcdsaP256Verify_HeroCrypt() =>
        ecdsaPublicHandle.Verify(message, ecdsaSignature);

    [Benchmark]
    public bool EcdsaP256Verify_Bcl() =>
        bclEcdsa.VerifyData(message, ecdsaSignature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    [Benchmark]
    public int Rsa2048Sign_HeroCrypt()
    {
        _ = rsaPrivateHandle.TrySign(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, rsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int Rsa2048Sign_Bcl()
    {
        _ = bclRsa.TrySignData(message, rsaSigOutput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public bool Rsa2048Verify_HeroCrypt() =>
        rsaPublicHandle.Verify(message, rsaSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    [Benchmark]
    public bool Rsa2048Verify_Bcl() =>
        bclRsa.VerifyData(message, rsaSignature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    [Benchmark]
    public int MLDsa65Sign_HeroCrypt()
    {
        _ = mlDsaPrivateHandle.TrySign(message, mlDsaSigOutput, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public byte[] MLDsa65Sign_BouncyCastle()
    {
        if (bcMlDsaSignerNeedsReinit)
        {
            bcMlDsaSigner.Init(forSigning: true, bcMlDsaPriv);
        }

        bcMlDsaSigner.BlockUpdate(message, 0, message.Length);
        return bcMlDsaSigner.GenerateSignature();
    }

    [Benchmark]
    public bool MLDsa65Verify_HeroCrypt() =>
        mlDsaPublicHandle.Verify(message, mlDsaSignature);

    [Benchmark]
    public bool MLDsa65Verify_BouncyCastle()
    {
        if (bcMlDsaVerifierNeedsReinit)
        {
            bcMlDsaVerifier.Init(forSigning: false, bcMlDsaPub);
        }

        bcMlDsaVerifier.BlockUpdate(message, 0, message.Length);
        return bcMlDsaVerifier.VerifySignature(mlDsaSignature);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Post-Quantum KEM (ML-KEM-768)
    // ─────────────────────────────────────────────────────────────────────────

    [Benchmark]
    public int MLKem768Encap_HeroCrypt()
    {
        mlKemPublicHandle.Encapsulate(mlKemCiphertext, mlKemSharedSecret);
        return mlKemSharedSecret.Length;
    }

    [Benchmark]
    public int MLKem768Encap_BouncyCastle()
    {
        bcMlKemEncap.Encapsulate(bcMlKemCtOutput, 0, bcMlKemCtOutput.Length, bcMlKemSsOutput, 0, bcMlKemSsOutput.Length);
        return bcMlKemSsOutput.Length;
    }

    [Benchmark]
    public int MLKem768Decap_HeroCrypt()
    {
        _ = mlKemKeyPair.TryDecapsulate(mlKemCiphertext, mlKemSharedSecret, out var bytesWritten);
        return bytesWritten;
    }

    [Benchmark]
    public int MLKem768Decap_BouncyCastle()
    {
        bcMlKemDecap.Decapsulate(mlKemCiphertext, 0, mlKemCiphertext.Length, bcMlKemSsOutput, 0, bcMlKemSsOutput.Length);
        return bcMlKemSsOutput.Length;
    }

    private static void AssertBytesEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string label)
    {
        if (!expected.SequenceEqual(actual))
        {
            throw new InvalidOperationException($"Cross-implementation mismatch in {label}.");
        }
    }
}
