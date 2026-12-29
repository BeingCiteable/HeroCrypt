using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using HeroCrypt;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Ecies;
using HeroCrypt.Primitives.Hpke;
using HeroCrypt.Primitives.OpenPgp;
using HeroCrypt.Protocols.HdWallet;
using HeroCrypt.Protocols.SecretSharing;
using HeroCrypt.Security;

// This runs on .NET 10 while loading the library's *netstandard2.1* assembly.
var assembly = typeof(SecureMemoryOperations).Assembly;
string? targetFramework = assembly.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName;
if (targetFramework != ".NETStandard,Version=v2.1")
{
    throw new InvalidOperationException("Unexpected HeroCrypt target: " + targetFramework);
}

static void VerifyTrue(string name, bool condition)
{
    if (!condition)
    {
        throw new InvalidOperationException($"{name} failed.");
    }
}

static void VerifyHex(string name, byte[] actual, string expectedHex)
{
    var actualHex = Convert.ToHexString(actual);
    if (!string.Equals(actualHex, expectedHex, StringComparison.Ordinal))
    {
        throw new InvalidOperationException($"{name} mismatch: expected {expectedHex}, got {actualHex}.");
    }
}

// 1. SecureMemoryOperations.SecureClear (array and span slice isolation).
byte[] data = Enumerable.Repeat((byte)0xA5, 1024).ToArray();
SecureMemoryOperations.SecureClear(data);
VerifyTrue("SecureClear(byte[])", data.All(value => value == 0));

byte[] segment = Enumerable.Repeat((byte)0x5A, 20).ToArray();
SecureMemoryOperations.SecureClear(segment.AsSpan(4, 12));
VerifyTrue(
    "SecureClear(Span<byte> slice)",
    segment.Take(4).All(value => value == 0x5A)
    && segment.Skip(4).Take(12).All(value => value == 0)
    && segment.Skip(16).All(value => value == 0x5A));

// 2. PBKDF2-SHA256 (short salt < 8B and >= 8B salt), PBKDF2-SHA512, and Scrypt RFC 7914 Vectors 1 & 2.
using (var pbkdf2Sha256Short = HeroCryptBuilder.Pbkdf2()
    .WithPassword("password")
    .WithSalt(Encoding.UTF8.GetBytes("salt"))
    .WithIterations(1)
    .WithOutputLength(32)
    .WithHashAlgorithm(HashAlgorithmName.SHA256)
    .AllowWeakParameters())
{
    VerifyHex(
        "PBKDF2-SHA256 (c=1, short salt)",
        pbkdf2Sha256Short.DeriveKey(),
        "120FB6CFFCF8B32C43E7225256C4F837A86548C92CCC35480805987CB70BE17B");
}

using (var pbkdf2Sha256Long = HeroCryptBuilder.Pbkdf2()
    .WithPassword("passwordPASSWORDpassword")
    .WithSalt(Encoding.UTF8.GetBytes("saltSALTsaltSALTsaltSALTsaltSALTsalt"))
    .WithIterations(4096)
    .WithOutputLength(32)
    .WithHashAlgorithm(HashAlgorithmName.SHA256)
    .AllowWeakParameters())
{
    VerifyHex(
        "PBKDF2-SHA256 (c=4096, 36-byte salt)",
        pbkdf2Sha256Long.DeriveKey(),
        "348C89DBCBD32B2F32D814B8116E84CF2B17347EBC1800181C4E2A1FB8DD53E1");
}

using (var pbkdf2Sha512 = HeroCryptBuilder.Pbkdf2()
    .WithPassword("password")
    .WithSalt(Encoding.UTF8.GetBytes("salt"))
    .WithIterations(1)
    .WithOutputLength(64)
    .WithHashAlgorithm(HashAlgorithmName.SHA512)
    .AllowWeakParameters())
{
    VerifyHex(
        "PBKDF2-SHA512 (c=1)",
        pbkdf2Sha512.DeriveKey(),
        "867F70CF1ADE02CFF3752599A3A53DC4AF34C7A669815AE5D513554E1C8CF252C02D470A285A0501BAD999BFE943C08F050235D7D68B1DA55E63F73B60A57FCE");
}

using (var scryptVec1 = HeroCryptBuilder.Scrypt()
    .WithPassword((byte[])[])
    .WithSalt((byte[])[])
    .WithN(16)
    .WithR(1)
    .WithP(1)
    .WithOutputLength(64))
{
    VerifyHex(
        "Scrypt RFC 7914 Vector 1",
        scryptVec1.DeriveKey(),
        "77D6576238657B203B19CA42C18A0497F16B4844E3074AE8DFDFFA3FEDE21442FCD0069DED0948F8326A753A0FC81F17E8D3E0FB2E0D3628CF35E20C38D18906");
}

using (var scryptVec2 = HeroCryptBuilder.Scrypt()
    .WithPassword("password")
    .WithSalt(Encoding.UTF8.GetBytes("NaCl"))
    .WithN(1024)
    .WithR(8)
    .WithP(16)
    .WithOutputLength(64))
{
    VerifyHex(
        "Scrypt RFC 7914 Vector 2",
        scryptVec2.DeriveKey(),
        "FDBABE1C9D3472007856E7190D01E9FE7C6AD7CBC8237830E77376634B3731622EAF30D92E22A3886FF109279D9830DAC727AFB94A83EE6D8360CBDFA2CC0640");
}

// 3. CryptoKeyGenerator & CryptoSignatures: RSA (RS256/PS256), ECDSA (ES256/ES384/ES512 PKCS#8 + SEC1), Ed25519 (32B/64B/RFC 8410).
byte[] message = Encoding.UTF8.GetBytes("HeroCrypt netstandard2.1 consumer verification");
byte[] tamperedMessage = Encoding.UTF8.GetBytes("HeroCrypt netstandard2.1 consumer tampered");

var (rsaPkcs8, rsaSpki) = CryptoKeyGenerator.GenerateRsaKeyPair(2048);
byte[] rs256Sig = CryptoSignatures.SignRsa(rsaPkcs8, message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
VerifyTrue("RS256 verify valid", CryptoSignatures.VerifyRsa(rsaSpki, message, rs256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
VerifyTrue("RS256 reject tampered", !CryptoSignatures.VerifyRsa(rsaSpki, tamperedMessage, rs256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

byte[] ps256Sig = CryptoSignatures.SignRsa(rsaPkcs8, message, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
VerifyTrue("PS256 verify valid", CryptoSignatures.VerifyRsa(rsaSpki, message, ps256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
VerifyTrue("PS256 reject tampered", !CryptoSignatures.VerifyRsa(rsaSpki, tamperedMessage, ps256Sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));

foreach ((int curveBits, int expectedSigLen, string joseAlg) in new[]
{
    (256, 64, "ES256"),
    (384, 96, "ES384"),
    (521, 132, "ES512")
})
{
    var (ecPkcs8, ecSpki) = CryptoKeyGenerator.GenerateEcdsaKeyPair(curveBits);
    byte[] ecPkcs8Sig = CryptoSignatures.SignEcdsa(ecPkcs8, message, curveBits);
    VerifyTrue($"{joseAlg} PKCS#8 sig length", ecPkcs8Sig.Length == expectedSigLen);
    VerifyTrue($"{joseAlg} PKCS#8 verify valid", CryptoSignatures.VerifyEcdsa(ecSpki, message, ecPkcs8Sig, curveBits));
    VerifyTrue($"{joseAlg} PKCS#8 reject tampered", !CryptoSignatures.VerifyEcdsa(ecSpki, tamperedMessage, ecPkcs8Sig, curveBits));

    using var ecdsaHost = ECDsa.Create();
    ecdsaHost.ImportPkcs8PrivateKey(ecPkcs8, out _);
    byte[] ecSec1 = ecdsaHost.ExportECPrivateKey();
    byte[] ecSec1Sig = CryptoSignatures.SignEcdsa(ecSec1, message, curveBits);
    VerifyTrue($"{joseAlg} SEC1 sig length", ecSec1Sig.Length == expectedSigLen);
    VerifyTrue($"{joseAlg} SEC1 verify valid", CryptoSignatures.VerifyEcdsa(ecSpki, message, ecSec1Sig, curveBits));
    VerifyTrue($"{joseAlg} SEC1 reject tampered", !CryptoSignatures.VerifyEcdsa(ecSpki, tamperedMessage, ecSec1Sig, curveBits));
}

// Ed25519 generated key pair: 32-byte seed, 64-byte expanded key, and RFC 8410 DER PKCS#8 / SPKI.
var (edSeed, edPub) = CryptoKeyGenerator.GenerateEd25519KeyPair();
byte[] edExpanded = [.. edSeed, .. edPub];
byte[] edPkcs8Prefix = Convert.FromHexString("302E020100300506032B657004220420");
byte[] edSpkiPrefix = Convert.FromHexString("302A300506032B6570032100");
byte[] edPkcs8 = [.. edPkcs8Prefix, .. edSeed];
byte[] edSpki = [.. edSpkiPrefix, .. edPub];

byte[] edSig32 = CryptoSignatures.SignEd25519(edSeed, message);
byte[] edSig64 = CryptoSignatures.SignEd25519(edExpanded, message);
byte[] edSigPkcs8 = CryptoSignatures.SignEd25519(edPkcs8, message);
VerifyTrue("Ed25519 32B/64B deterministic match", edSig32.SequenceEqual(edSig64));
VerifyTrue("Ed25519 32B/PKCS#8 deterministic match", edSig32.SequenceEqual(edSigPkcs8));
VerifyTrue("Ed25519 verify raw SPKI", CryptoSignatures.VerifyEd25519(edPub, message, edSig32));
VerifyTrue("Ed25519 verify RFC 8410 SPKI", CryptoSignatures.VerifyEd25519(edSpki, message, edSigPkcs8));
VerifyTrue("Ed25519 reject tampered", !CryptoSignatures.VerifyEd25519(edSpki, tamperedMessage, edSig32));

// Ed25519 RFC 8032 Section 7.1 Test Vector 1 (empty message).
byte[] rfc8032Seed = Convert.FromHexString("9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60");
byte[] rfc8032Pub = Convert.FromHexString("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A");
byte[] rfc8032Pkcs8 = [.. edPkcs8Prefix, .. rfc8032Seed];
byte[] rfc8032Spki = [.. edSpkiPrefix, .. rfc8032Pub];
const string Rfc8032SigHex =
    "E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E065224901555FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B";
VerifyHex("Ed25519 RFC 8032 Vector 1 (PKCS#8)", CryptoSignatures.SignEd25519(rfc8032Pkcs8, []), Rfc8032SigHex);
VerifyTrue(
    "Ed25519 RFC 8032 Vector 1 verify (SPKI)",
    CryptoSignatures.VerifyEd25519(rfc8032Spki, [], Convert.FromHexString(Rfc8032SigHex)));

// 4. Managed netstandard2.1 protocols: Bip39Mnemonic, Bip32HdWallet, ShamirSecretSharing.
var bip39 = new Bip39Mnemonic();
byte[] zeroEntropy = new byte[16];
string mnemonic = bip39.GenerateMnemonic(zeroEntropy);
const string ExpectedMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
VerifyTrue("BIP39 GenerateMnemonic", mnemonic == ExpectedMnemonic);
VerifyTrue("BIP39 ValidateMnemonic", bip39.ValidateMnemonic(mnemonic));
VerifyTrue("BIP39 MnemonicToEntropy round-trip", bip39.MnemonicToEntropy(mnemonic).SequenceEqual(zeroEntropy));
byte[] bip39Seed = bip39.MnemonicToSeed(mnemonic, "TREZOR");
VerifyHex(
    "BIP39 MnemonicToSeed (TREZOR)",
    bip39Seed,
    "C55257C360C07C72029AEBC1B53C05ED0362ADA38EAD3E3E9EFA3708E53495531F09A6987599D18264C1E1C92F2CF141630C7A3C4AB7C81B2F001698E7463B04");

var bip32 = new Bip32HdWallet();
var masterKey = bip32.GenerateMasterKey(bip39Seed);
var derivedKey = bip32.DerivePath(masterKey, "m/44'/0'/0'/0/0");
VerifyTrue("BIP32 derived key is private 32B", derivedKey.IsPrivate && derivedKey.Key.Length == 32);
VerifyTrue("BIP32 derived chain code is 32B", derivedKey.ChainCode.Length == 32);
VerifyTrue("BIP32 derived depth is 5", derivedKey.Depth == 5);
derivedKey.Clear();
masterKey.Clear();
SecureMemoryOperations.SecureClear(bip39Seed);

var shamir = new ShamirSecretSharing();
byte[] secret = Encoding.UTF8.GetBytes("HeroCrypt-SSS-ns21-secret");
ShamirSecretSharing.Share[] shares = shamir.Split(secret, threshold: 3, shareCount: 5);
VerifyTrue("Shamir split count", shares.Length == 5);
ShamirSecretSharing.Share[] subset = [shares[0], shares[2], shares[4]];
byte[] reconstructed = shamir.Reconstruct(subset, threshold: 3);
VerifyTrue("Shamir reconstruct match", reconstructed.SequenceEqual(secret));
VerifyTrue("Shamir verify match", shamir.Verify(subset, secret, threshold: 3));
SecureMemoryOperations.SecureClear(reconstructed);
foreach (var share in shares)
{
    SecureMemoryOperations.SecureClear(share.Data);
}

// 5. Portable AES-GCM (128/192/256-bit): NIST SP 800-38D KATs, round-trip, and tamper rejection.
{
    // NIST SP 800-38D Test Case 4 (AES-128) & Test Case 16 (AES-256)
    byte[] nistPt = Convert.FromHexString("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    byte[] nistAad = Convert.FromHexString("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    byte[] nistIv = Convert.FromHexString("cafebabefacedbaddecaf888");

    byte[] nistKey128 = Convert.FromHexString("feffe9928665731c6d6a8f9467308308");
    byte[] ct128 = new byte[nistPt.Length];
    byte[] tag128 = new byte[16];
    VerifyTrue("AES-128-GCM KAT encrypt", CryptoAead.TryEncryptAesGcm(ct128, tag128, nistPt, nistKey128, nistIv, nistAad));
    VerifyHex("AES-128-GCM KAT ciphertext", ct128, "42831EC2217774244B7221B784D0D49CE3AA212F2C02A4E035C17E2329ACA12E21D514B25466931C7D8F6A5AAC84AA051BA30B396A0AAC973D58E091");
    VerifyHex("AES-128-GCM KAT tag", tag128, "5BC94FBC3221A5DB94FAE95AE7121A47");

    byte[] nistKey256 = Convert.FromHexString("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    byte[] ct256 = new byte[nistPt.Length];
    byte[] tag256 = new byte[16];
    VerifyTrue("AES-256-GCM KAT encrypt", CryptoAead.TryEncryptAesGcm(ct256, tag256, nistPt, nistKey256, nistIv, nistAad));
    VerifyHex("AES-256-GCM KAT ciphertext", ct256, "522DC1F099567D07F47F37A32A84427D643A8CDCBFE5C0C97598A2BD2555D1AA8CB08E48590DBB3DA7B08B1056828838C5F61E6393BA7A0ABCC9F662");
    VerifyHex("AES-256-GCM KAT tag", tag256, "76FC6ECE0F4E1768CDDF8853BB2D551B");

    foreach (int keySize in new[] { 16, 24, 32 })
    {
        byte[] aesKey = RandomNumberGenerator.GetBytes(keySize);
        byte[] aesNonce = RandomNumberGenerator.GetBytes(12);
        byte[] aesAad = Encoding.UTF8.GetBytes($"HeroCrypt-ns21-AAD-{keySize * 8}");
        byte[] aesPt = Encoding.UTF8.GetBytes($"HeroCrypt netstandard2.1 AES-{keySize * 8}-GCM round-trip payload!");

        using var enc = HeroCryptBuilder.AesGcm()
            .WithKey(aesKey)
            .WithNonce(aesNonce)
            .WithAssociatedData(aesAad);
        byte[] aesCtWithTag = enc.Encrypt(aesPt);

        using var dec = HeroCryptBuilder.AesGcm()
            .WithKey(aesKey)
            .WithNonce(aesNonce)
            .WithAssociatedData(aesAad);
        byte[] aesDec = dec.Decrypt(aesCtWithTag);
        VerifyTrue($"AES-{keySize * 8}-GCM builder round-trip", aesDec.SequenceEqual(aesPt));

        // Tamper rejection via CryptoAead (must return false and zero output buffer)
        byte[] badTag = aesCtWithTag[^16..];
        badTag[0] ^= 0x01;
        byte[] outPt = Enumerable.Repeat((byte)0xCC, aesPt.Length).ToArray();
        bool tamperOk = CryptoAead.TryDecryptAesGcm(outPt, aesCtWithTag.AsSpan(0, aesPt.Length), badTag, aesKey, aesNonce, aesAad);
        VerifyTrue($"AES-{keySize * 8}-GCM tamper rejected", !tamperOk && outPt.All(b => b == 0));

        // Tamper rejection via builder (must throw CryptographicException)
        byte[] tamperedCtWithTag = (byte[])aesCtWithTag.Clone();
        tamperedCtWithTag[0] ^= 0x80;
        bool threw = false;
        try
        {
            _ = dec.Decrypt(tamperedCtWithTag);
        }
        catch (CryptographicException)
        {
            threw = true;
        }
        VerifyTrue($"AES-{keySize * 8}-GCM builder tamper throws", threw);
    }
}

// 6. Portable HPKE (all 4 suites: X25519+ChaCha20-Poly1305, X25519+AES-128-GCM, X25519+AES-256-GCM, P-256+AES-128-GCM).
{
    byte[] hpkeInfo = Convert.FromHexString("4f6465206f6e2061204772656369616e2055726e");
    byte[] hpkePt = Convert.FromHexString("4265617574792069732074727574682c20747275746820626561757479");
    byte[] hpkeAad0 = Convert.FromHexString("436f756e742d30");

    // RFC 9180 Appendix A.1.1: X25519 + AES-128-GCM OpenBase KAT
    using (var hpkeA11 = HpkeBuilder.Create()
        .WithX25519Aes128Gcm()
        .WithInfo(hpkeInfo)
        .WithAssociatedData(hpkeAad0)
        .WithRecipientPrivateKey(Convert.FromHexString("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")))
    {
        byte[] opened = hpkeA11.Open(
            Convert.FromHexString("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"),
            Convert.FromHexString("f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"));
        VerifyTrue("HPKE RFC 9180 A.1.1 (X25519+AES-128-GCM) KAT", opened.SequenceEqual(hpkePt));
    }

    // RFC 9180 Appendix A.2.1: X25519 + ChaCha20-Poly1305 OpenBase KAT
    using (var hpkeA21 = HpkeBuilder.Create()
        .WithX25519ChaCha20Poly1305()
        .WithInfo(hpkeInfo)
        .WithAssociatedData(hpkeAad0)
        .WithRecipientPrivateKey(Convert.FromHexString("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")))
    {
        byte[] opened = hpkeA21.Open(
            Convert.FromHexString("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"),
            Convert.FromHexString("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"));
        VerifyTrue("HPKE RFC 9180 A.2.1 (X25519+ChaCha20-Poly1305) KAT", opened.SequenceEqual(hpkePt));
    }

    // RFC 9180 Appendix A.3.1: P-256 + AES-128-GCM OpenBase KAT
    using (var hpkeA31 = HpkeBuilder.Create()
        .WithP256Aes128Gcm()
        .WithInfo(hpkeInfo)
        .WithAssociatedData(hpkeAad0)
        .WithRecipientPrivateKey(Convert.FromHexString("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2")))
    {
        byte[] enc = Convert.FromHexString(
            "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325a" +
            "c98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4");
        byte[] ct = Convert.FromHexString("5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434");
        byte[] opened = hpkeA31.Open(enc, ct);
        VerifyTrue("HPKE RFC 9180 A.3.1 (P-256+AES-128-GCM) KAT", opened.SequenceEqual(hpkePt));
    }

    // Round-trip all 4 HPKE ciphersuites on netstandard2.1
    foreach ((string suiteName, HpkeCipherSuite suite) in new[]
    {
        ("X25519+ChaCha20-Poly1305", HpkeCipherSuite.X25519HkdfSha256ChaCha20Poly1305),
        ("X25519+AES-128-GCM", HpkeCipherSuite.X25519HkdfSha256Aes128Gcm),
        ("X25519+AES-256-GCM", HpkeCipherSuite.X25519HkdfSha256Aes256Gcm),
        ("P-256+AES-128-GCM", HpkeCipherSuite.P256HkdfSha256Aes128Gcm)
    })
    {
        using var hpke = HpkeBuilder.Create()
            .WithSuite(suite)
            .WithInfo("HeroCrypt-ns21-HPKE")
            .WithAssociatedData($"AAD-{suiteName}");
        using var recipientKeys = hpke.GenerateKeyPair();
        byte[] payload = Encoding.UTF8.GetBytes($"HPKE {suiteName} on netstandard2.1");

        var sealedResult = hpke.WithRecipientPublicKey(recipientKeys.PublicKey).Seal(payload);
        byte[] opened = hpke.WithRecipientPrivateKey(recipientKeys.PrivateKey).Open(sealedResult.EncapsulatedKey, sealedResult.Ciphertext);
        VerifyTrue($"HPKE {suiteName} round-trip", opened.SequenceEqual(payload));
    }
}

// 7. Portable ECIES (P-256 and P-384) round-trip and tamper rejection.
foreach ((string curveName, EciesCurve curve) in new[]
{
    ("P-256", EciesCurve.P256),
    ("P-384", EciesCurve.P384)
})
{
    using var ecies = EciesBuilder.Create()
        .WithCurve(curve)
        .WithAssociatedData($"ECIES-AAD-{curveName}")
        .WithSharedInfo($"ECIES-INFO-{curveName}");
    using var keyPair = ecies.GenerateKeyPair();
    byte[] payload = Encoding.UTF8.GetBytes($"ECIES {curveName} round-trip on netstandard2.1!");

    var encrypted = ecies.WithRecipientPublicKey(keyPair.PublicKey).Encrypt(payload);
    byte[] decrypted = ecies.WithRecipientPrivateKey(keyPair.PrivateKey)
        .Decrypt(encrypted.Ciphertext, encrypted.EphemeralPublicKey, encrypted.Nonce);
    VerifyTrue($"ECIES {curveName} round-trip", decrypted.SequenceEqual(payload));

    byte[] tamperedCt = (byte[])encrypted.Ciphertext.Clone();
    tamperedCt[^1] ^= 0x01;
    bool threw = false;
    try
    {
        _ = ecies.Decrypt(tamperedCt, encrypted.EphemeralPublicKey, encrypted.Nonce);
    }
    catch (CryptographicException)
    {
        threw = true;
    }
    VerifyTrue($"ECIES {curveName} tamper rejected", threw);
}

// 8. Portable OpenPGP SEIPD v2 (AES-256-GCM) multi-chunk round-trip and tamper rejection.
{
    const string pgpPassphrase = "HeroCrypt-ns21-SEIPD-v2-passphrase";
    byte[] pgpPlaintext = RandomNumberGenerator.GetBytes(5000); // spans 2 chunks (default 4096B chunk size)

    using var pgpEnc = PgpMessageEncryptor.Create()
        .WithPassphrase(pgpPassphrase)
        .WithAes256()
        .WithAead(AeadAlgorithm.Gcm)
        .WithFileName("ns21-seipd-v2.bin");
    byte[] pgpEncrypted = pgpEnc.Encrypt(pgpPlaintext).ToArray();

    using var pgpDec = PgpMessageDecryptor.Create().WithMessagePassphrase(pgpPassphrase);
    var pgpDecrypted = pgpDec.Decrypt(pgpEncrypted);
    VerifyTrue("OpenPGP SEIPD v2 AES-256-GCM round-trip", pgpDecrypted.Data.Span.SequenceEqual(pgpPlaintext));

    byte[] tamperedPgp = (byte[])pgpEncrypted.Clone();
    tamperedPgp[^1] ^= 0xFF;
    VerifyTrue("OpenPGP SEIPD v2 tamper rejected", !pgpDec.TryDecrypt(tamperedPgp, out _, out _));
}

Console.WriteLine(JsonSerializer.Serialize(new
{
    source = "netstandard2.1 assembly on .NET 10 host",
    assemblyTargetFramework = targetFramework,
    assemblySha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(assembly.Location))),
    runtime = RuntimeInformation.FrameworkDescription,
    operatingSystem = RuntimeInformation.OSDescription,
    architecture = RuntimeInformation.ProcessArchitecture.ToString(),
    checks = new[]
    {
        "TargetFrameworkAttribute=.NETStandard,Version=v2.1",
        "SecureMemoryOperations.SecureClear(array+slice)",
        "PBKDF2-SHA256(short+long)+PBKDF2-SHA512+Scrypt(RFC7914-1,2)",
        "CryptoKeyGenerator+CryptoSignatures(RS256,PS256,ES256/384/512-PKCS8+SEC1,Ed25519-32B/64B/RFC8410)",
        "Bip39Mnemonic+Bip32HdWallet+ShamirSecretSharing",
        "ManagedAesGcm(NIST-SP800-38D-TC4+TC16,AES-128/192/256-roundtrip+tamper)",
        "HPKE(RFC9180-A1.1/A2.1/A3.1-KATs+all-4-suites-roundtrip)",
        "ECIES(P-256+P-384-roundtrip+tamper)",
        "OpenPGP-SEIPD-v2(AES-256-GCM-multichunk-roundtrip+tamper)"
    }
}, new JsonSerializerOptions { WriteIndented = true }));
