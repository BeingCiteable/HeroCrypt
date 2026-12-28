using System.Security.Cryptography;
using HeroCrypt.Operations.Internal;
using HeroCrypt.Primitives.AesCmac;
using HeroCrypt.Primitives.Ecdsa;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Primitives.Ed448;
using HeroCrypt.Primitives.Poly1305;
using HeroCrypt.Primitives.Rsa;
using HeroCrypt.Primitives.Secp256k1;
using HeroCrypt.Security;
#if NET10_0_OR_GREATER
using HeroCrypt.Primitives.MLDsa;
using HeroCrypt.Primitives.SlhDsa;
#endif

namespace HeroCrypt.Operations;

/// <summary>
/// Fluent builder for digital signature operations.
/// </summary>
/// <remarks>
/// <para>
/// This builder implements <see cref="IDisposable"/> to securely clear sensitive private key material
/// from memory when the builder is no longer needed. It is recommended to use this builder
/// within a <c>using</c> statement.
/// </para>
/// <para>
/// This class is thread-safe. All public methods can be safely called from multiple threads concurrently.
/// </para>
/// <example>
/// <para><b>Signing with Ed25519 (recommended):</b></para>
/// <code>
/// using var signer = HeroCryptBuilder.Sign()
///     .WithEd25519()
///     .WithPrivateKey(privateKey);
/// byte[] signature = signer.Sign(message);
/// </code>
/// </example>
/// <example>
/// <para><b>Creating HMAC-SHA256 message authentication code:</b></para>
/// <code>
/// using var signer = HeroCryptBuilder.Sign()
///     .WithHmacSha256()
///     .WithKey(sharedSecret);
/// string macHex = signer.SignToHex(data);
/// </code>
/// </example>
/// <example>
/// <para><b>Signing for blockchain (secp256k1):</b></para>
/// <code>
/// using var signer = HeroCryptBuilder.Sign()
///     .WithSecp256k1()
///     .WithPrivateKey(walletPrivateKey);
/// byte[] signature = signer.Sign(transactionHash);
/// </code>
/// </example>
/// </remarks>
public sealed class SignatureBuilder : IDisposable
{
    private readonly SyncLock syncLock = SyncLock.Create();
    private SignatureAlgorithm algorithm = SignatureAlgorithm.Ed25519;
    private SecurityPolicyOptions? securityPolicy;
    private byte[]? privateKey;
    private bool disposed;

    private void ThrowIfDisposed()
    {
#if NETSTANDARD
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(SignatureBuilder));
        }
#else
        ObjectDisposedException.ThrowIf(disposed, this);
#endif
    }

    private void ClearPrivateKey()
    {
        if (privateKey == null) return;
        SecureMemoryOperations.SecureClear(privateKey);
        privateKey = null;
    }

    /// <summary>
    /// Releases all resources used by this builder and securely clears sensitive private key material.
    /// </summary>
    public void Dispose()
    {
        using (syncLock.EnterScope())
        {
            if (disposed) return;
            ClearPrivateKey();
            disposed = true;
        }
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Sets the signature algorithm to use.
    /// </summary>
    public SignatureBuilder WithAlgorithm(SignatureAlgorithm algorithm)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            this.algorithm = algorithm;
            return this;
        }
    }

    /// <summary>
    /// Sets the security policy for signature operations.
    /// </summary>
    public SignatureBuilder WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            securityPolicy = policy ?? throw new ArgumentNullException(nameof(policy));
            return this;
        }
    }

    // HMAC (Symmetric MAC)
    /// <summary>Use HMAC-SHA256 for signing.</summary>
    public SignatureBuilder WithHmacSha256() => WithAlgorithm(SignatureAlgorithm.HmacSha256);
    /// <summary>Use HMAC-SHA384 for signing.</summary>
    public SignatureBuilder WithHmacSha384() => WithAlgorithm(SignatureAlgorithm.HmacSha384);
    /// <summary>Use HMAC-SHA512 for signing.</summary>
    public SignatureBuilder WithHmacSha512() => WithAlgorithm(SignatureAlgorithm.HmacSha512);
    /// <summary>Use HMAC-SHA1 for signing (legacy compatibility only; blocked under Standard/Strict/Compliance policies).</summary>
    public SignatureBuilder WithHmacSha1() => WithAlgorithm(SignatureAlgorithm.HmacSha1);

    // AES-CMAC (Symmetric MAC)
    /// <summary>Use AES-CMAC with 128-bit key.</summary>
    public SignatureBuilder WithAesCmac128() => WithAlgorithm(SignatureAlgorithm.AesCmac128);
    /// <summary>Use AES-CMAC with 192-bit key.</summary>
    public SignatureBuilder WithAesCmac192() => WithAlgorithm(SignatureAlgorithm.AesCmac192);
    /// <summary>Use AES-CMAC with 256-bit key.</summary>
    public SignatureBuilder WithAesCmac256() => WithAlgorithm(SignatureAlgorithm.AesCmac256);

    // Poly1305 (One-time MAC)
    /// <summary>Use Poly1305 one-time authenticator.</summary>
    public SignatureBuilder WithPoly1305() => WithAlgorithm(SignatureAlgorithm.Poly1305);

    // RSA-PKCS#1 v1.5 Signatures
    /// <summary>Use RSA-PKCS#1 v1.5 with SHA-256 for signing.</summary>
    public SignatureBuilder WithRsaSha256() => WithAlgorithm(SignatureAlgorithm.RsaSha256);
    /// <summary>Use RSA-PKCS#1 v1.5 with SHA-384 for signing.</summary>
    public SignatureBuilder WithRsaSha384() => WithAlgorithm(SignatureAlgorithm.RsaSha384);
    /// <summary>Use RSA-PKCS#1 v1.5 with SHA-512 for signing.</summary>
    public SignatureBuilder WithRsaSha512() => WithAlgorithm(SignatureAlgorithm.RsaSha512);

    // RSA-PSS Signatures (Recommended)
    /// <summary>Use RSA-PSS with SHA-256 for signing (recommended over PKCS#1 v1.5).</summary>
    public SignatureBuilder WithRsaPssSha256() => WithAlgorithm(SignatureAlgorithm.RsaPssSha256);
    /// <summary>Use RSA-PSS with SHA-384 for signing.</summary>
    public SignatureBuilder WithRsaPssSha384() => WithAlgorithm(SignatureAlgorithm.RsaPssSha384);
    /// <summary>Use RSA-PSS with SHA-512 for signing.</summary>
    public SignatureBuilder WithRsaPssSha512() => WithAlgorithm(SignatureAlgorithm.RsaPssSha512);

    // ECDSA NIST Curves
    /// <summary>Use ECDSA P-256 with SHA-256 for signing.</summary>
    public SignatureBuilder WithEcdsaP256() => WithAlgorithm(SignatureAlgorithm.EcdsaP256Sha256);
    /// <summary>Use ECDSA P-384 with SHA-384 for signing.</summary>
    public SignatureBuilder WithEcdsaP384() => WithAlgorithm(SignatureAlgorithm.EcdsaP384Sha384);
    /// <summary>Use ECDSA P-521 with SHA-512 for signing.</summary>
    public SignatureBuilder WithEcdsaP521() => WithAlgorithm(SignatureAlgorithm.EcdsaP521Sha512);

    // ECDSA Blockchain Curves
    /// <summary>Use secp256k1 ECDSA for signing (Bitcoin, Ethereum).</summary>
    public SignatureBuilder WithSecp256k1() => WithAlgorithm(SignatureAlgorithm.Secp256k1);

    // EdDSA
    /// <summary>Use Ed25519 for signing (default, recommended).</summary>
    public SignatureBuilder WithEd25519() => WithAlgorithm(SignatureAlgorithm.Ed25519);
    /// <summary>Use Ed448 for signing (224-bit security, RFC 8032).</summary>
    public SignatureBuilder WithEd448() => WithAlgorithm(SignatureAlgorithm.Ed448);

#if NET10_0_OR_GREATER
    // ML-DSA Post-Quantum Signatures
    /// <summary>Use ML-DSA-44 post-quantum signature (128-bit security).</summary>
    public SignatureBuilder WithMLDsa44() => WithAlgorithm(SignatureAlgorithm.MLDsa44);
    /// <summary>Use ML-DSA-65 post-quantum signature (192-bit security).</summary>
    public SignatureBuilder WithMLDsa65() => WithAlgorithm(SignatureAlgorithm.MLDsa65);
    /// <summary>Use ML-DSA-87 post-quantum signature (256-bit security).</summary>
    public SignatureBuilder WithMLDsa87() => WithAlgorithm(SignatureAlgorithm.MLDsa87);

    // SLH-DSA Post-Quantum Signatures
    /// <summary>Use SLH-DSA-SHA2-128f post-quantum signature (fast, 128-bit security).</summary>
    public SignatureBuilder WithSlhDsaSha2_128f() => WithAlgorithm(SignatureAlgorithm.SlhDsaSha2_128f);
    /// <summary>Use SLH-DSA-SHA2-128s post-quantum signature (small, 128-bit security).</summary>
    public SignatureBuilder WithSlhDsaSha2_128s() => WithAlgorithm(SignatureAlgorithm.SlhDsaSha2_128s);
    /// <summary>Use SLH-DSA-SHA2-192f post-quantum signature (fast, 192-bit security).</summary>
    public SignatureBuilder WithSlhDsaSha2_192f() => WithAlgorithm(SignatureAlgorithm.SlhDsaSha2_192f);
    /// <summary>Use SLH-DSA-SHA2-192s post-quantum signature (small, 192-bit security).</summary>
    public SignatureBuilder WithSlhDsaSha2_192s() => WithAlgorithm(SignatureAlgorithm.SlhDsaSha2_192s);
    /// <summary>Use SLH-DSA-SHA2-256f post-quantum signature (fast, 256-bit security).</summary>
    public SignatureBuilder WithSlhDsaSha2_256f() => WithAlgorithm(SignatureAlgorithm.SlhDsaSha2_256f);
    /// <summary>Use SLH-DSA-SHA2-256s post-quantum signature (small, 256-bit security).</summary>
    public SignatureBuilder WithSlhDsaSha2_256s() => WithAlgorithm(SignatureAlgorithm.SlhDsaSha2_256s);
#endif

    /// <summary>
    /// Sets the private key for asymmetric signing algorithms (RSA, ECDSA, Ed25519, ML-DSA).
    /// </summary>
    /// <param name="privateKey">The private key bytes.</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <remarks>
    /// For symmetric MAC algorithms (HMAC, AES-CMAC, Poly1305), use <see cref="WithKey(byte[])"/> instead,
    /// which is semantically more appropriate as these use shared secret keys rather than asymmetric private keys.
    /// </remarks>
    public SignatureBuilder WithPrivateKey(byte[] privateKey)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearPrivateKey();
            this.privateKey = [.. privateKey];
            return this;
        }
    }

    /// <summary>
    /// Sets the private key for asymmetric signing algorithms (RSA, ECDSA, Ed25519, ML-DSA) from a read-only span.
    /// </summary>
    /// <param name="privateKey">The private key bytes. A copy is made internally.</param>
    /// <returns>This builder instance for method chaining.</returns>
    public SignatureBuilder WithPrivateKey(ReadOnlySpan<byte> privateKey)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearPrivateKey();
            this.privateKey = privateKey.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets the shared secret key for symmetric MAC algorithms (HMAC, AES-CMAC, Poly1305).
    /// </summary>
    /// <param name="key">The shared secret key bytes.</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <remarks>
    /// <para>
    /// This method is an alias for <see cref="WithPrivateKey(byte[])"/> but with semantics more appropriate
    /// for symmetric MACs where the key is a shared secret rather than a private key.
    /// </para>
    /// <para>
    /// Use this method when working with:
    /// </para>
    /// <list type="bullet">
    /// <item><description>HMAC-SHA256/384/512</description></item>
    /// <item><description>AES-CMAC-128/192/256</description></item>
    /// <item><description>Poly1305</description></item>
    /// </list>
    /// <para>
    /// For asymmetric signing (RSA, ECDSA, Ed25519, ML-DSA), use <see cref="WithPrivateKey(byte[])"/>.
    /// </para>
    /// </remarks>
    public SignatureBuilder WithKey(byte[] key) => WithPrivateKey(key);

    /// <summary>
    /// Sets the shared secret key for symmetric MAC algorithms (HMAC, AES-CMAC, Poly1305) from a read-only span.
    /// </summary>
    /// <param name="key">The shared secret key bytes. A copy is made internally.</param>
    /// <returns>This builder instance for method chaining.</returns>
    public SignatureBuilder WithKey(ReadOnlySpan<byte> key) => WithPrivateKey(key);

    /// <summary>
    /// Sets the shared secret key from a hexadecimal string for symmetric MAC algorithms.
    /// </summary>
    /// <param name="hexKey">The key as a hexadecimal string (case-insensitive).</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <exception cref="FormatException">Thrown if the string is not a valid hexadecimal string.</exception>
    /// <seealso cref="WithKeyFromBase64"/>
    /// <seealso cref="WithKeyFromBase64Url"/>
    public SignatureBuilder WithKeyFromHex(string hexKey)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromHexString(hexKey);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Sets the shared secret key from a Base64-encoded string for symmetric MAC algorithms.
    /// </summary>
    /// <param name="base64Key">The key as a Base64-encoded string.</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <exception cref="FormatException">Thrown if the string is not valid Base64.</exception>
    /// <seealso cref="WithKeyFromHex"/>
    /// <seealso cref="WithKeyFromBase64Url"/>
    public SignatureBuilder WithKeyFromBase64(string base64Key)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromBase64String(base64Key);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Sets the shared secret key from a URL-safe Base64-encoded string for symmetric MAC algorithms.
    /// </summary>
    /// <param name="base64UrlKey">The key as a URL-safe Base64-encoded string (with or without padding).</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <remarks>
    /// URL-safe Base64 uses '-' instead of '+', '_' instead of '/', and may omit padding '=' characters.
    /// This method accepts both padded and unpadded URL-safe Base64 strings.
    /// </remarks>
    /// <exception cref="FormatException">Thrown if the string is not valid URL-safe Base64.</exception>
    /// <seealso cref="WithKeyFromHex"/>
    /// <seealso cref="WithKeyFromBase64"/>
    public SignatureBuilder WithKeyFromBase64Url(string base64UrlKey)
    {
        ThrowIfDisposed();
        var keyBytes = TextEncodings.FromBase64Url(base64UrlKey);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Signs the data and returns the signature.
    /// </summary>
    public byte[] Sign(byte[] data)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            if (privateKey == null)
                throw new InvalidOperationException("Private key must be set using WithPrivateKey()");

            if (data is null)
                throw new ArgumentException("Data cannot be null.", nameof(data));
            InputValidator.ValidateByteArray(data, nameof(data), allowEmpty: true);
            InputValidator.ValidateByteArray(privateKey, nameof(privateKey));

            return SignInternal(data, privateKey, algorithm, SecurityPolicy.GetEffective(securityPolicy));
        }
    }

    /// <summary>
    /// Signs the provided span data and returns the signature.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <returns>The digital signature.</returns>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            if (privateKey == null)
                throw new InvalidOperationException("Private key must be set using WithPrivateKey()");

            InputValidator.ValidateByteArray(privateKey, nameof(privateKey));

            return SignInternal(data.ToArray(), privateKey, algorithm, SecurityPolicy.GetEffective(securityPolicy));
        }
    }

    /// <summary>
    /// Signs the string data using UTF-8 encoding and returns the signature.
    /// </summary>
    /// <param name="data">The string data to sign.</param>
    /// <returns>The digital signature.</returns>
    public byte[] Sign(string data)
    {
        return Sign(System.Text.Encoding.UTF8.GetBytes(data));
    }

    /// <summary>
    /// Signs the data and returns the signature as a lowercase hexadecimal string.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <returns>The digital signature as a lowercase hexadecimal string.</returns>
    /// <remarks>
    /// This is a convenience method that combines <see cref="Sign(byte[])"/> with hex encoding.
    /// Useful for displaying signatures in logs, storing in text-based formats, or comparing signatures.
    /// </remarks>
    /// <seealso cref="SignToBase64(byte[])"/>
    /// <seealso cref="SignToBase64Url(byte[])"/>
    public string SignToHex(byte[] data)
    {
        var signature = Sign(data);
        return TextEncodings.ToHexLower(signature);
    }

    /// <summary>
    /// Signs the string data using UTF-8 encoding and returns the signature as a lowercase hexadecimal string.
    /// </summary>
    /// <param name="data">The string data to sign.</param>
    /// <returns>The digital signature as a lowercase hexadecimal string.</returns>
    public string SignToHex(string data)
    {
        return SignToHex(System.Text.Encoding.UTF8.GetBytes(data));
    }

    /// <summary>
    /// Signs the data and returns the signature as a Base64-encoded string.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <returns>The digital signature as a Base64-encoded string.</returns>
    /// <remarks>
    /// This is a convenience method that combines <see cref="Sign(byte[])"/> with Base64 encoding.
    /// Useful for embedding signatures in JSON, JWTs, HTTP headers, or other text-based protocols.
    /// </remarks>
    /// <seealso cref="SignToHex(byte[])"/>
    /// <seealso cref="SignToBase64Url(byte[])"/>
    public string SignToBase64(byte[] data)
    {
        var signature = Sign(data);
        return Convert.ToBase64String(signature);
    }

    /// <summary>
    /// Signs the string data using UTF-8 encoding and returns the signature as a Base64-encoded string.
    /// </summary>
    /// <param name="data">The string data to sign.</param>
    /// <returns>The digital signature as a Base64-encoded string.</returns>
    public string SignToBase64(string data)
    {
        return SignToBase64(System.Text.Encoding.UTF8.GetBytes(data));
    }

    /// <summary>
    /// Signs the data and returns the signature as a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <returns>The digital signature as a URL-safe Base64-encoded string (no padding).</returns>
    /// <remarks>
    /// <para>
    /// This is a convenience method that combines <see cref="Sign(byte[])"/> with URL-safe Base64 encoding.
    /// URL-safe Base64 replaces '+' with '-', '/' with '_', and omits padding '=' characters.
    /// </para>
    /// <para>
    /// Use this method when embedding signatures in URLs, JWT tokens, or other contexts where
    /// standard Base64 characters may cause issues.
    /// </para>
    /// </remarks>
    /// <seealso cref="SignToHex(byte[])"/>
    /// <seealso cref="SignToBase64(byte[])"/>
    public string SignToBase64Url(byte[] data)
    {
        var signature = Sign(data);
        return TextEncodings.ToBase64Url(signature);
    }

    /// <summary>
    /// Signs the string data using UTF-8 encoding and returns the signature as a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="data">The string data to sign.</param>
    /// <returns>The digital signature as a URL-safe Base64-encoded string (no padding).</returns>
    public string SignToBase64Url(string data)
    {
        return SignToBase64Url(System.Text.Encoding.UTF8.GetBytes(data));
    }

    internal static byte[] SignInternal(byte[] data, byte[] key, SignatureAlgorithm algorithm, SecurityPolicyOptions policy)
    {
        policy.ValidateSignature(algorithm.ToString());
        return algorithm switch
        {
            // HMAC
            SignatureAlgorithm.HmacSha256 => SignHmac(data, key, HashAlgorithmName.SHA256),
            SignatureAlgorithm.HmacSha384 => SignHmac(data, key, HashAlgorithmName.SHA384),
            SignatureAlgorithm.HmacSha512 => SignHmac(data, key, HashAlgorithmName.SHA512),
            SignatureAlgorithm.HmacSha1 => SignHmac(data, key, HashAlgorithmName.SHA1),
            // AES-CMAC
            SignatureAlgorithm.AesCmac128 => SignAesCmac(data, key, 16),
            SignatureAlgorithm.AesCmac192 => SignAesCmac(data, key, 24),
            SignatureAlgorithm.AesCmac256 => SignAesCmac(data, key, 32),
            // Poly1305
            SignatureAlgorithm.Poly1305 => SignPoly1305(data, key),
            // RSA-PKCS#1 v1.5
            SignatureAlgorithm.RsaSha256 => SignRsa(data, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            SignatureAlgorithm.RsaSha384 => SignRsa(data, key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
            SignatureAlgorithm.RsaSha512 => SignRsa(data, key, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
            // RSA-PSS
            SignatureAlgorithm.RsaPssSha256 => SignRsa(data, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            SignatureAlgorithm.RsaPssSha384 => SignRsa(data, key, HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
            SignatureAlgorithm.RsaPssSha512 => SignRsa(data, key, HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
            // ECDSA NIST
            SignatureAlgorithm.EcdsaP256Sha256 => SignEcdsa(data, key, HashAlgorithmName.SHA256, 256),
            SignatureAlgorithm.EcdsaP384Sha384 => SignEcdsa(data, key, HashAlgorithmName.SHA384, 384),
            SignatureAlgorithm.EcdsaP521Sha512 => SignEcdsa(data, key, HashAlgorithmName.SHA512, 521),
            // ECDSA Blockchain
            SignatureAlgorithm.Secp256k1 => SignSecp256k1(data, key, policy),
            // EdDSA
            SignatureAlgorithm.Ed25519 => SignEd25519(data, key, policy),
            SignatureAlgorithm.Ed448 => SignEd448(data, key, policy),
#if NET10_0_OR_GREATER
            // ML-DSA
            SignatureAlgorithm.MLDsa44 => SignMLDsa(data, key, 44),
            SignatureAlgorithm.MLDsa65 => SignMLDsa(data, key, 65),
            SignatureAlgorithm.MLDsa87 => SignMLDsa(data, key, 87),
            // SLH-DSA
            SignatureAlgorithm.SlhDsaSha2_128f => SignSlhDsa(data, key, SlhDsaCore.SecurityLevel.SlhDsa128f, policy),
            SignatureAlgorithm.SlhDsaSha2_128s => SignSlhDsa(data, key, SlhDsaCore.SecurityLevel.SlhDsa128s, policy),
            SignatureAlgorithm.SlhDsaSha2_192f => SignSlhDsa(data, key, SlhDsaCore.SecurityLevel.SlhDsa192f, policy),
            SignatureAlgorithm.SlhDsaSha2_192s => SignSlhDsa(data, key, SlhDsaCore.SecurityLevel.SlhDsa192s, policy),
            SignatureAlgorithm.SlhDsaSha2_256f => SignSlhDsa(data, key, SlhDsaCore.SecurityLevel.SlhDsa256f, policy),
            SignatureAlgorithm.SlhDsaSha2_256s => SignSlhDsa(data, key, SlhDsaCore.SecurityLevel.SlhDsa256s, policy),
#endif
            _ => throw new NotSupportedException($"Algorithm {algorithm} is not supported")
        };
    }

    internal static bool VerifyInternal(byte[] data, byte[] signature, byte[] key, SignatureAlgorithm algorithm, SecurityPolicyOptions policy)
    {
        policy.ValidateSignature(algorithm.ToString());
        return algorithm switch
        {
            // HMAC
            SignatureAlgorithm.HmacSha256 => VerifyHmac(data, signature, key, HashAlgorithmName.SHA256),
            SignatureAlgorithm.HmacSha384 => VerifyHmac(data, signature, key, HashAlgorithmName.SHA384),
            SignatureAlgorithm.HmacSha512 => VerifyHmac(data, signature, key, HashAlgorithmName.SHA512),
            SignatureAlgorithm.HmacSha1 => VerifyHmac(data, signature, key, HashAlgorithmName.SHA1),
            // AES-CMAC
            SignatureAlgorithm.AesCmac128 => VerifyAesCmac(data, signature, key, 16),
            SignatureAlgorithm.AesCmac192 => VerifyAesCmac(data, signature, key, 24),
            SignatureAlgorithm.AesCmac256 => VerifyAesCmac(data, signature, key, 32),
            // Poly1305
            SignatureAlgorithm.Poly1305 => VerifyPoly1305(data, signature, key),
            // RSA-PKCS#1 v1.5
            SignatureAlgorithm.RsaSha256 => VerifyRsa(data, signature, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            SignatureAlgorithm.RsaSha384 => VerifyRsa(data, signature, key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
            SignatureAlgorithm.RsaSha512 => VerifyRsa(data, signature, key, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
            // RSA-PSS
            SignatureAlgorithm.RsaPssSha256 => VerifyRsa(data, signature, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
            SignatureAlgorithm.RsaPssSha384 => VerifyRsa(data, signature, key, HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
            SignatureAlgorithm.RsaPssSha512 => VerifyRsa(data, signature, key, HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
            // ECDSA NIST
            SignatureAlgorithm.EcdsaP256Sha256 => VerifyEcdsa(data, signature, key, HashAlgorithmName.SHA256, 256),
            SignatureAlgorithm.EcdsaP384Sha384 => VerifyEcdsa(data, signature, key, HashAlgorithmName.SHA384, 384),
            SignatureAlgorithm.EcdsaP521Sha512 => VerifyEcdsa(data, signature, key, HashAlgorithmName.SHA512, 521),
            // ECDSA Blockchain
            SignatureAlgorithm.Secp256k1 => VerifySecp256k1(data, signature, key, policy),
            // EdDSA
            SignatureAlgorithm.Ed25519 => VerifyEd25519(data, signature, key, policy),
            SignatureAlgorithm.Ed448 => VerifyEd448(data, signature, key, policy),
#if NET10_0_OR_GREATER
            // ML-DSA
            SignatureAlgorithm.MLDsa44 => VerifyMLDsa(data, signature, key, 44),
            SignatureAlgorithm.MLDsa65 => VerifyMLDsa(data, signature, key, 65),
            SignatureAlgorithm.MLDsa87 => VerifyMLDsa(data, signature, key, 87),
            // SLH-DSA
            SignatureAlgorithm.SlhDsaSha2_128f => VerifySlhDsa(data, signature, key, SlhDsaCore.SecurityLevel.SlhDsa128f, policy),
            SignatureAlgorithm.SlhDsaSha2_128s => VerifySlhDsa(data, signature, key, SlhDsaCore.SecurityLevel.SlhDsa128s, policy),
            SignatureAlgorithm.SlhDsaSha2_192f => VerifySlhDsa(data, signature, key, SlhDsaCore.SecurityLevel.SlhDsa192f, policy),
            SignatureAlgorithm.SlhDsaSha2_192s => VerifySlhDsa(data, signature, key, SlhDsaCore.SecurityLevel.SlhDsa192s, policy),
            SignatureAlgorithm.SlhDsaSha2_256f => VerifySlhDsa(data, signature, key, SlhDsaCore.SecurityLevel.SlhDsa256f, policy),
            SignatureAlgorithm.SlhDsaSha2_256s => VerifySlhDsa(data, signature, key, SlhDsaCore.SecurityLevel.SlhDsa256s, policy),
#endif
            _ => throw new NotSupportedException($"Algorithm {algorithm} is not supported")
        };
    }

    // HMAC
    private static byte[] SignHmac(byte[] data, byte[] key, HashAlgorithmName hashAlgorithm)
    {
#pragma warning disable CA5350 // HMACSHA1 is gated behind SecurityPolicyOptions (blocked in Standard/Strict/Compliance)
        using HMAC hmac = hashAlgorithm.Name switch
        {
            "SHA1" => new HMACSHA1(key),
            "SHA256" => new HMACSHA256(key),
            "SHA384" => new HMACSHA384(key),
            "SHA512" => new HMACSHA512(key),
            _ => throw new NotSupportedException($"Hash algorithm {hashAlgorithm.Name} is not supported for HMAC")
        };
#pragma warning restore CA5350
        return hmac.ComputeHash(data);
    }

    private static bool VerifyHmac(byte[] data, byte[] signature, byte[] key, HashAlgorithmName hashAlgorithm)
    {
        var computed = SignHmac(data, key, hashAlgorithm);
        try
        {
            return SecureMemoryOperations.ConstantTimeEquals(computed, signature);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(computed);
        }
    }

    // AES-CMAC
    private static byte[] SignAesCmac(byte[] data, byte[] key, int expectedKeySize)
    {
        if (key.Length != expectedKeySize)
            throw new ArgumentException($"Key must be {expectedKeySize} bytes for AES-CMAC-{expectedKeySize * 8}", nameof(key));
        var tag = new byte[16];
        var core = new AesCmacCore();
        core.ComputeTag(tag, data, key);
        return tag;
    }

    private static bool VerifyAesCmac(byte[] data, byte[] signature, byte[] key, int expectedKeySize)
    {
        if (key.Length != expectedKeySize)
            throw new ArgumentException($"Key must be {expectedKeySize} bytes for AES-CMAC-{expectedKeySize * 8}", nameof(key));
        var core = new AesCmacCore();
        return core.VerifyTag(signature, data, key);
    }

    // Poly1305
    private static byte[] SignPoly1305(byte[] data, byte[] key)
    {
        var tag = new byte[16];
        var core = new Poly1305Core();
        core.ComputeMac(tag, data, key);
        return tag;
    }

    private static bool VerifyPoly1305(byte[] data, byte[] signature, byte[] key)
    {
        var core = new Poly1305Core();
        return core.VerifyMac(signature, data, key);
    }

    // RSA
    private static byte[] SignRsa(byte[] data, byte[] privateKey, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        return RsaCore.SignPkcs8(data, privateKey, hashAlgorithm, padding);
    }

    private static bool VerifyRsa(byte[] data, byte[] signature, byte[] publicKey, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        return RsaCore.VerifySpki(data, signature, publicKey, hashAlgorithm, padding);
    }

    // ECDSA NIST
    private static byte[] SignEcdsa(byte[] data, byte[] privateKey, HashAlgorithmName hashAlgorithm, int curveSizeBits)
    {
        return EcdsaCore.SignDer(data, privateKey, hashAlgorithm, curveSizeBits);
    }

    private static bool VerifyEcdsa(byte[] data, byte[] signature, byte[] publicKey, HashAlgorithmName hashAlgorithm, int curveSizeBits)
    {
        return EcdsaCore.VerifySpki(data, signature, publicKey, hashAlgorithm, curveSizeBits);
    }

    // Ed25519
    private static byte[] SignEd25519(byte[] data, byte[] privateKey, SecurityPolicyOptions policy)
    {
        var core = new Ed25519Core(policy);
        return core.Sign(data, privateKey);
    }

    private static bool VerifyEd25519(byte[] data, byte[] signature, byte[] publicKey, SecurityPolicyOptions policy)
    {
        try
        {
            var core = new Ed25519Core(policy);
            return core.Verify(data, signature, publicKey);
        }
        catch (CryptographicException) { return false; }
    }

    // Ed448
    private static byte[] SignEd448(byte[] data, byte[] privateKey, SecurityPolicyOptions policy)
    {
        var core = new Ed448Core(policy);
        return core.Sign(data, privateKey);
    }

    private static bool VerifyEd448(byte[] data, byte[] signature, byte[] publicKey, SecurityPolicyOptions policy)
    {
        try
        {
            var core = new Ed448Core(policy);
            return core.Verify(data, signature, publicKey);
        }
        catch (CryptographicException) { return false; }
    }

    // Secp256k1
    private static byte[] SignSecp256k1(byte[] data, byte[] privateKey, SecurityPolicyOptions policy)
    {
        // Secp256k1 expects a message hash (32 bytes)
#if NETSTANDARD
        using var sha256 = SHA256.Create();
        var messageHash = sha256.ComputeHash(data);
#else
        var messageHash = SHA256.HashData(data);
#endif
        var core = new Secp256k1Core(policy);
        return core.Sign(messageHash, privateKey);
    }

    private static bool VerifySecp256k1(byte[] data, byte[] signature, byte[] publicKey, SecurityPolicyOptions policy)
    {
        try
        {
#if NETSTANDARD
            using var sha256 = SHA256.Create();
            var messageHash = sha256.ComputeHash(data);
#else
            var messageHash = SHA256.HashData(data);
#endif
            var core = new Secp256k1Core(policy);
            return core.Verify(messageHash, signature, publicKey);
        }
        catch (CryptographicException) { return false; }
    }

    // ML-DSA
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
    private static byte[] SignMLDsa(byte[] data, byte[] privateKeyPem, int parameterSet)
    {
        var core = new MLDsaCore();
        var pem = System.Text.Encoding.UTF8.GetString(privateKeyPem);
        return parameterSet switch
        {
            44 => core.Sign(pem, data, securityBits: 128),
            65 => core.Sign(pem, data, securityBits: 192),
            87 => core.Sign(pem, data, securityBits: 256),
            _ => throw new ArgumentException($"Unsupported ML-DSA parameter set: {parameterSet}")
        };
    }

    private static bool VerifyMLDsa(byte[] data, byte[] signature, byte[] publicKeyPem, int parameterSet)
    {
        try
        {
            var core = new MLDsaCore();
            var pem = System.Text.Encoding.UTF8.GetString(publicKeyPem);
            return parameterSet switch
            {
                44 => core.Verify(pem, data, signature),
                65 => core.Verify(pem, data, signature),
                87 => core.Verify(pem, data, signature),
                _ => throw new ArgumentException($"Unsupported ML-DSA parameter set: {parameterSet}")
            };
        }
        catch (CryptographicException) { return false; }
    }

    // SLH-DSA
    private static byte[] SignSlhDsa(byte[] data, byte[] privateKey, SlhDsaCore.SecurityLevel level, SecurityPolicyOptions policy)
    {
        var core = new SlhDsaCore(policy);
        var algorithm = SlhDsaCore.ToSlhDsaAlgorithm(level);
        using var keyPair = privateKey.Length == algorithm.PrivateKeySizeInBytes
            ? core.ImportRawPrivateKey(level, privateKey)
            : privateKey.Length > 0 && privateKey[0] == 0x30
                ? core.ImportPrivateKeyFromDer(privateKey, level)
                : core.ImportPrivateKey(System.Text.Encoding.UTF8.GetString(privateKey), level);
        return keyPair.Sign(data);
    }

    private static bool VerifySlhDsa(byte[] data, byte[] signature, byte[] publicKey, SlhDsaCore.SecurityLevel level, SecurityPolicyOptions policy)
    {
        try
        {
            var core = new SlhDsaCore(policy);
            var algorithm = SlhDsaCore.ToSlhDsaAlgorithm(level);
            if (publicKey.Length == algorithm.PublicKeySizeInBytes)
            {
                return core.VerifyRaw(level, publicKey, data, signature);
            }

            if (publicKey.Length > 0 && publicKey[0] == 0x30)
            {
                using var key = core.ImportPublicKeyFromDer(publicKey, level);
                return key.VerifyData(data, signature);
            }

            var pem = System.Text.Encoding.UTF8.GetString(publicKey);
            return core.Verify(pem, data, signature, level);
        }
        catch (CryptographicException) { return false; }
    }
#pragma warning restore SYSLIB5006
#endif
}
