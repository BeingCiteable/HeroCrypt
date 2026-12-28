using System.Security.Cryptography;
using HeroCrypt.Operations.Internal;
using HeroCrypt.Primitives.Argon2;
using HeroCrypt.Primitives.Bcrypt;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Primitives.Pbkdf2;
using HeroCrypt.Primitives.Scrypt;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Fluent builder for key derivation operations.
/// </summary>
/// <remarks>
/// <para>
/// This builder implements <see cref="IDisposable"/> to securely clear sensitive password and salt material
/// from memory when the builder is no longer needed. It is recommended to use this builder
/// within a <c>using</c> statement.
/// </para>
/// <para>
/// This class is thread-safe. All public methods can be safely called from multiple threads concurrently.
/// </para>
/// <example>
/// <para><b>Password hashing with Argon2id (recommended):</b></para>
/// <code>
/// using var kdf = HeroCryptBuilder.DeriveKey()
///     .WithArgon2id()
///     .WithPassword(password)
///     .WithRandomSalt();
/// byte[] derivedKey = kdf.DeriveKey();
/// string saltHex = kdf.GetSaltAsHex(); // Store alongside the key
/// </code>
/// </example>
/// <example>
/// <para><b>Verifying a password against stored values:</b></para>
/// <code>
/// using var kdf = HeroCryptBuilder.DeriveKey()
///     .WithArgon2id()
///     .WithPassword(enteredPassword)
///     .WithSaltFromHex(storedSaltHex);
/// byte[] derivedKey = kdf.DeriveKey();
/// bool isMatch = CryptographicOperations.FixedTimeEquals(derivedKey, storedKeyHash);
/// </code>
/// </example>
/// <example>
/// <para><b>Key expansion with HKDF:</b></para>
/// <code>
/// using var kdf = HeroCryptBuilder.DeriveKey()
///     .WithHkdfSha256()
///     .WithPassword(masterKey)
///     .WithSalt(context)
///     .WithInfo("encryption-key")
///     .WithOutputLength(32);
/// byte[] encryptionKey = kdf.DeriveKey();
/// </code>
/// </example>
/// </remarks>
public sealed class KeyDerivationBuilder : IDisposable
{
    private readonly SyncLock syncLock = SyncLock.Create();
    private KeyDerivationAlgorithm algorithm = KeyDerivationAlgorithm.Argon2id;
    private byte[]? password;
    private byte[]? salt;
    private byte[]? info;
    private int outputLength = 32;
    private bool outputLengthExplicitlySet;
    private SecurityPolicyOptions? securityPolicy;
    private bool disposed;

    private void ThrowIfDisposed()
    {
#if NETSTANDARD
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(KeyDerivationBuilder));
        }
#else
        ObjectDisposedException.ThrowIf(disposed, this);
#endif
    }

    private void ClearPassword()
    {
        if (password == null) return;
        SecureMemoryOperations.SecureClear(password);
        password = null;
    }

    private void ClearSalt()
    {
        if (salt == null) return;
        SecureMemoryOperations.SecureClear(salt);
        salt = null;
    }

    private void ClearInfo()
    {
        if (info == null) return;
        SecureMemoryOperations.SecureClear(info);
        info = null;
    }

    /// <summary>
    /// Releases all resources used by this builder and securely clears sensitive password and salt material.
    /// </summary>
    public void Dispose()
    {
        using (syncLock.EnterScope())
        {
            if (disposed) return;
            ClearPassword();
            ClearSalt();
            ClearInfo();
            disposed = true;
        }
        GC.SuppressFinalize(this);
    }

    // Default parameters for KDFs
    private const int DefaultArgon2MemoryKiB = 65536;  // 64 MB
    private const int DefaultArgon2Iterations = 3;
    private const int DefaultArgon2Parallelism = 4;
    private const int DefaultPbkdf2Iterations = 100_000;
    private const int DefaultScryptN = 16384;
    private const int DefaultScryptR = 8;
    private const int DefaultScryptP = 1;
    private const int DefaultBcryptCost = BcryptCore.DefaultCost;
#if !NETSTANDARD
    private const int DefaultBalloonSpaceCost = BalloonHashing.DEFAULT_SPACE_COST;
    private const int DefaultBalloonTimeCost = BalloonHashing.DEFAULT_TIME_COST;
#endif

    /// <summary>
    /// Sets the KDF algorithm to use.
    /// </summary>
    public KeyDerivationBuilder WithAlgorithm(KeyDerivationAlgorithm algorithm)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            this.algorithm = algorithm;
            return this;
        }
    }

    /// <summary>
    /// Sets the security policy for cryptographic validation.
    /// </summary>
    /// <param name="policy">The security policy to use.</param>
    /// <returns>This builder for chaining.</returns>
    public KeyDerivationBuilder WithSecurityPolicy(SecurityPolicyOptions policy)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            securityPolicy = policy;
            return this;
        }
    }

    /// <summary>
    /// Sets the security policy for cryptographic validation.
    /// </summary>
    /// <param name="configure">Function to configure the security policy.</param>
    /// <returns>This builder for chaining.</returns>
    public KeyDerivationBuilder WithSecurityPolicy(Func<SecurityPolicyOptions, SecurityPolicyOptions> configure)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            securityPolicy = configure(SecurityPolicy.CurrentPolicy);
            return this;
        }
    }

    // Password Hashing KDFs (Memory-hard, slow by design)

    /// <summary>
    /// Use Argon2id for key derivation (default, recommended for passwords).
    /// Hybrid of Argon2d (GPU-resistant) and Argon2i (side-channel resistant).
    /// </summary>
    public KeyDerivationBuilder WithArgon2id() => WithAlgorithm(KeyDerivationAlgorithm.Argon2id);

    /// <summary>
    /// Use Argon2d for key derivation (GPU-resistant but vulnerable to side-channel attacks).
    /// Best for backend applications where side-channel attacks are not a concern.
    /// </summary>
    public KeyDerivationBuilder WithArgon2d() => WithAlgorithm(KeyDerivationAlgorithm.Argon2d);

    /// <summary>
    /// Use Argon2i for key derivation (side-channel resistant but less GPU-resistant).
    /// Best for environments where side-channel attacks are a concern.
    /// </summary>
    public KeyDerivationBuilder WithArgon2i() => WithAlgorithm(KeyDerivationAlgorithm.Argon2i);

    /// <summary>
    /// Use Scrypt for key derivation (memory-hard, widely deployed).
    /// </summary>
    public KeyDerivationBuilder WithScrypt() => WithAlgorithm(KeyDerivationAlgorithm.Scrypt);

    /// <summary>
    /// Use bcrypt (OpenBSD Eksblowfish) for password hashing and key derivation (fixed 23-byte raw output).
    /// </summary>
    public KeyDerivationBuilder WithBcrypt() => WithAlgorithm(KeyDerivationAlgorithm.Bcrypt);

#if !NETSTANDARD
    /// <summary>
    /// Use Balloon Hashing with SHA-256 for key derivation.
    /// Memory-hard with provable security and cache-timing resistance.
    /// </summary>
    public KeyDerivationBuilder WithBalloonSha256() => WithAlgorithm(KeyDerivationAlgorithm.BalloonSha256);

    /// <summary>
    /// Use Balloon Hashing with SHA-512 for key derivation.
    /// Memory-hard with provable security and cache-timing resistance.
    /// </summary>
    public KeyDerivationBuilder WithBalloonSha512() => WithAlgorithm(KeyDerivationAlgorithm.BalloonSha512);
#endif

    // Password-Based KDFs (Iterative, for legacy/compatibility)

    /// <summary>
    /// Use PBKDF2 with SHA-256 for key derivation.
    /// </summary>
    public KeyDerivationBuilder WithPbkdf2Sha256() => WithAlgorithm(KeyDerivationAlgorithm.Pbkdf2Sha256);

    /// <summary>
    /// Use PBKDF2 with SHA-512 for key derivation.
    /// </summary>
    public KeyDerivationBuilder WithPbkdf2Sha512() => WithAlgorithm(KeyDerivationAlgorithm.Pbkdf2Sha512);

    /// <summary>
    /// Use PBKDF2 with SHA-384 for key derivation.
    /// </summary>
    public KeyDerivationBuilder WithPbkdf2Sha384() => WithAlgorithm(KeyDerivationAlgorithm.Pbkdf2Sha384);

    /// <summary>
    /// Use PBKDF2 with SHA-1 for key derivation (legacy compatibility only).
    /// Note: SHA-1 is not recommended for new applications.
    /// </summary>
    public KeyDerivationBuilder WithPbkdf2Sha1() => WithAlgorithm(KeyDerivationAlgorithm.Pbkdf2Sha1);

    // Key Expansion KDFs (Fast, NOT for password hashing)

    /// <summary>
    /// Use HKDF with SHA-256 for key derivation.
    /// Not suitable for password hashing - use Argon2id or Scrypt instead.
    /// </summary>
    public KeyDerivationBuilder WithHkdfSha256() => WithAlgorithm(KeyDerivationAlgorithm.HkdfSha256);

    /// <summary>
    /// Use HKDF with SHA-512 for key derivation.
    /// Not suitable for password hashing - use Argon2id or Scrypt instead.
    /// </summary>
    public KeyDerivationBuilder WithHkdfSha512() => WithAlgorithm(KeyDerivationAlgorithm.HkdfSha512);

    /// <summary>
    /// Use HKDF with SHA-384 for key derivation.
    /// Not suitable for password hashing - use Argon2id or Scrypt instead.
    /// </summary>
    public KeyDerivationBuilder WithHkdfSha384() => WithAlgorithm(KeyDerivationAlgorithm.HkdfSha384);

    /// <summary>
    /// Use HKDF with SHA-1 for key derivation (legacy compatibility only).
    /// Not suitable for password hashing - use Argon2id or Scrypt instead.
    /// </summary>
    public KeyDerivationBuilder WithHkdfSha1() => WithAlgorithm(KeyDerivationAlgorithm.HkdfSha1);

    /// <summary>
    /// Sets the password bytes for key derivation.
    /// </summary>
    public KeyDerivationBuilder WithPassword(byte[] password)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearPassword();
            this.password = [.. password];
            return this;
        }
    }

    /// <summary>
    /// Sets the password bytes for key derivation from a read-only span.
    /// </summary>
    /// <param name="password">The password bytes. A copy is made internally.</param>
    /// <returns>This builder instance for method chaining.</returns>
    public KeyDerivationBuilder WithPassword(ReadOnlySpan<byte> password)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearPassword();
            this.password = password.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets the password string for key derivation.
    /// </summary>
    public KeyDerivationBuilder WithPassword(string password)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearPassword();
            this.password = System.Text.Encoding.UTF8.GetBytes(password);
            return this;
        }
    }

    /// <summary>
    /// Sets the salt for key derivation.
    /// </summary>
    public KeyDerivationBuilder WithSalt(byte[] salt)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearSalt();
            this.salt = [.. salt];
            return this;
        }
    }

    /// <summary>
    /// Sets the salt for key derivation from a read-only span.
    /// </summary>
    /// <param name="salt">The salt bytes. A copy is made internally.</param>
    /// <returns>This builder instance for method chaining.</returns>
    public KeyDerivationBuilder WithSalt(ReadOnlySpan<byte> salt)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearSalt();
            this.salt = salt.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Generates and sets a cryptographically secure random salt.
    /// </summary>
    /// <param name="length">Length of the salt in bytes (default: 16).</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <remarks>
    /// The generated salt can be retrieved using <see cref="GetSalt"/> after calling this method.
    /// For password hashing, a salt length of 16 bytes (128 bits) or more is recommended.
    /// </remarks>
    public KeyDerivationBuilder WithRandomSalt(int length = 16)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            if (length <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(length), "Salt length must be positive.");
            }

            ClearSalt();
            salt = new byte[length];
            SecureRandomNumberGenerator.Fill(salt);
            return this;
        }
    }

    /// <summary>
    /// Sets the salt for key derivation from a hexadecimal string.
    /// </summary>
    /// <param name="hexSalt">The salt as a hexadecimal string (case-insensitive).</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <exception cref="FormatException">Thrown when the input is not a valid hexadecimal string.</exception>
    /// <remarks>
    /// <para>
    /// This is a convenience method for setting the salt from a hex-encoded string,
    /// typically retrieved from storage or configuration.
    /// </para>
    /// <para>
    /// Example:
    /// <code>
    /// // Retrieve stored salt and verify a password
    /// var storedSaltHex = "a1b2c3d4e5f6...";
    /// using var kdf = HeroCryptBuilder.DeriveKey()
    ///     .WithArgon2id()
    ///     .WithPassword(password)
    ///     .WithSaltFromHex(storedSaltHex);
    /// var derivedKey = kdf.DeriveKey();
    /// </code>
    /// </para>
    /// </remarks>
    /// <seealso cref="WithSaltFromBase64"/>
    /// <seealso cref="WithSaltFromBase64Url"/>
    public KeyDerivationBuilder WithSaltFromHex(string hexSalt)
    {
        ThrowIfDisposed();
        var saltBytes = Convert.FromHexString(hexSalt);
        return WithSalt(saltBytes);
    }

    /// <summary>
    /// Sets the salt for key derivation from a Base64-encoded string.
    /// </summary>
    /// <param name="base64Salt">The salt as a Base64-encoded string.</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <exception cref="FormatException">Thrown when the input is not a valid Base64 string.</exception>
    /// <remarks>
    /// This is a convenience method for setting the salt from a Base64-encoded string,
    /// typically retrieved from JSON, databases, or other text-based storage.
    /// </remarks>
    /// <seealso cref="WithSaltFromHex"/>
    /// <seealso cref="WithSaltFromBase64Url"/>
    public KeyDerivationBuilder WithSaltFromBase64(string base64Salt)
    {
        ThrowIfDisposed();
        var saltBytes = Convert.FromBase64String(base64Salt);
        return WithSalt(saltBytes);
    }

    /// <summary>
    /// Sets the salt for key derivation from a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="base64UrlSalt">The salt as a URL-safe Base64-encoded string (with or without padding).</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <exception cref="FormatException">Thrown when the input is not a valid Base64 URL string.</exception>
    /// <remarks>
    /// <para>
    /// URL-safe Base64 uses '-' instead of '+', '_' instead of '/', and may omit padding '=' characters.
    /// This method accepts both padded and unpadded input.
    /// </para>
    /// </remarks>
    /// <seealso cref="WithSaltFromHex"/>
    /// <seealso cref="WithSaltFromBase64"/>
    public KeyDerivationBuilder WithSaltFromBase64Url(string base64UrlSalt)
    {
        ThrowIfDisposed();
        var saltBytes = TextEncodings.FromBase64Url(base64UrlSalt);
        return WithSalt(saltBytes);
    }

    /// <summary>
    /// Gets a copy of the current salt.
    /// </summary>
    /// <returns>A copy of the salt bytes.</returns>
    /// <exception cref="InvalidOperationException">Thrown when no salt has been set.</exception>
    /// <remarks>
    /// This method is useful for retrieving a randomly generated salt that needs to be stored
    /// alongside the derived key for later verification.
    /// </remarks>
    public byte[] GetSalt()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            return GetSaltCore();
        }
    }

    private byte[] GetSaltCore()
    {
        if (salt == null)
        {
            throw new InvalidOperationException("Salt must be set using WithSalt() or WithRandomSalt()");
        }

        return [.. salt];
    }

    /// <summary>
    /// Returns the salt as a lowercase hexadecimal string.
    /// </summary>
    /// <returns>The salt as a lowercase hexadecimal string.</returns>
    /// <exception cref="InvalidOperationException">Thrown when salt has not been set.</exception>
    /// <remarks>
    /// <para>
    /// This is a convenience method for obtaining the salt in a format suitable for storage or display.
    /// </para>
    /// <para>
    /// Example usage with random salt:
    /// <code>
    /// using var kdf = HeroCryptBuilder.Argon2();
    /// kdf.WithPassword(password).WithRandomSalt();
    /// var saltHex = kdf.GetSaltAsHex();  // Store this alongside the derived key
    /// var derivedKey = kdf.DeriveKey();
    /// </code>
    /// </para>
    /// </remarks>
    /// <seealso cref="GetSaltAsBase64"/>
    /// <seealso cref="GetSaltAsBase64Url"/>
    public string GetSaltAsHex()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            var saltBytes = GetSaltCore();
            return TextEncodings.ToHexLower(saltBytes);
        }
    }

    /// <summary>
    /// Returns the salt as a Base64-encoded string.
    /// </summary>
    /// <returns>The salt as a Base64-encoded string.</returns>
    /// <exception cref="InvalidOperationException">Thrown when salt has not been set.</exception>
    /// <remarks>
    /// This is a convenience method for obtaining the salt in a format suitable for storage
    /// in JSON, databases, or other text-based formats.
    /// </remarks>
    /// <seealso cref="GetSaltAsHex"/>
    /// <seealso cref="GetSaltAsBase64Url"/>
    public string GetSaltAsBase64()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            var saltBytes = GetSaltCore();
            return Convert.ToBase64String(saltBytes);
        }
    }

    /// <summary>
    /// Returns the salt as a URL-safe Base64-encoded string (no padding).
    /// </summary>
    /// <returns>The salt as a URL-safe Base64-encoded string.</returns>
    /// <exception cref="InvalidOperationException">Thrown when salt has not been set.</exception>
    /// <remarks>
    /// <para>
    /// URL-safe Base64 replaces '+' with '-', '/' with '_', and omits padding '=' characters.
    /// </para>
    /// <para>
    /// Use this when embedding the salt in URLs or when standard Base64 characters may cause issues.
    /// </para>
    /// </remarks>
    /// <seealso cref="GetSaltAsHex"/>
    /// <seealso cref="GetSaltAsBase64"/>
    public string GetSaltAsBase64Url()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            var saltBytes = GetSaltCore();
            return TextEncodings.ToBase64Url(saltBytes);
        }
    }

    /// <summary>
    /// Sets the desired output length in bytes (default: 32).
    /// </summary>
    public KeyDerivationBuilder WithOutputLength(int length)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            outputLength = length;
            outputLengthExplicitlySet = true;
            return this;
        }
    }

    /// <summary>
    /// Sets the context/application-specific info for HKDF key derivation.
    /// </summary>
    /// <param name="info">The info/context bytes used for domain separation in HKDF.</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <remarks>
    /// <para>
    /// The info parameter is only used by HKDF algorithms (HkdfSha256, HkdfSha384, HkdfSha512, HkdfSha1).
    /// For other KDFs (Argon2, Scrypt, PBKDF2, Balloon), this parameter is ignored.
    /// </para>
    /// <para>
    /// The info parameter enables deriving multiple independent keys from the same input keying material
    /// by using different info values. This is useful for key separation in protocols.
    /// </para>
    /// <para>
    /// Example:
    /// </para>
    /// <code>
    /// // Derive separate keys for encryption and authentication
    /// var encryptionKey = builder.WithInfo("encryption"u8.ToArray()).DeriveKey();
    /// var authKey = builder.WithInfo("authentication"u8.ToArray()).DeriveKey();
    /// </code>
    /// </remarks>
    public KeyDerivationBuilder WithInfo(byte[] info)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearInfo();
            this.info = [.. info];
            return this;
        }
    }

    /// <summary>
    /// Sets the context/application-specific info for HKDF key derivation from a read-only span.
    /// </summary>
    /// <param name="info">The info/context bytes used for domain separation in HKDF. A copy is made internally.</param>
    /// <returns>This builder instance for method chaining.</returns>
    public KeyDerivationBuilder WithInfo(ReadOnlySpan<byte> info)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearInfo();
            this.info = info.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets the context/application-specific info for HKDF key derivation using a string.
    /// </summary>
    /// <param name="info">The info/context string used for domain separation in HKDF (UTF-8 encoded).</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <remarks>
    /// <para>
    /// The info parameter is only used by HKDF algorithms. For other KDFs, this parameter is ignored.
    /// The string is converted to bytes using UTF-8 encoding.
    /// </para>
    /// </remarks>
    public KeyDerivationBuilder WithInfo(string info)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearInfo();
            this.info = System.Text.Encoding.UTF8.GetBytes(info);
            return this;
        }
    }

    /// <summary>
    /// Derives a key from the configured parameters.
    /// </summary>
    public byte[] DeriveKey()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            if (password == null)
            {
                throw new InvalidOperationException("Password must be set using WithPassword()");
            }

            if (salt == null)
            {
                throw new InvalidOperationException("Salt must be set using WithSalt()");
            }

            InputValidator.ValidateByteArray(password, nameof(password), allowEmpty: true);
            InputValidator.ValidateByteArray(salt, nameof(salt), allowEmpty: true);

            var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);

            return algorithm switch
            {
                // Password Hashing KDFs (Memory-hard)
                KeyDerivationAlgorithm.Argon2id => new Argon2Core(effectivePolicy).Hash(
                    password, salt, DefaultArgon2Iterations, DefaultArgon2MemoryKiB,
                    DefaultArgon2Parallelism, outputLength, Argon2Type.Argon2id),
                KeyDerivationAlgorithm.Argon2d => new Argon2Core(effectivePolicy).Hash(
                    password, salt, DefaultArgon2Iterations, DefaultArgon2MemoryKiB,
                    DefaultArgon2Parallelism, outputLength, Argon2Type.Argon2d),
                KeyDerivationAlgorithm.Argon2i => new Argon2Core(effectivePolicy).Hash(
                    password, salt, DefaultArgon2Iterations, DefaultArgon2MemoryKiB,
                    DefaultArgon2Parallelism, outputLength, Argon2Type.Argon2i),
                KeyDerivationAlgorithm.Scrypt => new ScryptCore(effectivePolicy).DeriveKey(
                    password, salt, DefaultScryptN, DefaultScryptR, DefaultScryptP, outputLength),
#if !NETSTANDARD
                KeyDerivationAlgorithm.BalloonSha256 => BalloonHashing.Hash(
                    password, salt, effectivePolicy, DefaultBalloonSpaceCost, DefaultBalloonTimeCost, outputLength, HashAlgorithmName.SHA256),
                KeyDerivationAlgorithm.BalloonSha512 => BalloonHashing.Hash(
                    password, salt, effectivePolicy, DefaultBalloonSpaceCost, DefaultBalloonTimeCost, outputLength, HashAlgorithmName.SHA512),
#endif
                KeyDerivationAlgorithm.Bcrypt => DeriveBcryptKey(password, salt, outputLength, effectivePolicy),

                // Password-Based KDFs (Iterative)
                KeyDerivationAlgorithm.Pbkdf2Sha256 => new Pbkdf2Core(effectivePolicy).DeriveKey(
                    password, salt, DefaultPbkdf2Iterations, outputLength, HashAlgorithmName.SHA256),
                KeyDerivationAlgorithm.Pbkdf2Sha512 => new Pbkdf2Core(effectivePolicy).DeriveKey(
                    password, salt, DefaultPbkdf2Iterations, outputLength, HashAlgorithmName.SHA512),
                KeyDerivationAlgorithm.Pbkdf2Sha384 => new Pbkdf2Core(effectivePolicy).DeriveKey(
                    password, salt, DefaultPbkdf2Iterations, outputLength, HashAlgorithmName.SHA384),
                KeyDerivationAlgorithm.Pbkdf2Sha1 => new Pbkdf2Core(effectivePolicy).DeriveKey(
                    password, salt, DefaultPbkdf2Iterations, outputLength, HashAlgorithmName.SHA1),

                // Key Expansion KDFs (Fast)
                KeyDerivationAlgorithm.HkdfSha256 => new HkdfCore(effectivePolicy).DeriveKey(
                    password, salt, info ?? [], outputLength, HashAlgorithmName.SHA256),
                KeyDerivationAlgorithm.HkdfSha512 => new HkdfCore(effectivePolicy).DeriveKey(
                    password, salt, info ?? [], outputLength, HashAlgorithmName.SHA512),
                KeyDerivationAlgorithm.HkdfSha384 => new HkdfCore(effectivePolicy).DeriveKey(
                    password, salt, info ?? [], outputLength, HashAlgorithmName.SHA384),
                KeyDerivationAlgorithm.HkdfSha1 => new HkdfCore(effectivePolicy).DeriveKey(
                    password, salt, info ?? [], outputLength, HashAlgorithmName.SHA1),

                _ => throw new NotSupportedException($"Algorithm {algorithm} is not supported")
            };
        }
    }

    /// <summary>
    /// Attempts to derive a key directly into <paramref name="destination"/>.
    /// </summary>
    /// <param name="destination">The span to receive the derived key bytes. Must be at least the configured output length.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough and the key was written; otherwise, <see langword="false"/>.</returns>
    public bool TryDeriveKey(Span<byte> destination)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            var effectiveOutputLength = algorithm == KeyDerivationAlgorithm.Bcrypt && !outputLengthExplicitlySet
                ? BcryptCore.HashSize
                : outputLength;

            if (effectiveOutputLength > 0 && destination.Length < effectiveOutputLength)
            {
                return false;
            }

            if (password == null)
            {
                throw new InvalidOperationException("Password must be set using WithPassword()");
            }

            if (salt == null)
            {
                throw new InvalidOperationException("Salt must be set using WithSalt()");
            }

            InputValidator.ValidateByteArray(password, nameof(password), allowEmpty: true);
            InputValidator.ValidateByteArray(salt, nameof(salt), allowEmpty: true);

            var derived = DeriveKey();
            try
            {
                if (destination.Length < derived.Length)
                {
                    return false;
                }

                derived.CopyTo(destination);
                return true;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(derived);
            }
        }
    }

    /// <summary>
    /// Derives a key and returns it as a lowercase hexadecimal string.
    /// </summary>
    /// <returns>The derived key as a lowercase hexadecimal string.</returns>
    /// <exception cref="InvalidOperationException">Thrown when password or salt has not been set.</exception>
    /// <remarks>
    /// <para>
    /// This is a convenience method equivalent to calling <see cref="DeriveKey"/> and converting the result.
    /// </para>
    /// <para>
    /// Example:
    /// <code>
    /// using var kdf = HeroCryptBuilder.DeriveKey()
    ///     .WithArgon2id()
    ///     .WithPassword("secret")
    ///     .WithRandomSalt();
    /// var derivedKeyHex = kdf.DeriveKeyToHex();
    /// var saltHex = kdf.GetSaltAsHex();
    /// // Store both derivedKeyHex and saltHex
    /// </code>
    /// </para>
    /// </remarks>
    /// <seealso cref="DeriveKeyToBase64"/>
    /// <seealso cref="DeriveKeyToBase64Url"/>
    public string DeriveKeyToHex()
    {
        var key = DeriveKey();
        return TextEncodings.ToHexLower(key);
    }

    /// <summary>
    /// Derives a key and returns it as a Base64-encoded string.
    /// </summary>
    /// <returns>The derived key as a Base64-encoded string.</returns>
    /// <exception cref="InvalidOperationException">Thrown when password or salt has not been set.</exception>
    /// <remarks>
    /// This is a convenience method equivalent to calling <see cref="DeriveKey"/> and converting the result.
    /// Useful when storing derived keys in JSON, databases, or other text-based formats.
    /// </remarks>
    /// <seealso cref="DeriveKeyToHex"/>
    /// <seealso cref="DeriveKeyToBase64Url"/>
    public string DeriveKeyToBase64()
    {
        var key = DeriveKey();
        return Convert.ToBase64String(key);
    }

    /// <summary>
    /// Derives a key and returns it as a URL-safe Base64-encoded string (no padding).
    /// </summary>
    /// <returns>The derived key as a URL-safe Base64-encoded string.</returns>
    /// <exception cref="InvalidOperationException">Thrown when password or salt has not been set.</exception>
    /// <remarks>
    /// <para>
    /// URL-safe Base64 replaces '+' with '-', '/' with '_', and omits padding '=' characters.
    /// </para>
    /// <para>
    /// Use this when embedding derived keys in URLs or when standard Base64 characters may cause issues.
    /// </para>
    /// </remarks>
    /// <seealso cref="DeriveKeyToHex"/>
    /// <seealso cref="DeriveKeyToBase64"/>
    public string DeriveKeyToBase64Url()
    {
        var key = DeriveKey();
        return TextEncodings.ToBase64Url(key);
    }

    private byte[] DeriveBcryptKey(byte[] passwordBytes, byte[] saltBytes, int requestedOutputLength, SecurityPolicyOptions effectivePolicy)
    {
        if (outputLengthExplicitlySet && requestedOutputLength != BcryptCore.HashSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(requestedOutputLength),
                requestedOutputLength,
                $"bcrypt produces a fixed {BcryptCore.HashSize}-byte raw hash. Use WithOutputLength({BcryptCore.HashSize}) or BcryptBuilder for MCF strings.");
        }

        return new BcryptCore(effectivePolicy).ComputeRawHash(passwordBytes, saltBytes, DefaultBcryptCost);
    }
}
