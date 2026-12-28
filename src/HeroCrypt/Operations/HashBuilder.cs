using System.Buffers;
using System.Security.Cryptography;
using HeroCrypt.Operations.Internal;
using HeroCrypt.Primitives.Blake2b;
using HeroCrypt.Primitives.Blake2s;
using HeroCrypt.Primitives.Blake3;
using HeroCrypt.Primitives.Ripemd160;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Fluent builder for hashing operations.
/// </summary>
/// <remarks>
/// <para>
/// This builder implements <see cref="IDisposable"/> to securely clear sensitive key material
/// from memory when the builder is no longer needed. It is recommended to use this builder
/// within a <c>using</c> statement when performing keyed hashing (HMAC).
/// </para>
/// <para>
/// This class is thread-safe. All public methods can be safely called from multiple threads concurrently.
/// </para>
/// <example>
/// <para><b>Basic hashing with SHA-256:</b></para>
/// <code>
/// var hasher = HeroCryptBuilder.Hash().WithSha256();
/// string hashHex = hasher.ComputeHashToHex("Hello, World!");
/// </code>
/// </example>
/// <example>
/// <para><b>Keyed hashing with HMAC-SHA256:</b></para>
/// <code>
/// using var hasher = HeroCryptBuilder.Hash()
///     .WithSha256()
///     .WithKey(secretKey);
/// byte[] mac = hasher.ComputeHash(data);
/// </code>
/// </example>
/// <example>
/// <para><b>Using Blake2b for fast, secure hashing:</b></para>
/// <code>
/// var hasher = HeroCryptBuilder.Hash().WithBlake2b256();
/// string hashBase64 = hasher.ComputeHashToBase64(document);
/// </code>
/// </example>
/// </remarks>
public sealed class HashBuilder : IDisposable
{
    private readonly SyncLock syncLock = SyncLock.Create();
    private readonly SecurityPolicyOptions? securityPolicy;
    private HashingAlgorithm algorithm = HashingAlgorithm.Sha256;
    private byte[]? key;
    private int? outputLength;
    private bool allowLegacyAlgorithms;
    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="HashBuilder"/> class.
    /// </summary>
    /// <param name="securityPolicy">Optional security policy. If null, resolves <see cref="SecurityPolicy.CurrentPolicy"/> at operation time.</param>
    internal HashBuilder(SecurityPolicyOptions? securityPolicy = null)
    {
        this.securityPolicy = securityPolicy;
    }

    private void ThrowIfDisposed()
    {
#if NETSTANDARD
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(HashBuilder));
        }
#else
        ObjectDisposedException.ThrowIf(disposed, this);
#endif
    }

    private void ClearKey()
    {
        if (key == null) return;
        SecureMemoryOperations.SecureClear(key);
        key = null;
    }

    /// <summary>
    /// Releases all resources used by this builder and securely clears sensitive key material.
    /// </summary>
    public void Dispose()
    {
        using (syncLock.EnterScope())
        {
            if (disposed) return;
            ClearKey();
            disposed = true;
        }
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Allows the use of legacy/deprecated algorithms (MD5, SHA-1) for this builder instance.
    /// </summary>
    /// <remarks>
    /// <para>
    /// By default, legacy algorithms are blocked to prevent accidental use of insecure cryptography.
    /// Call this method to explicitly opt-in to legacy algorithm support for compatibility scenarios.
    /// </para>
    /// <para>
    /// <b>Warning:</b> Only use legacy algorithms when absolutely necessary for interoperability
    /// with existing systems. For new applications, use SHA-256, SHA-3, or Blake2b.
    /// </para>
    /// </remarks>
    /// <returns>This builder instance for method chaining.</returns>
    public HashBuilder AllowLegacyAlgorithms()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            allowLegacyAlgorithms = true;
            return this;
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SHA-2 Family
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Sets the hash algorithm to use.
    /// </summary>
    public HashBuilder WithAlgorithm(HashingAlgorithm algorithm)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            this.algorithm = algorithm;
            return this;
        }
    }

    /// <summary>
    /// Use SHA-224 for hashing (28-byte digest).
    /// </summary>
    /// <remarks>
    /// Blocked under <see cref="SecurityLevel.Strict"/> policy.
    /// </remarks>
    public HashBuilder WithSha224() => WithAlgorithm(HashingAlgorithm.Sha224);

    /// <summary>
    /// Use SHA-256 for hashing (default).
    /// </summary>
    public HashBuilder WithSha256() => WithAlgorithm(HashingAlgorithm.Sha256);

    /// <summary>
    /// Use SHA-384 for hashing.
    /// </summary>
    public HashBuilder WithSha384() => WithAlgorithm(HashingAlgorithm.Sha384);

    /// <summary>
    /// Use SHA-512 for hashing.
    /// </summary>
    public HashBuilder WithSha512() => WithAlgorithm(HashingAlgorithm.Sha512);

    /// <summary>
    /// Use SHA-512/256 for hashing (32-byte digest).
    /// </summary>
    public HashBuilder WithSha512_256() => WithAlgorithm(HashingAlgorithm.Sha512_256);

    // ─────────────────────────────────────────────────────────────────────────
    // SHA-3 Family (.NET 8+)
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Use SHA3-256 for hashing.
    /// </summary>
    /// <remarks>Requires .NET 8 or later.</remarks>
    public HashBuilder WithSha3_256() => WithAlgorithm(HashingAlgorithm.Sha3_256);

    /// <summary>
    /// Use SHA3-384 for hashing.
    /// </summary>
    /// <remarks>Requires .NET 8 or later.</remarks>
    public HashBuilder WithSha3_384() => WithAlgorithm(HashingAlgorithm.Sha3_384);

    /// <summary>
    /// Use SHA3-512 for hashing.
    /// </summary>
    /// <remarks>Requires .NET 8 or later.</remarks>
    public HashBuilder WithSha3_512() => WithAlgorithm(HashingAlgorithm.Sha3_512);

    // ─────────────────────────────────────────────────────────────────────────
    // SHAKE XOF (.NET 9+)
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Use SHAKE128 extendable output function.
    /// </summary>
    /// <param name="outputLength">Desired output length in bytes.</param>
    /// <remarks>Requires .NET 9 or later.</remarks>
    public HashBuilder WithShake128(int outputLength)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            algorithm = HashingAlgorithm.Shake128;
            this.outputLength = outputLength;
            return this;
        }
    }

    /// <summary>
    /// Use SHAKE256 extendable output function.
    /// </summary>
    /// <param name="outputLength">Desired output length in bytes.</param>
    /// <remarks>Requires .NET 9 or later.</remarks>
    public HashBuilder WithShake256(int outputLength)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            algorithm = HashingAlgorithm.Shake256;
            this.outputLength = outputLength;
            return this;
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Blake Family
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Use Blake2b with 256-bit output.
    /// </summary>
    public HashBuilder WithBlake2b256() => WithAlgorithm(HashingAlgorithm.Blake2b256);

    /// <summary>
    /// Use Blake2b with 512-bit output.
    /// </summary>
    public HashBuilder WithBlake2b512() => WithAlgorithm(HashingAlgorithm.Blake2b512);

    /// <summary>
    /// Use Blake2s with 256-bit output (32 bytes).
    /// </summary>
    public HashBuilder WithBlake2s256() => WithAlgorithm(HashingAlgorithm.Blake2s256);

    /// <summary>
    /// Use BLAKE3 with default 256-bit output (32 bytes).
    /// </summary>
    public HashBuilder WithBlake3()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            algorithm = HashingAlgorithm.Blake3;
            outputLength = null;
            return this;
        }
    }

    /// <summary>
    /// Use BLAKE3 extendable output function (XOF) with a custom output length.
    /// </summary>
    /// <param name="outputLength">Desired positive output length in bytes.</param>
    public HashBuilder WithBlake3(int outputLength)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            algorithm = HashingAlgorithm.Blake3;
            this.outputLength = outputLength;
            return this;
        }
    }

    /// <summary>
    /// Use RIPEMD-160 for hashing (legacy compatibility, e.g., Bitcoin HASH160 / OpenPGP).
    /// </summary>
    /// <remarks>
    /// Blocked under <see cref="SecurityLevel.Strict"/> and <see cref="SecurityLevel.Compliance"/> policies.
    /// </remarks>
    public HashBuilder WithRipemd160() => WithAlgorithm(HashingAlgorithm.Ripemd160);

    // ─────────────────────────────────────────────────────────────────────────
    // Legacy Algorithms (NOT RECOMMENDED)
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Use SHA-1 for hashing.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>WARNING:</b> SHA-1 is cryptographically broken.
    /// Only use for legacy compatibility (Git, old certificates).
    /// </para>
    /// <para>
    /// Requires calling <see cref="AllowLegacyAlgorithms"/> first, otherwise throws
    /// <see cref="SecurityPolicyException"/>.
    /// </para>
    /// </remarks>
    /// <exception cref="SecurityPolicyException">
    /// Thrown if <see cref="AllowLegacyAlgorithms"/> was not called.
    /// </exception>
    [Obsolete("SHA-1 is cryptographically broken. Use WithSha256() or WithSha3_256() for new applications.")]
    public HashBuilder WithSha1()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ThrowIfLegacyNotAllowed("SHA-1", "Use SHA-256 or SHA-3 instead.");
            algorithm = HashingAlgorithm.Sha1;
            return this;
        }
    }

    /// <summary>
    /// Use MD5 for hashing.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>WARNING:</b> MD5 is cryptographically broken.
    /// Only use for checksums, cache keys, or legacy compatibility.
    /// </para>
    /// <para>
    /// Requires calling <see cref="AllowLegacyAlgorithms"/> first, otherwise throws
    /// <see cref="SecurityPolicyException"/>.
    /// </para>
    /// </remarks>
    /// <exception cref="SecurityPolicyException">
    /// Thrown if <see cref="AllowLegacyAlgorithms"/> was not called.
    /// </exception>
    [Obsolete("MD5 is cryptographically broken. Use WithSha256() or WithBlake2b256() for new applications.")]
    public HashBuilder WithMd5()
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ThrowIfLegacyNotAllowed("MD5", "Use SHA-256 or Blake2b instead.");
            algorithm = HashingAlgorithm.Md5;
            return this;
        }
    }

    private void ThrowIfLegacyNotAllowed(string algorithmName, string recommendation)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
        if (effectivePolicy.Level is SecurityLevel.Strict or SecurityLevel.Compliance)
        {
            throw new SecurityPolicyException(
                algorithmName,
                recommendation,
                $"{algorithmName} is not permitted under {effectivePolicy.Level} security policy",
                effectivePolicy.Level);
        }

        if (!allowLegacyAlgorithms)
        {
            throw new SecurityPolicyException(
                algorithmName,
                recommendation,
                $"{algorithmName} is a deprecated/insecure algorithm",
                effectivePolicy.Level);
        }
    }

    private SecurityPolicyOptions ResolveEffectivePolicy(HashingAlgorithm targetAlgorithm)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(securityPolicy);
#pragma warning disable CS0618 // Internal opt-in check for explicitly allowed legacy algorithms
        if (allowLegacyAlgorithms &&
            effectivePolicy.Level == SecurityLevel.Standard &&
            targetAlgorithm is HashingAlgorithm.Md5 or HashingAlgorithm.Sha1)
        {
            // Scoped opt-in allows only MD5/SHA-1 under Standard policy;
            // it never overrides Strict or Compliance or unrelated algorithms.
            CryptoAudit.CheckAlgorithm(targetAlgorithm == HashingAlgorithm.Md5 ? "MD5" : "SHA-1");
            return effectivePolicy with { Level = SecurityLevel.None };
        }
#pragma warning restore CS0618

        return effectivePolicy;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Keyed Hashing
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Sets the key for keyed hashing (HMAC for SHA family, native keyed mode for Blake2).
    /// </summary>
    public HashBuilder WithKey(byte[] key)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearKey();
            this.key = [.. key];
            return this;
        }
    }

    /// <summary>
    /// Sets the key for keyed hashing (HMAC for SHA family, native keyed mode for Blake2) from a read-only span.
    /// </summary>
    /// <param name="key">The key bytes. A copy is made internally.</param>
    /// <returns>This builder instance for method chaining.</returns>
    public HashBuilder WithKey(ReadOnlySpan<byte> key)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            ClearKey();
            this.key = key.ToArray();
            return this;
        }
    }

    /// <summary>
    /// Sets the key for keyed hashing from a hexadecimal string.
    /// </summary>
    /// <param name="hexKey">The key as a hexadecimal string (case-insensitive).</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <exception cref="FormatException">Thrown if the string is not a valid hexadecimal string.</exception>
    /// <seealso cref="WithKeyFromBase64"/>
    /// <seealso cref="WithKeyFromBase64Url"/>
    public HashBuilder WithKeyFromHex(string hexKey)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromHexString(hexKey);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Sets the key for keyed hashing from a Base64-encoded string.
    /// </summary>
    /// <param name="base64Key">The key as a Base64-encoded string.</param>
    /// <returns>This builder instance for method chaining.</returns>
    /// <exception cref="FormatException">Thrown if the string is not valid Base64.</exception>
    /// <seealso cref="WithKeyFromHex"/>
    /// <seealso cref="WithKeyFromBase64Url"/>
    public HashBuilder WithKeyFromBase64(string base64Key)
    {
        ThrowIfDisposed();
        var keyBytes = Convert.FromBase64String(base64Key);
        return WithKey(keyBytes);
    }

    /// <summary>
    /// Sets the key for keyed hashing from a URL-safe Base64-encoded string.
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
    public HashBuilder WithKeyFromBase64Url(string base64UrlKey)
    {
        ThrowIfDisposed();
        var keyBytes = TextEncodings.FromBase64Url(base64UrlKey);
        return WithKey(keyBytes);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Compute Hash
    // ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// Computes the hash of the data.
    /// </summary>
    public byte[] ComputeHash(byte[] data)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            if (data is null)
                throw new ArgumentException("Data cannot be null.", nameof(data));
            InputValidator.ValidateByteArray(data, nameof(data), allowEmpty: true);

            if (key != null)
            {
                InputValidator.ValidateByteArray(key, nameof(key));
                return ComputeKeyed(data, key, algorithm, outputLength);
            }

            return Compute(data, algorithm, outputLength);
        }
    }

    /// <summary>
    /// Computes the hash of the provided span data.
    /// </summary>
    /// <param name="data">The data to hash.</param>
    /// <returns>The computed hash.</returns>
    public byte[] ComputeHash(ReadOnlySpan<byte> data)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            if (key != null)
            {
                InputValidator.ValidateByteArray(key, nameof(key));
                return ComputeKeyedSpan(data, key, algorithm, outputLength);
            }

            return ComputeSpan(data, algorithm, outputLength);
        }
    }

    /// <summary>
    /// Attempts to compute the hash of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The data to hash.</param>
    /// <param name="destination">The buffer to receive the computed hash.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, contains the number of bytes written to <paramref name="destination"/>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough to receive the hash; otherwise, <see langword="false"/>.</returns>
    public bool TryComputeHash(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            var expectedLength = GetDigestLength(algorithm, outputLength);
            if (destination.Length < expectedLength)
            {
                bytesWritten = 0;
                return false;
            }

            if (key != null)
            {
                InputValidator.ValidateByteArray(key, nameof(key));
                return TryComputeKeyedSpan(data, key, algorithm, outputLength, destination, out bytesWritten);
            }

            return TryComputeSpan(data, algorithm, outputLength, destination, out bytesWritten);
        }
    }

    /// <summary>
    /// Computes the hash of all bytes read from <paramref name="stream"/>.
    /// </summary>
    /// <param name="stream">The readable stream to hash.</param>
    /// <returns>The computed hash.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is null.</exception>
    public byte[] ComputeHash(Stream stream)
    {
#if NETSTANDARD
        if (stream is null)
            throw new ArgumentNullException(nameof(stream));
#else
        ArgumentNullException.ThrowIfNull(stream);
#endif

        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();

            if (key != null)
            {
                InputValidator.ValidateByteArray(key, nameof(key));
            }

            if (TryComputeCustomStream(stream, algorithm, key, outputLength, out var customResult))
            {
                return customResult!;
            }

            if (TryCreateIncrementalHash(algorithm, key, out var incrementalHash))
            {
                using (incrementalHash!)
                {
                    var buffer = ArrayPool<byte>.Shared.Rent(81920);
                    try
                    {
                        int bytesRead;
                        while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            incrementalHash!.AppendData(buffer, 0, bytesRead);
                        }

                        return incrementalHash!.GetHashAndReset();
                    }
                    finally
                    {
                        SecureMemoryOperations.SecureClear(buffer);
                        ArrayPool<byte>.Shared.Return(buffer);
                    }
                }
            }

            using var memory = new MemoryStream();
            var copyBuffer = ArrayPool<byte>.Shared.Rent(81920);
            try
            {
                int bytesRead;
                while ((bytesRead = stream.Read(copyBuffer, 0, copyBuffer.Length)) > 0)
                {
                    memory.Write(copyBuffer, 0, bytesRead);
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(copyBuffer);
                ArrayPool<byte>.Shared.Return(copyBuffer);
            }

            var data = memory.ToArray();
            return key != null ? ComputeKeyed(data, key, algorithm, outputLength) : Compute(data, algorithm, outputLength);
        }
    }

    /// <summary>
    /// Asynchronously computes the hash of all bytes read from <paramref name="stream"/>.
    /// </summary>
    /// <param name="stream">The readable stream to hash.</param>
    /// <param name="cancellationToken">A token to monitor for cancellation requests.</param>
    /// <returns>A task that resolves to the computed hash.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="stream"/> is null.</exception>
    public async Task<byte[]> ComputeHashAsync(Stream stream, CancellationToken cancellationToken = default)
    {
#if NETSTANDARD
        if (stream is null)
            throw new ArgumentNullException(nameof(stream));
#else
        ArgumentNullException.ThrowIfNull(stream);
#endif

        HashingAlgorithm targetAlgorithm;
        byte[]? keySnapshot;
        int? targetOutputLength;
        using (syncLock.EnterScope())
        {
            ThrowIfDisposed();
            targetAlgorithm = algorithm;
            targetOutputLength = outputLength;
            if (key != null)
            {
                InputValidator.ValidateByteArray(key, nameof(key));
                keySnapshot = [.. key];
            }
            else
            {
                keySnapshot = null;
            }
        }

        try
        {
            if (IsCustomStreamingAlgorithm(targetAlgorithm))
            {
                return await ComputeCustomStreamAsync(stream, targetAlgorithm, keySnapshot, targetOutputLength, cancellationToken).ConfigureAwait(false);
            }

            if (TryCreateIncrementalHash(targetAlgorithm, keySnapshot, out var incrementalHash))
            {
                using (incrementalHash!)
                {
                    var buffer = ArrayPool<byte>.Shared.Rent(81920);
                    try
                    {
                        int bytesRead;
#if NETSTANDARD2_0
                        while ((bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
#else
                        while ((bytesRead = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false)) > 0)
#endif
                        {
                            incrementalHash!.AppendData(buffer, 0, bytesRead);
                        }

                        return incrementalHash!.GetHashAndReset();
                    }
                    finally
                    {
                        SecureMemoryOperations.SecureClear(buffer);
                        ArrayPool<byte>.Shared.Return(buffer);
                    }
                }
            }

            using var memory = new MemoryStream();
            var copyBuffer = ArrayPool<byte>.Shared.Rent(81920);
            try
            {
                int bytesRead;
#if NETSTANDARD2_0
                while ((bytesRead = await stream.ReadAsync(copyBuffer, 0, copyBuffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
#else
                while ((bytesRead = await stream.ReadAsync(copyBuffer.AsMemory(0, copyBuffer.Length), cancellationToken).ConfigureAwait(false)) > 0)
#endif
                {
                    memory.Write(copyBuffer, 0, bytesRead);
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(copyBuffer);
                ArrayPool<byte>.Shared.Return(copyBuffer);
            }

            var data = memory.ToArray();
            return keySnapshot != null
                ? ComputeKeyed(data, keySnapshot, targetAlgorithm, targetOutputLength)
                : Compute(data, targetAlgorithm, targetOutputLength);
        }
        finally
        {
            if (keySnapshot != null)
            {
                SecureMemoryOperations.SecureClear(keySnapshot);
            }
        }
    }

    /// <summary>
    /// Computes the hash of the string data using UTF-8 encoding.
    /// </summary>
    /// <param name="data">The string data to hash.</param>
    /// <returns>The computed hash.</returns>
    public byte[] ComputeHash(string data)
    {
        return ComputeHash(System.Text.Encoding.UTF8.GetBytes(data));
    }

    /// <summary>
    /// Computes the hash of the data and returns it as a lowercase hexadecimal string.
    /// </summary>
    /// <param name="data">The data to hash.</param>
    /// <returns>The computed hash as a lowercase hexadecimal string.</returns>
    /// <remarks>
    /// This is a convenience method for scenarios where the hash needs to be stored or compared as text.
    /// For example: <c>"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"</c> (SHA-256 of empty string).
    /// </remarks>
    /// <seealso cref="ComputeHashToBase64(byte[])"/>
    /// <seealso cref="ComputeHashToBase64Url(byte[])"/>
    public string ComputeHashToHex(byte[] data)
    {
        var hash = ComputeHash(data);
        return TextEncodings.ToHexLower(hash);
    }

    /// <summary>
    /// Computes the hash of the string data (UTF-8 encoded) and returns it as a lowercase hexadecimal string.
    /// </summary>
    /// <param name="data">The string data to hash.</param>
    /// <returns>The computed hash as a lowercase hexadecimal string.</returns>
    /// <remarks>
    /// This is a convenience method for scenarios where the hash needs to be stored or compared as text.
    /// For example: <c>"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"</c> (SHA-256 of empty string).
    /// </remarks>
    public string ComputeHashToHex(string data)
    {
        return ComputeHashToHex(System.Text.Encoding.UTF8.GetBytes(data));
    }

    /// <summary>
    /// Computes the hash of the data and returns it as a Base64-encoded string.
    /// </summary>
    /// <param name="data">The data to hash.</param>
    /// <returns>The computed hash as a Base64-encoded string.</returns>
    /// <remarks>
    /// This is a convenience method for scenarios where the hash needs to be stored compactly as text,
    /// such as in HTTP headers, JWTs, or configuration files.
    /// </remarks>
    /// <seealso cref="ComputeHashToHex(byte[])"/>
    /// <seealso cref="ComputeHashToBase64Url(byte[])"/>
    public string ComputeHashToBase64(byte[] data)
    {
        var hash = ComputeHash(data);
        return Convert.ToBase64String(hash);
    }

    /// <summary>
    /// Computes the hash of the string data (UTF-8 encoded) and returns it as a Base64-encoded string.
    /// </summary>
    /// <param name="data">The string data to hash.</param>
    /// <returns>The computed hash as a Base64-encoded string.</returns>
    /// <remarks>
    /// This is a convenience method for scenarios where the hash needs to be stored compactly as text,
    /// such as in HTTP headers, JWTs, or configuration files.
    /// </remarks>
    public string ComputeHashToBase64(string data)
    {
        return ComputeHashToBase64(System.Text.Encoding.UTF8.GetBytes(data));
    }

    /// <summary>
    /// Computes the hash of the data and returns it as a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="data">The data to hash.</param>
    /// <returns>The computed hash as a URL-safe Base64-encoded string (no padding).</returns>
    /// <remarks>
    /// <para>
    /// URL-safe Base64 replaces '+' with '-', '/' with '_', and omits padding '=' characters.
    /// </para>
    /// <para>
    /// Use this method when embedding hashes in URLs, JWT tokens, or other contexts where
    /// standard Base64 characters may cause issues.
    /// </para>
    /// </remarks>
    /// <seealso cref="ComputeHashToHex(byte[])"/>
    /// <seealso cref="ComputeHashToBase64(byte[])"/>
    public string ComputeHashToBase64Url(byte[] data)
    {
        var hash = ComputeHash(data);
        return TextEncodings.ToBase64Url(hash);
    }

    /// <summary>
    /// Computes the hash of the string data (UTF-8 encoded) and returns it as a URL-safe Base64-encoded string.
    /// </summary>
    /// <param name="data">The string data to hash.</param>
    /// <returns>The computed hash as a URL-safe Base64-encoded string (no padding).</returns>
    public string ComputeHashToBase64Url(string data)
    {
        return ComputeHashToBase64Url(System.Text.Encoding.UTF8.GetBytes(data));
    }

    private byte[] Compute(byte[] data, HashingAlgorithm algorithm, int? outputLength)
    {
        var effectivePolicy = ResolveEffectivePolicy(algorithm);
        var shaCore = new ShaCore(effectivePolicy);
        var blake2bCore = new Blake2bCore(effectivePolicy);

        return algorithm switch
        {
            // SHA-2 Family
            HashingAlgorithm.Sha224 => ComputeSha224(data, effectivePolicy),
            HashingAlgorithm.Sha256 => shaCore.ComputeHashSha256(data),
            HashingAlgorithm.Sha384 => shaCore.ComputeHashSha384(data),
            HashingAlgorithm.Sha512 => shaCore.ComputeHashSha512(data),
            HashingAlgorithm.Sha512_256 => ComputeSha512_256(data, effectivePolicy),

            // SHA-3 Family (.NET 8+)
            HashingAlgorithm.Sha3_256 => ComputeSha3_256(data),
            HashingAlgorithm.Sha3_384 => ComputeSha3_384(data),
            HashingAlgorithm.Sha3_512 => ComputeSha3_512(data),

            // SHAKE XOF (.NET 9+)
            HashingAlgorithm.Shake128 => ComputeShake128(data, outputLength ?? 32),
            HashingAlgorithm.Shake256 => ComputeShake256(data, outputLength ?? 64),

            // Blake Family
            HashingAlgorithm.Blake2b256 => blake2bCore.ComputeHash(data, outputLength: 32),
            HashingAlgorithm.Blake2b512 => blake2bCore.ComputeHash(data, outputLength: 64),
            HashingAlgorithm.Blake2s256 => Blake2sCore.ComputeHashStatic(data, outputLength: 32, policy: effectivePolicy),
            HashingAlgorithm.Blake3 => ComputeBlake3(data, outputLength ?? Blake3Core.DefaultDigestSize, effectivePolicy),

            // Legacy (suppress obsolete warning for internal switch - user already warned at builder method)
#pragma warning disable CS0618
            HashingAlgorithm.Sha1 => shaCore.ComputeHashSha1(data),
            HashingAlgorithm.Md5 => shaCore.ComputeHashMd5(data),
#pragma warning restore CS0618

            // RIPEMD-160 (legacy)
            HashingAlgorithm.Ripemd160 => ComputeRipemd160(data, effectivePolicy),

            _ => throw new NotSupportedException($"Algorithm {algorithm} is not supported")
        };
    }

    private byte[] ComputeKeyed(byte[] data, byte[] key, HashingAlgorithm algorithm, int? targetOutputLength = null)
    {
        var effectivePolicy = ResolveEffectivePolicy(algorithm);
        var shaCore = new ShaCore(effectivePolicy);
        var blake2bCore = new Blake2bCore(effectivePolicy);

        return algorithm switch
        {
            // SHA-2 Family HMAC
            HashingAlgorithm.Sha224 => ComputeHmacSha224(data, key, effectivePolicy),
            HashingAlgorithm.Sha256 => shaCore.ComputeHashHmacSha256(data, key),
            HashingAlgorithm.Sha384 => shaCore.ComputeHashHmacSha384(data, key),
            HashingAlgorithm.Sha512 => shaCore.ComputeHashHmacSha512(data, key),
            HashingAlgorithm.Sha512_256 => ComputeHmacSha512_256(data, key, effectivePolicy),

            // SHA-3 does not have HMAC variants in .NET - use SHA-2 HMAC or Blake2b keyed
            HashingAlgorithm.Sha3_256 => throw new NotSupportedException($"Keyed hashing with {algorithm} is not supported. Use SHA-256 HMAC or Blake2b keyed mode instead."),
            HashingAlgorithm.Sha3_384 => throw new NotSupportedException($"Keyed hashing with {algorithm} is not supported. Use SHA-384 HMAC or Blake2b keyed mode instead."),
            HashingAlgorithm.Sha3_512 => throw new NotSupportedException($"Keyed hashing with {algorithm} is not supported. Use SHA-512 HMAC or Blake2b keyed mode instead."),

            // SHAKE XOF does not support keyed mode
            HashingAlgorithm.Shake128 => throw new NotSupportedException($"Keyed hashing with {algorithm} is not supported."),
            HashingAlgorithm.Shake256 => throw new NotSupportedException($"Keyed hashing with {algorithm} is not supported."),

            // Blake Family (native keyed mode)
            HashingAlgorithm.Blake2b256 => blake2bCore.ComputeHash(data, outputLength: 32, key),
            HashingAlgorithm.Blake2b512 => blake2bCore.ComputeHash(data, outputLength: 64, key),
            HashingAlgorithm.Blake2s256 => Blake2sCore.ComputeHashStatic(data, outputLength: 32, key: key, policy: effectivePolicy),
            HashingAlgorithm.Blake3 => ComputeBlake3Keyed(data, key, targetOutputLength ?? Blake3Core.DefaultDigestSize, effectivePolicy),

            // Legacy HMAC (suppress obsolete warning for internal switch - user already warned at builder method)
#pragma warning disable CS0618
            HashingAlgorithm.Sha1 => shaCore.ComputeHashHmacSha1(data, key),
            HashingAlgorithm.Md5 => shaCore.ComputeHashHmacMd5(data, key),
#pragma warning restore CS0618

            HashingAlgorithm.Ripemd160 => throw new NotSupportedException($"Keyed hashing with {algorithm} is not supported."),

            _ => throw new NotSupportedException($"Keyed hashing with {algorithm} is not supported")
        };
    }

    private static byte[] ComputeSha224(ReadOnlySpan<byte> data, SecurityPolicyOptions effectivePolicy)
    {
        effectivePolicy.ValidateHash("SHA-224");
        return Sha224Core.Hash(data);
    }

    private static byte[] ComputeHmacSha224(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, SecurityPolicyOptions effectivePolicy)
    {
        effectivePolicy.ValidateHash("SHA-224");
        return Sha224Core.ComputeHmac(keyBytes, data);
    }

    private static byte[] ComputeSha512_256(ReadOnlySpan<byte> data, SecurityPolicyOptions effectivePolicy)
    {
        effectivePolicy.ValidateHash("SHA-512/256");
        return Sha512_256Core.Hash(data);
    }

    private static byte[] ComputeHmacSha512_256(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, SecurityPolicyOptions effectivePolicy)
    {
        effectivePolicy.ValidateHash("SHA-512/256");
        return Sha512_256Core.ComputeHmac(keyBytes, data);
    }

    private static byte[] ComputeBlake3(ReadOnlySpan<byte> data, int outputLen, SecurityPolicyOptions effectivePolicy)
    {
        effectivePolicy.ValidateHash("BLAKE3");
        return Blake3Core.Hash(data, ValidateXofOutputLength(outputLen));
    }

    private static byte[] ComputeBlake3Keyed(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, int outputLen, SecurityPolicyOptions effectivePolicy)
    {
        effectivePolicy.ValidateHash("BLAKE3");
        return Blake3Core.HashKeyed(keyBytes, data, ValidateXofOutputLength(outputLen));
    }

    private static byte[] ComputeRipemd160(ReadOnlySpan<byte> data, SecurityPolicyOptions effectivePolicy)
    {
        effectivePolicy.ValidateHash("RIPEMD-160");
        return Ripemd160Core.Hash(data);
    }

    private static int GetDigestLength(HashingAlgorithm targetAlgorithm, int? targetOutputLength)
    {
        return targetAlgorithm switch
        {
#pragma warning disable CS0618
            HashingAlgorithm.Md5 => 16,
            HashingAlgorithm.Sha1 => 20,
#pragma warning restore CS0618
            HashingAlgorithm.Ripemd160 => Ripemd160Core.DigestSize,
            HashingAlgorithm.Sha224 => Sha224Core.DigestSize,
            HashingAlgorithm.Sha256 => 32,
            HashingAlgorithm.Sha384 => 48,
            HashingAlgorithm.Sha512 => 64,
            HashingAlgorithm.Sha512_256 => Sha512_256Core.DigestSize,
            HashingAlgorithm.Sha3_256 => 32,
            HashingAlgorithm.Sha3_384 => 48,
            HashingAlgorithm.Sha3_512 => 64,
            HashingAlgorithm.Blake2b256 => 32,
            HashingAlgorithm.Blake2b512 => 64,
            HashingAlgorithm.Blake2s256 => Blake2sCore.DefaultDigestSize,
            HashingAlgorithm.Blake3 => ValidateXofOutputLength(targetOutputLength ?? Blake3Core.DefaultDigestSize),
            HashingAlgorithm.Shake128 => ValidateXofOutputLength(targetOutputLength ?? 32),
            HashingAlgorithm.Shake256 => ValidateXofOutputLength(targetOutputLength ?? 64),
            _ => throw new NotSupportedException($"Algorithm {targetAlgorithm} is not supported")
        };
    }

    private static int ValidateXofOutputLength(int length)
    {
        if (length <= 0)
        {
            throw new ArgumentException("Output length must be positive", nameof(length));
        }

        return length;
    }

    private byte[] ComputeSpan(ReadOnlySpan<byte> data, HashingAlgorithm targetAlgorithm, int? targetOutputLength)
    {
        var effectivePolicy = ResolveEffectivePolicy(targetAlgorithm);
        return targetAlgorithm switch
        {
            HashingAlgorithm.Sha224 => ComputeSha224(data, effectivePolicy),
            HashingAlgorithm.Sha512_256 => ComputeSha512_256(data, effectivePolicy),
            HashingAlgorithm.Blake2b256 => Blake2bCore.ComputeHashStatic(data, outputLength: 32, policy: effectivePolicy),
            HashingAlgorithm.Blake2b512 => Blake2bCore.ComputeHashStatic(data, outputLength: 64, policy: effectivePolicy),
            HashingAlgorithm.Blake2s256 => Blake2sCore.ComputeHashStatic(data, outputLength: 32, policy: effectivePolicy),
            HashingAlgorithm.Blake3 => ComputeBlake3(data, targetOutputLength ?? Blake3Core.DefaultDigestSize, effectivePolicy),
            HashingAlgorithm.Ripemd160 => ComputeRipemd160(data, effectivePolicy),
#if !NETSTANDARD
            HashingAlgorithm.Sha256 => ComputeSha256Span(data, effectivePolicy),
            HashingAlgorithm.Sha384 => ComputeSha384Span(data, effectivePolicy),
            HashingAlgorithm.Sha512 => ComputeSha512Span(data, effectivePolicy),
#pragma warning disable CS0618, CA5350, CA5351
            HashingAlgorithm.Sha1 => ComputeSha1Span(data, effectivePolicy),
            HashingAlgorithm.Md5 => ComputeMd5Span(data, effectivePolicy),
#pragma warning restore CS0618, CA5350, CA5351
            HashingAlgorithm.Sha3_256 when SHA3_256.IsSupported => ComputeSha3_256Span(data, effectivePolicy),
            HashingAlgorithm.Sha3_384 when SHA3_384.IsSupported => ComputeSha3_384Span(data, effectivePolicy),
            HashingAlgorithm.Sha3_512 when SHA3_512.IsSupported => ComputeSha3_512Span(data, effectivePolicy),
#if NET9_0_OR_GREATER
            HashingAlgorithm.Shake128 when Shake128.IsSupported => ComputeShake128Span(data, targetOutputLength ?? 32, effectivePolicy),
            HashingAlgorithm.Shake256 when Shake256.IsSupported => ComputeShake256Span(data, targetOutputLength ?? 64, effectivePolicy),
#endif
            _ => Compute(data.ToArray(), targetAlgorithm, targetOutputLength)
#else
            _ => Compute(data.ToArray(), targetAlgorithm, targetOutputLength)
#endif
        };
    }

    private byte[] ComputeKeyedSpan(ReadOnlySpan<byte> data, byte[] keyBytes, HashingAlgorithm targetAlgorithm, int? targetOutputLength = null)
    {
        var effectivePolicy = ResolveEffectivePolicy(targetAlgorithm);
        return targetAlgorithm switch
        {
            HashingAlgorithm.Sha224 => ComputeHmacSha224(data, keyBytes, effectivePolicy),
            HashingAlgorithm.Sha512_256 => ComputeHmacSha512_256(data, keyBytes, effectivePolicy),
            HashingAlgorithm.Blake2b256 => Blake2bCore.ComputeHashStatic(data, outputLength: 32, key: keyBytes, policy: effectivePolicy),
            HashingAlgorithm.Blake2b512 => Blake2bCore.ComputeHashStatic(data, outputLength: 64, key: keyBytes, policy: effectivePolicy),
            HashingAlgorithm.Blake2s256 => Blake2sCore.ComputeHashStatic(data, outputLength: 32, key: keyBytes, policy: effectivePolicy),
            HashingAlgorithm.Blake3 => ComputeBlake3Keyed(data, keyBytes, targetOutputLength ?? Blake3Core.DefaultDigestSize, effectivePolicy),
            HashingAlgorithm.Ripemd160 => throw new NotSupportedException($"Keyed hashing with {targetAlgorithm} is not supported."),
#if !NETSTANDARD
            HashingAlgorithm.Sha256 => ComputeHmacSha256Span(data, keyBytes, effectivePolicy),
            HashingAlgorithm.Sha384 => ComputeHmacSha384Span(data, keyBytes, effectivePolicy),
            HashingAlgorithm.Sha512 => ComputeHmacSha512Span(data, keyBytes, effectivePolicy),
#pragma warning disable CS0618, CA5350, CA5351
            HashingAlgorithm.Sha1 => ComputeHmacSha1Span(data, keyBytes, effectivePolicy),
            HashingAlgorithm.Md5 => ComputeHmacMd5Span(data, keyBytes, effectivePolicy),
#pragma warning restore CS0618, CA5350, CA5351
            _ => ComputeKeyed(data.ToArray(), keyBytes, targetAlgorithm, targetOutputLength)
#else
            _ => ComputeKeyed(data.ToArray(), keyBytes, targetAlgorithm, targetOutputLength)
#endif
        };
    }

    private bool TryComputeSpan(ReadOnlySpan<byte> data, HashingAlgorithm targetAlgorithm, int? targetOutputLength, Span<byte> destination, out int bytesWritten)
    {
        var effectivePolicy = ResolveEffectivePolicy(targetAlgorithm);
#pragma warning disable IDE0010 // Fallback delegates remaining algorithms to ComputeSpan
        switch (targetAlgorithm)
        {
            case HashingAlgorithm.Sha224:
                effectivePolicy.ValidateHash("SHA-224");
                return Sha224Core.TryHash(data, destination, out bytesWritten);
            case HashingAlgorithm.Sha512_256:
                effectivePolicy.ValidateHash("SHA-512/256");
                return Sha512_256Core.TryHash(data, destination, out bytesWritten);
            case HashingAlgorithm.Blake2b256:
                return Blake2bCore.TryComputeHashStatic(data, destination, out bytesWritten, outputLength: 32, policy: effectivePolicy);
            case HashingAlgorithm.Blake2b512:
                return Blake2bCore.TryComputeHashStatic(data, destination, out bytesWritten, outputLength: 64, policy: effectivePolicy);
            case HashingAlgorithm.Blake2s256:
                return Blake2sCore.TryComputeHashStatic(data, destination, out bytesWritten, outputLength: 32, policy: effectivePolicy);
            case HashingAlgorithm.Blake3:
                effectivePolicy.ValidateHash("BLAKE3");
                return Blake3Core.TryHash(data, destination, ValidateXofOutputLength(targetOutputLength ?? Blake3Core.DefaultDigestSize), out bytesWritten);
            case HashingAlgorithm.Ripemd160:
                effectivePolicy.ValidateHash("RIPEMD-160");
                return Ripemd160Core.TryHash(data, destination, out bytesWritten);
#if !NETSTANDARD
            case HashingAlgorithm.Sha256:
                effectivePolicy.ValidateHash("SHA-256");
                return SHA256.TryHashData(data, destination, out bytesWritten);
            case HashingAlgorithm.Sha384:
                effectivePolicy.ValidateHash("SHA-384");
                return SHA384.TryHashData(data, destination, out bytesWritten);
            case HashingAlgorithm.Sha512:
                effectivePolicy.ValidateHash("SHA-512");
                return SHA512.TryHashData(data, destination, out bytesWritten);
#pragma warning disable CS0618, CA5350
            case HashingAlgorithm.Sha1:
                effectivePolicy.ValidateHash("SHA-1");
                return SHA1.TryHashData(data, destination, out bytesWritten);
#pragma warning restore CS0618, CA5350
#pragma warning disable CS0618, CA5351
            case HashingAlgorithm.Md5:
                effectivePolicy.ValidateHash("MD5");
                return MD5.TryHashData(data, destination, out bytesWritten);
#pragma warning restore CS0618, CA5351
            case HashingAlgorithm.Sha3_256 when SHA3_256.IsSupported:
                effectivePolicy.ValidateHash("SHA3-256");
                return SHA3_256.TryHashData(data, destination, out bytesWritten);
            case HashingAlgorithm.Sha3_384 when SHA3_384.IsSupported:
                effectivePolicy.ValidateHash("SHA3-384");
                return SHA3_384.TryHashData(data, destination, out bytesWritten);
            case HashingAlgorithm.Sha3_512 when SHA3_512.IsSupported:
                effectivePolicy.ValidateHash("SHA3-512");
                return SHA3_512.TryHashData(data, destination, out bytesWritten);
#if NET9_0_OR_GREATER
            case HashingAlgorithm.Shake128 when Shake128.IsSupported:
                effectivePolicy.ValidateHash("SHAKE128");
                var shake128Len = ValidateXofOutputLength(targetOutputLength ?? 32);
                if (destination.Length < shake128Len)
                {
                    bytesWritten = 0;
                    return false;
                }
                Shake128.HashData(data, destination[..shake128Len]);
                bytesWritten = shake128Len;
                return true;
            case HashingAlgorithm.Shake256 when Shake256.IsSupported:
                effectivePolicy.ValidateHash("SHAKE256");
                var shake256Len = ValidateXofOutputLength(targetOutputLength ?? 64);
                if (destination.Length < shake256Len)
                {
                    bytesWritten = 0;
                    return false;
                }
                Shake256.HashData(data, destination[..shake256Len]);
                bytesWritten = shake256Len;
                return true;
#endif
#endif
            default:
                break;
        }
#pragma warning restore IDE0010

        var hash = ComputeSpan(data, targetAlgorithm, targetOutputLength);
        if (destination.Length < hash.Length)
        {
            bytesWritten = 0;
            return false;
        }

        hash.CopyTo(destination);
        bytesWritten = hash.Length;
        return true;
    }

    private bool TryComputeKeyedSpan(
        ReadOnlySpan<byte> data,
        byte[] keyBytes,
        HashingAlgorithm targetAlgorithm,
        int? targetOutputLength,
        Span<byte> destination,
        out int bytesWritten)
    {
        var effectivePolicy = ResolveEffectivePolicy(targetAlgorithm);
#pragma warning disable IDE0010 // Fallback delegates remaining algorithms to ComputeKeyedSpan
        switch (targetAlgorithm)
        {
            case HashingAlgorithm.Sha224:
                effectivePolicy.ValidateHash("SHA-224");
                return Sha224Core.TryComputeHmac(keyBytes, data, destination, out bytesWritten);
            case HashingAlgorithm.Sha512_256:
                effectivePolicy.ValidateHash("SHA-512/256");
                return Sha512_256Core.TryComputeHmac(keyBytes, data, destination, out bytesWritten);
            case HashingAlgorithm.Blake2b256:
                return Blake2bCore.TryComputeHashStatic(data, destination, out bytesWritten, outputLength: 32, key: keyBytes, policy: effectivePolicy);
            case HashingAlgorithm.Blake2b512:
                return Blake2bCore.TryComputeHashStatic(data, destination, out bytesWritten, outputLength: 64, key: keyBytes, policy: effectivePolicy);
            case HashingAlgorithm.Blake2s256:
                return Blake2sCore.TryComputeHashStatic(data, destination, out bytesWritten, outputLength: 32, key: keyBytes, policy: effectivePolicy);
            case HashingAlgorithm.Blake3:
                effectivePolicy.ValidateHash("BLAKE3");
                return Blake3Core.TryHashKeyed(keyBytes, data, destination, ValidateXofOutputLength(targetOutputLength ?? Blake3Core.DefaultDigestSize), out bytesWritten);
#if !NETSTANDARD
            case HashingAlgorithm.Sha256:
                effectivePolicy.ValidateHash("SHA-256");
                return HMACSHA256.TryHashData(keyBytes, data, destination, out bytesWritten);
            case HashingAlgorithm.Sha384:
                effectivePolicy.ValidateHash("SHA-384");
                return HMACSHA384.TryHashData(keyBytes, data, destination, out bytesWritten);
            case HashingAlgorithm.Sha512:
                effectivePolicy.ValidateHash("SHA-512");
                return HMACSHA512.TryHashData(keyBytes, data, destination, out bytesWritten);
#pragma warning disable CS0618, CA5350
            case HashingAlgorithm.Sha1:
                effectivePolicy.ValidateHash("SHA-1");
                return HMACSHA1.TryHashData(keyBytes, data, destination, out bytesWritten);
#pragma warning restore CS0618, CA5350
#pragma warning disable CS0618, CA5351
            case HashingAlgorithm.Md5:
                effectivePolicy.ValidateHash("MD5");
                return HMACMD5.TryHashData(keyBytes, data, destination, out bytesWritten);
#pragma warning restore CS0618, CA5351
#endif
            default:
                break;
        }
#pragma warning restore IDE0010

        var hash = ComputeKeyedSpan(data, keyBytes, targetAlgorithm, targetOutputLength);
        if (destination.Length < hash.Length)
        {
            bytesWritten = 0;
            return false;
        }

        hash.CopyTo(destination);
        bytesWritten = hash.Length;
        return true;
    }

    private static bool IsCustomStreamingAlgorithm(HashingAlgorithm targetAlgorithm) =>
        targetAlgorithm is HashingAlgorithm.Sha224
            or HashingAlgorithm.Sha512_256
            or HashingAlgorithm.Blake2s256
            or HashingAlgorithm.Blake3;

    private bool TryComputeCustomStream(
        Stream stream,
        HashingAlgorithm targetAlgorithm,
        byte[]? keyBytes,
        int? targetOutputLength,
        out byte[]? result)
    {
        if (!IsCustomStreamingAlgorithm(targetAlgorithm))
        {
            result = null;
            return false;
        }

        var effectivePolicy = ResolveEffectivePolicy(targetAlgorithm);
        var buffer = ArrayPool<byte>.Shared.Rent(81920);
        try
        {
#pragma warning disable IDE0010 // Only custom streaming algorithms reach this switch
            switch (targetAlgorithm)
            {
                case HashingAlgorithm.Sha224:
                    effectivePolicy.ValidateHash("SHA-224");
                    using (var hasher = keyBytes != null ? Sha224Core.CreateHmacIncremental(keyBytes) : Sha224Core.CreateIncremental())
                    {
                        int bytesRead;
                        while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        result = hasher.GetHashAndReset();
                        return true;
                    }

                case HashingAlgorithm.Sha512_256:
                    effectivePolicy.ValidateHash("SHA-512/256");
                    using (var hasher = keyBytes != null ? Sha512_256Core.CreateHmacIncremental(keyBytes) : Sha512_256Core.CreateIncremental())
                    {
                        int bytesRead;
                        while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        result = hasher.GetHashAndReset();
                        return true;
                    }

                case HashingAlgorithm.Blake2s256:
                    using (var hasher = Blake2sCore.CreateIncremental(outputLength: 32, key: keyBytes ?? ReadOnlySpan<byte>.Empty, policy: effectivePolicy))
                    {
                        int bytesRead;
                        while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        result = hasher.FinalizeHash();
                        return true;
                    }

                case HashingAlgorithm.Blake3:
                    effectivePolicy.ValidateHash("BLAKE3");
                    var blake3Len = ValidateXofOutputLength(targetOutputLength ?? Blake3Core.DefaultDigestSize);
                    using (var hasher = keyBytes != null ? Blake3Core.CreateKeyedIncremental(keyBytes) : Blake3Core.CreateIncremental())
                    {
                        int bytesRead;
                        while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        result = hasher.FinalizeHash(blake3Len);
                        return true;
                    }

                default:
                    result = null;
                    return false;
            }
#pragma warning restore IDE0010
        }
        finally
        {
            SecureMemoryOperations.SecureClear(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task<byte[]> ComputeCustomStreamAsync(
        Stream stream,
        HashingAlgorithm targetAlgorithm,
        byte[]? keyBytes,
        int? targetOutputLength,
        CancellationToken cancellationToken)
    {
        var effectivePolicy = ResolveEffectivePolicy(targetAlgorithm);
        var buffer = ArrayPool<byte>.Shared.Rent(81920);
        try
        {
#pragma warning disable IDE0010 // Only custom streaming algorithms reach this switch
            switch (targetAlgorithm)
            {
                case HashingAlgorithm.Sha224:
                    effectivePolicy.ValidateHash("SHA-224");
                    using (var hasher = keyBytes != null ? Sha224Core.CreateHmacIncremental(keyBytes) : Sha224Core.CreateIncremental())
                    {
                        int bytesRead;
#if NETSTANDARD2_0
                        while ((bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
#else
                        while ((bytesRead = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false)) > 0)
#endif
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        return hasher.GetHashAndReset();
                    }

                case HashingAlgorithm.Sha512_256:
                    effectivePolicy.ValidateHash("SHA-512/256");
                    using (var hasher = keyBytes != null ? Sha512_256Core.CreateHmacIncremental(keyBytes) : Sha512_256Core.CreateIncremental())
                    {
                        int bytesRead;
#if NETSTANDARD2_0
                        while ((bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
#else
                        while ((bytesRead = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false)) > 0)
#endif
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        return hasher.GetHashAndReset();
                    }

                case HashingAlgorithm.Blake2s256:
                    using (var hasher = Blake2sCore.CreateIncremental(outputLength: 32, key: keyBytes ?? ReadOnlySpan<byte>.Empty, policy: effectivePolicy))
                    {
                        int bytesRead;
#if NETSTANDARD2_0
                        while ((bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
#else
                        while ((bytesRead = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false)) > 0)
#endif
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        return hasher.FinalizeHash();
                    }

                case HashingAlgorithm.Blake3:
                    effectivePolicy.ValidateHash("BLAKE3");
                    var blake3Len = ValidateXofOutputLength(targetOutputLength ?? Blake3Core.DefaultDigestSize);
                    using (var hasher = keyBytes != null ? Blake3Core.CreateKeyedIncremental(keyBytes) : Blake3Core.CreateIncremental())
                    {
                        int bytesRead;
#if NETSTANDARD2_0
                        while ((bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
#else
                        while ((bytesRead = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false)) > 0)
#endif
                        {
                            hasher.AppendData(buffer.AsSpan(0, bytesRead));
                        }

                        return hasher.FinalizeHash(blake3Len);
                    }

                default:
                    throw new NotSupportedException($"Algorithm {targetAlgorithm} is not supported");
            }
#pragma warning restore IDE0010
        }
        finally
        {
            SecureMemoryOperations.SecureClear(buffer);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private bool TryCreateIncrementalHash(HashingAlgorithm targetAlgorithm, byte[]? keyBytes, out IncrementalHash? incrementalHash)
    {
        var effectivePolicy = ResolveEffectivePolicy(targetAlgorithm);
        HashAlgorithmName hashName;
        string policyName;

#pragma warning disable IDE0010 // Non-incremental algorithms return false and use buffered fallback
        switch (targetAlgorithm)
        {
            case HashingAlgorithm.Sha256:
                hashName = HashAlgorithmName.SHA256;
                policyName = "SHA-256";
                break;
            case HashingAlgorithm.Sha384:
                hashName = HashAlgorithmName.SHA384;
                policyName = "SHA-384";
                break;
            case HashingAlgorithm.Sha512:
                hashName = HashAlgorithmName.SHA512;
                policyName = "SHA-512";
                break;
#pragma warning disable CS0618
            case HashingAlgorithm.Sha1:
                hashName = HashAlgorithmName.SHA1;
                policyName = "SHA-1";
                break;
            case HashingAlgorithm.Md5:
                hashName = HashAlgorithmName.MD5;
                policyName = "MD5";
                break;
#pragma warning restore CS0618
#if NET8_0_OR_GREATER
            case HashingAlgorithm.Sha3_256 when keyBytes == null && SHA3_256.IsSupported:
                hashName = HashAlgorithmName.SHA3_256;
                policyName = "SHA3-256";
                break;
            case HashingAlgorithm.Sha3_384 when keyBytes == null && SHA3_384.IsSupported:
                hashName = HashAlgorithmName.SHA3_384;
                policyName = "SHA3-384";
                break;
            case HashingAlgorithm.Sha3_512 when keyBytes == null && SHA3_512.IsSupported:
                hashName = HashAlgorithmName.SHA3_512;
                policyName = "SHA3-512";
                break;
#endif
            default:
                incrementalHash = null;
                return false;
        }
#pragma warning restore IDE0010

        effectivePolicy.ValidateHash(policyName);
        incrementalHash = keyBytes != null
            ? IncrementalHash.CreateHMAC(hashName, keyBytes)
            : IncrementalHash.CreateHash(hashName);
        return true;
    }

#if !NETSTANDARD
    private static byte[] ComputeSha256Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-256");
        return SHA256.HashData(data);
    }

    private static byte[] ComputeSha384Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-384");
        return SHA384.HashData(data);
    }

    private static byte[] ComputeSha512Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-512");
        return SHA512.HashData(data);
    }

#pragma warning disable CA5350
    private static byte[] ComputeSha1Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-1");
        return SHA1.HashData(data);
    }
#pragma warning restore CA5350

#pragma warning disable CA5351
    private static byte[] ComputeMd5Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("MD5");
        return MD5.HashData(data);
    }
#pragma warning restore CA5351

    private static byte[] ComputeSha3_256Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA3-256");
        return SHA3_256.HashData(data);
    }

    private static byte[] ComputeSha3_384Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA3-384");
        return SHA3_384.HashData(data);
    }

    private static byte[] ComputeSha3_512Span(ReadOnlySpan<byte> data, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA3-512");
        return SHA3_512.HashData(data);
    }

#if NET9_0_OR_GREATER
    private static byte[] ComputeShake128Span(ReadOnlySpan<byte> data, int outputLen, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHAKE128");
        var len = ValidateXofOutputLength(outputLen);
        var output = new byte[len];
        Shake128.HashData(data, output);
        return output;
    }

    private static byte[] ComputeShake256Span(ReadOnlySpan<byte> data, int outputLen, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHAKE256");
        var len = ValidateXofOutputLength(outputLen);
        var output = new byte[len];
        Shake256.HashData(data, output);
        return output;
    }
#endif

    private static byte[] ComputeHmacSha256Span(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-256");
        return HMACSHA256.HashData(keyBytes, data);
    }

    private static byte[] ComputeHmacSha384Span(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-384");
        return HMACSHA384.HashData(keyBytes, data);
    }

    private static byte[] ComputeHmacSha512Span(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-512");
        return HMACSHA512.HashData(keyBytes, data);
    }

#pragma warning disable CA5350
    private static byte[] ComputeHmacSha1Span(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("SHA-1");
        return HMACSHA1.HashData(keyBytes, data);
    }
#pragma warning restore CA5350

#pragma warning disable CA5351
    private static byte[] ComputeHmacMd5Span(ReadOnlySpan<byte> data, ReadOnlySpan<byte> keyBytes, SecurityPolicyOptions policy)
    {
        policy.ValidateHash("MD5");
        return HMACMD5.HashData(keyBytes, data);
    }
#pragma warning restore CA5351
#endif

    // ─────────────────────────────────────────────────────────────────────────
    // Platform-Specific Implementations
    // ─────────────────────────────────────────────────────────────────────────

    private byte[] ComputeSha3_256(byte[] data)
    {
#if NET8_0_OR_GREATER
        var shaCore = new ShaCore(SecurityPolicy.GetEffective(securityPolicy));
        return shaCore.ComputeHashSha3_256(data);
#else
        throw new PlatformNotSupportedException("SHA3-256 requires .NET 8 or later.");
#endif
    }

    private byte[] ComputeSha3_384(byte[] data)
    {
#if NET8_0_OR_GREATER
        var shaCore = new ShaCore(SecurityPolicy.GetEffective(securityPolicy));
        return shaCore.ComputeHashSha3_384(data);
#else
        throw new PlatformNotSupportedException("SHA3-384 requires .NET 8 or later.");
#endif
    }

    private byte[] ComputeSha3_512(byte[] data)
    {
#if NET8_0_OR_GREATER
        var shaCore = new ShaCore(SecurityPolicy.GetEffective(securityPolicy));
        return shaCore.ComputeHashSha3_512(data);
#else
        throw new PlatformNotSupportedException("SHA3-512 requires .NET 8 or later.");
#endif
    }

    private byte[] ComputeShake128(byte[] data, int outputLength)
    {
#if NET9_0_OR_GREATER
        var shaCore = new ShaCore(SecurityPolicy.GetEffective(securityPolicy));
        return shaCore.ComputeHashShake128(data, outputLength);
#else
        throw new PlatformNotSupportedException("SHAKE128 requires .NET 9 or later.");
#endif
    }

    private byte[] ComputeShake256(byte[] data, int outputLength)
    {
#if NET9_0_OR_GREATER
        var shaCore = new ShaCore(SecurityPolicy.GetEffective(securityPolicy));
        return shaCore.ComputeHashShake256(data, outputLength);
#else
        throw new PlatformNotSupportedException("SHAKE256 requires .NET 9 or later.");
#endif
    }
}
