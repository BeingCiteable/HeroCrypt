#if !NETSTANDARD
using System.Collections.Concurrent;
#endif
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Disposable, pre-validated AES-GCM (NIST SP 800-38D) key handle for repeated zero-allocation
/// authenticated encryption and decryption without re-expanding the AES key schedule per call.
/// </summary>
/// <remarks>
/// <para>
/// Import once via <see cref="ImportKey"/> (or <see cref="Crypto.ImportAesGcmKeyHandle"/>) and reuse
/// across hot-path encryption and decryption calls. On .NET 8+, <see cref="TryEncrypt"/> and
/// <see cref="TryDecrypt"/> borrow a BCL <c>System.Security.Cryptography.AesGcm</c> instance from a
/// lock-free fast slot (backed by a bounded overflow pool for concurrent callers) when native AES-GCM
/// supports the requested tag size, so each instance is used exclusively by one call at a time with
/// zero heap allocations (0 B/op) on uncontended paths. When native AES-GCM is unavailable or does not
/// support the requested tag size (such as 12–15 byte tags on macOS/Apple platforms), or on .NET Standard
/// 2.0/2.1, operations transparently execute on HeroCrypt's constant-time pure-managed
/// <c>ManagedAesGcm</c> implementation.
/// </para>
/// <para>
/// Thread-safe for concurrent <see cref="TryEncrypt"/> and <see cref="TryDecrypt"/> calls.
/// <see cref="Dispose"/> uses lock-free reference counting so disposal is idempotent and defers releasing
/// underlying key material until all in-flight operations complete, while rejecting subsequent calls with
/// <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class AesGcmKeyHandle : IDisposable
{
    private const int NonceSize = 12;
    private const int MinTagSize = 12;
    private const int MaxTagSize = 16;

#if !NETSTANDARD
    private static readonly int MaxOverflowInstances = Math.Max(4, Environment.ProcessorCount * 2);

    private readonly bool useManaged;
    private AesGcm? fastSlot;
    private ConcurrentBag<AesGcm>? overflowPool;
    private int overflowCount;
#endif
    private byte[]? keyBytes;
    private HandleRefCount refCount = HandleRefCount.Create();

#if !NETSTANDARD
    private AesGcmKeyHandle(AesGcm? aesGcm, byte[] keyBytes, int keySizeInBits, int tagSizeInBytes)
    {
        fastSlot = aesGcm;
        useManaged = aesGcm == null;
        this.keyBytes = keyBytes;
        KeySizeInBits = keySizeInBits;
        TagSizeInBytes = tagSizeInBytes;
    }
#else
    private AesGcmKeyHandle(byte[] keyBytes, int keySizeInBits, int tagSizeInBytes)
    {
        this.keyBytes = keyBytes;
        KeySizeInBits = keySizeInBits;
        TagSizeInBytes = tagSizeInBytes;
    }
#endif

    /// <summary>
    /// Gets the AES key size in bits (128, 192, or 256).
    /// </summary>
    public int KeySizeInBits { get; }

    /// <summary>
    /// Gets the authentication tag size in bytes (12 to 16).
    /// </summary>
    public int TagSizeInBytes { get; }

    /// <summary>
    /// Imports and validates an AES-GCM key into a reusable handle.
    /// </summary>
    /// <param name="key">The AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="tagSizeInBytes">The authentication tag length in bytes (12 to 16; default 16).</param>
    /// <param name="policy">Optional security policy options. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns>A disposable <see cref="AesGcmKeyHandle"/> for repeated encryption and decryption.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when AES-GCM or the key size is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 16, 24, or 32 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="tagSizeInBytes"/> is outside 12..16.</exception>
    public static AesGcmKeyHandle ImportKey(
        ReadOnlySpan<byte> key,
        int tagSizeInBytes = CryptoAead.TagSize,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-GCM");

        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("AES-GCM key must be 16, 24, or 32 bytes.", nameof(key));
        }

        if (tagSizeInBytes is < MinTagSize or > MaxTagSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tagSizeInBytes),
                tagSizeInBytes,
                $"AES-GCM tag size must be between {MinTagSize} and {MaxTagSize} bytes.");
        }

        var keySizeBits = key.Length * 8;
        effectivePolicy.ValidateKeySize("AES-GCM", keySizeBits);

#if !NETSTANDARD
        var instance = IsNativeTagSizeSupported(tagSizeInBytes) ? new AesGcm(key, tagSizeInBytes) : null;
        return new AesGcmKeyHandle(instance, key.ToArray(), keySizeBits, tagSizeInBytes);
#else
        return new AesGcmKeyHandle(key.ToArray(), keySizeBits, tagSizeInBytes);
#endif
    }

    /// <summary>
    /// Encrypts plaintext using the cached AES-GCM key handle into caller-provided buffers.
    /// Zero-allocation (0 B/op) on .NET 8+.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the authentication tag (must be at least <see cref="TagSizeInBytes"/> bytes).</param>
    /// <param name="plaintext">The plaintext bytes to encrypt.</param>
    /// <param name="nonce">The 12-byte unique nonce (must never be reused with the same key).</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if <paramref name="ciphertext"/> or <paramref name="tag"/> is too small.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="nonce"/> is not 12 bytes.</exception>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            ValidateNonce(nonce);
            if (ciphertext.Length < plaintext.Length || tag.Length < TagSizeInBytes)
            {
                return false;
            }

#if !NETSTANDARD
            if (useManaged)
            {
                ManagedAesGcm.Encrypt(keyBytes!, nonce, plaintext, ciphertext[..plaintext.Length], tag[..TagSizeInBytes], associatedData);
            }
            else
            {
                var cipher = RentCipher();
                try
                {
                    cipher.Encrypt(nonce, plaintext, ciphertext[..plaintext.Length], tag[..TagSizeInBytes], associatedData);
                }
                finally
                {
                    ReturnCipher(cipher);
                }
            }
#else
            ManagedAesGcm.Encrypt(keyBytes!, nonce, plaintext, ciphertext[..plaintext.Length], tag[..TagSizeInBytes], associatedData);
#endif
            return true;
        }
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using the cached AES-GCM key handle into a caller-provided buffer.
    /// Zero-allocation (0 B/op) on .NET 8+. On authentication failure, <paramref name="plaintext"/> is cleared and <see langword="false"/> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for decrypted plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">The ciphertext bytes (excluding the authentication tag).</param>
    /// <param name="tag">The authentication tag (must be exactly <see cref="TagSizeInBytes"/> bytes).</param>
    /// <param name="nonce">The 12-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD) used during encryption.</param>
    /// <returns>
    /// <see langword="true"/> if authentication succeeded and plaintext was written; <see langword="false"/> if
    /// <paramref name="plaintext"/> is too small or authentication failed (in which case <paramref name="plaintext"/> is cleared).
    /// </returns>
    /// <exception cref="ObjectDisposedException">Thrown if this handle has been disposed.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="nonce"/> is not 12 bytes.</exception>
    public bool TryDecrypt(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (!refCount.TryAddRef())
        {
            ThrowDisposed();
        }

        try
        {
            ValidateNonce(nonce);
            if (plaintext.Length < ciphertext.Length)
            {
                return false;
            }

            var plaintextOut = plaintext[..ciphertext.Length];
            if (tag.Length != TagSizeInBytes)
            {
                SecureMemoryOperations.SecureClear(plaintextOut);
                return false;
            }

#if !NETSTANDARD
            if (useManaged)
            {
                return ManagedAesGcm.TryDecrypt(keyBytes!, nonce, ciphertext, tag, plaintextOut, associatedData);
            }

            var cipher = RentCipher();
            try
            {
                cipher.Decrypt(nonce, ciphertext, tag, plaintextOut, associatedData);
                return true;
            }
            catch (CryptographicException)
            {
                SecureMemoryOperations.SecureClear(plaintextOut);
                return false;
            }
            finally
            {
                ReturnCipher(cipher);
            }
#else
            return ManagedAesGcm.TryDecrypt(keyBytes!, nonce, ciphertext, tag, plaintextOut, associatedData);
#endif
        }
        finally
        {
            if (refCount.Release())
            {
                ReleaseResources();
            }
        }
    }

    /// <summary>
    /// Releases the underlying AES-GCM key handle and clears managed key material when present.
    /// </summary>
    public void Dispose()
    {
        if (refCount.RequestDispose())
        {
            ReleaseResources();
        }
    }

    private void ReleaseResources()
    {
#if !NETSTANDARD
        Interlocked.Exchange(ref fastSlot, null)?.Dispose();
        var pool = Interlocked.Exchange(ref overflowPool, null);
        if (pool != null)
        {
            while (pool.TryTake(out var instance))
            {
                instance.Dispose();
            }
        }
#endif
        var bytes = Interlocked.Exchange(ref keyBytes, null);
        if (bytes != null)
        {
            SecureMemoryOperations.SecureClear(bytes);
        }
    }

#if !NETSTANDARD
    private static bool IsNativeTagSizeSupported(int tagSizeInBytes)
    {
        if (!AesGcm.IsSupported)
        {
            return false;
        }

        var sizes = AesGcm.TagByteSizes;
        if (tagSizeInBytes < sizes.MinSize || tagSizeInBytes > sizes.MaxSize)
        {
            return false;
        }

        return sizes.SkipSize == 0
            ? tagSizeInBytes == sizes.MinSize
            : (tagSizeInBytes - sizes.MinSize) % sizes.SkipSize == 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private AesGcm RentCipher()
    {
        var instance = Interlocked.Exchange(ref fastSlot, null);
        if (instance != null)
        {
            return instance;
        }

        if (Volatile.Read(ref overflowPool) is { } pool && pool.TryTake(out instance))
        {
            Interlocked.Decrement(ref overflowCount);
            return instance;
        }

        return new AesGcm(keyBytes!.AsSpan(), TagSizeInBytes);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ReturnCipher(AesGcm instance)
    {
        if (Interlocked.CompareExchange(ref fastSlot, instance, null) == null)
        {
            return;
        }

        if (Interlocked.Increment(ref overflowCount) <= MaxOverflowInstances)
        {
            var pool = Volatile.Read(ref overflowPool);
            if (pool == null)
            {
                var created = new ConcurrentBag<AesGcm>();
                pool = Interlocked.CompareExchange(ref overflowPool, created, null) ?? created;
            }

            pool.Add(instance);
            return;
        }

        Interlocked.Decrement(ref overflowCount);
        instance.Dispose();
    }
#endif

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ValidateNonce(ReadOnlySpan<byte> nonce)
    {
        if (nonce.Length != NonceSize)
        {
            throw new ArgumentException($"AES-GCM nonce must be {NonceSize} bytes.", nameof(nonce));
        }
    }

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowDisposed()
    {
        throw new ObjectDisposedException(GetType().FullName);
    }
}
