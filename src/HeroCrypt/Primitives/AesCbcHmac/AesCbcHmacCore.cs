#if NETSTANDARD
using System.Buffers;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesCbcHmac;

/// <summary>
/// Result of an AES-CBC + HMAC-SHA256 authenticated encryption operation.
/// </summary>
public readonly struct AesCbcHmacEncryptionResult
{
    /// <summary>
    /// The AES-256-CBC (PKCS#7 padded) ciphertext followed by the full 32-byte HMAC-SHA256 authentication tag.
    /// </summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The 16-byte initialization vector (IV) used for CBC encryption.</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the HMAC-SHA256 authentication tag in bytes (always 32).</summary>
    public readonly int TagSize { get; init; }

    /// <summary>Length of the CBC ciphertext portion (excluding the 32-byte tag).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - TagSize;
}

/// <summary>
/// Legacy Encrypt-then-MAC authenticated encryption using AES-256-CBC (PKCS#7) and HMAC-SHA256
/// following RFC 7518 Section 5.2.2 (<c>A256CBC-HS256</c> key splitting and MAC transcript).
/// </summary>
/// <remarks>
/// <para><b>Key layout (64 bytes total):</b></para>
/// <list type="bullet">
///   <item><description>Bytes 0..31: 32-byte HMAC-SHA256 authentication key (<c>MAC_KEY</c>).</description></item>
///   <item><description>Bytes 32..63: 32-byte AES-256-CBC encryption key (<c>ENC_KEY</c>).</description></item>
/// </list>
/// <para><b>Wire contract:</b></para>
/// <list type="bullet">
///   <item><description><c>Nonce</c>: 16-byte CBC initialization vector (<c>IV</c>).</description></item>
///   <item><description><c>Ciphertext</c>: <c>C || Tag</c>, where <c>C</c> is PKCS#7-padded AES-256-CBC ciphertext
///   (non-empty multiple of 16 bytes) and <c>Tag</c> is the full 32-byte <c>HMAC-SHA256(MAC_KEY, AAD || IV || C || AL)</c>
///   with <c>AL</c> encoded as a 64-bit big-endian bit-length of <c>AAD</c>.</description></item>
/// </list>
/// <para>
/// Decryption verifies the full 32-byte tag in constant time BEFORE attempting AES-CBC decryption
/// to prevent padding oracle attacks.
/// </para>
/// </remarks>
internal sealed class AesCbcHmacCore
{
    internal const int BlockSize = AesConstants.BlockSize;
    internal const int MacKeySize = 32;
    internal const int EncKeySize = 32;
    internal const int KeySize = MacKeySize + EncKeySize;
    internal const int IvSize = 16;
    internal const int TagSize = 32;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="AesCbcHmacCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public AesCbcHmacCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-256-CBC (PKCS#7) and authenticates <c>AAD || IV || C || AL</c> with HMAC-SHA256.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">64-byte split key (first 32 bytes MAC key, last 32 bytes AES-256 encryption key).</param>
    /// <param name="iv">Optional 16-byte IV. Default: auto-generated 16-byte random IV.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="deterministicMode">When true and IV is empty, uses an all-zero 16-byte IV (testing only).</param>
    /// <returns>Encryption result containing <c>C || Tag</c> and the 16-byte <c>IV</c>.</returns>
    public AesCbcHmacEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-CBC-HMAC-SHA256");
        ValidateKey(key);
        effectivePolicy.ValidateKeySize("AES-CBC-HMAC-SHA256", EncKeySize * 8);

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "AES-CBC-HMAC-SHA256 deterministic mode is not permitted by the current security policy.");
        }

        byte[] ivArray;
        if (iv.IsEmpty)
        {
            ivArray = new byte[IvSize];
            if (!deterministicMode)
            {
                SecureRandomNumberGenerator.Fill(ivArray);
            }
        }
        else
        {
            if (iv.Length != IvSize)
            {
                throw new ArgumentException($"IV must be {IvSize} bytes, but was {iv.Length} bytes.", nameof(iv));
            }
            ivArray = iv.ToArray();
        }

        var macKey = key[..MacKeySize];
        var encKey = key.Slice(MacKeySize, EncKeySize);
        var encKeyArray = encKey.ToArray();

        try
        {
            var cbcLength = ((plaintext.Length / BlockSize) + 1) * BlockSize;
            var output = new byte[cbcLength + TagSize];
            var ciphertextOnly = output.AsSpan(0, cbcLength);
            var tagSpan = output.AsSpan(cbcLength, TagSize);

            EncryptCbcPkcs7(plaintext, encKeyArray, ivArray, ciphertextOnly);
            ComputeHmacTag(tagSpan, macKey, associatedData, ivArray, ciphertextOnly);

            return new AesCbcHmacEncryptionResult
            {
                Ciphertext = output,
                Nonce = ivArray,
                TagSize = TagSize
            };
        }
        finally
        {
            SecureMemoryOperations.SecureClear(encKeyArray);
        }
    }

    /// <summary>
    /// Authenticates and decrypts ciphertext produced by <see cref="Encrypt"/>.
    /// Verifies the full 32-byte HMAC-SHA256 tag in constant time before invoking AES-CBC decryption.
    /// </summary>
    /// <param name="ciphertext">Ciphertext followed by the 32-byte HMAC-SHA256 tag (<c>C || Tag</c>).</param>
    /// <param name="key">64-byte split key (first 32 bytes MAC key, last 32 bytes AES-256 encryption key).</param>
    /// <param name="iv">16-byte initialization vector used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails or ciphertext framing/padding is invalid.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> associatedData = default)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-CBC-HMAC-SHA256");
        ValidateKey(key);
        ValidateIv(iv);
        effectivePolicy.ValidateKeySize("AES-CBC-HMAC-SHA256", EncKeySize * 8);

        if (ciphertext.Length < BlockSize + TagSize)
        {
            throw new CryptographicException(
                $"AES-CBC-HMAC-SHA256 decryption failed: ciphertext must be at least {BlockSize + TagSize} bytes.");
        }

        var cbcLength = ciphertext.Length - TagSize;
        if (cbcLength % BlockSize != 0)
        {
            throw new CryptographicException(
                "AES-CBC-HMAC-SHA256 decryption failed: ciphertext length is not a multiple of the AES block size.");
        }

        var ciphertextOnly = ciphertext[..cbcLength];
        var receivedTag = ciphertext.Slice(cbcLength, TagSize);
        var macKey = key[..MacKeySize];
        var encKey = key.Slice(MacKeySize, EncKeySize);

        Span<byte> expectedTag = stackalloc byte[TagSize];
        var encKeyArray = encKey.ToArray();

        try
        {
            // Verify full 32-byte HMAC-SHA256 tag in constant time BEFORE decrypting
            ComputeHmacTag(expectedTag, macKey, associatedData, iv, ciphertextOnly);
            if (!SecureMemoryOperations.ConstantTimeEquals(receivedTag, expectedTag))
            {
                throw new CryptographicException("AES-CBC-HMAC-SHA256 decryption failed: authentication tag mismatch.");
            }

            return DecryptCbcPkcs7(ciphertextOnly, encKeyArray, iv);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(encKeyArray);
        }
    }

    private static void EncryptCbcPkcs7(
        ReadOnlySpan<byte> plaintext,
        byte[] encKey,
        byte[] iv,
        Span<byte> destination)
    {
        using var aes = Aes.Create();
        aes.Key = encKey;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
#if NETSTANDARD
        aes.IV = iv;
        using var encryptor = aes.CreateEncryptor();
        var ptBuffer = ArrayPool<byte>.Shared.Rent(Math.Max(1, plaintext.Length));
        try
        {
            plaintext.CopyTo(ptBuffer);
            var encrypted = encryptor.TransformFinalBlock(ptBuffer, 0, plaintext.Length);
            encrypted.AsSpan().CopyTo(destination);
            SecureMemoryOperations.SecureClear(encrypted);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(ptBuffer.AsSpan(0, plaintext.Length));
            ArrayPool<byte>.Shared.Return(ptBuffer);
        }
#else
        var written = aes.EncryptCbc(plaintext, iv, destination, PaddingMode.PKCS7);
        if (written != destination.Length)
        {
            throw new CryptographicException("Unexpected AES-CBC ciphertext length.");
        }
#endif
    }

    private static byte[] DecryptCbcPkcs7(
        ReadOnlySpan<byte> ciphertextOnly,
        byte[] encKey,
        ReadOnlySpan<byte> iv)
    {
        using var aes = Aes.Create();
        aes.Key = encKey;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
#if NETSTANDARD
        var ivArray = iv.ToArray();
        var ctBuffer = ArrayPool<byte>.Shared.Rent(ciphertextOnly.Length);
        try
        {
            aes.IV = ivArray;
            ciphertextOnly.CopyTo(ctBuffer);
            using var decryptor = aes.CreateDecryptor();
            return decryptor.TransformFinalBlock(ctBuffer, 0, ciphertextOnly.Length);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(ivArray);
            SecureMemoryOperations.SecureClear(ctBuffer.AsSpan(0, ciphertextOnly.Length));
            ArrayPool<byte>.Shared.Return(ctBuffer);
        }
#else
        return aes.DecryptCbc(ciphertextOnly, iv, PaddingMode.PKCS7);
#endif
    }

    /// <summary>
    /// Computes RFC 7518 Section 5.2.2.1 HMAC-SHA256(MAC_KEY, AAD || IV || C || AL)
    /// where AL is the 64-bit big-endian bit-length of AAD.
    /// </summary>
    private static void ComputeHmacTag(
        Span<byte> tagDestination,
        ReadOnlySpan<byte> macKey,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> ciphertextOnly)
    {
        Span<byte> al = stackalloc byte[8];
        var aadBitLength = (ulong)associatedData.Length * 8UL;
        WriteUInt64BigEndian(al, aadBitLength);

#if NETSTANDARD2_0
        var macKeyArray = macKey.ToArray();
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKeyArray);
            AppendSpanNetStandard20(hmac, associatedData);
            AppendSpanNetStandard20(hmac, iv);
            AppendSpanNetStandard20(hmac, ciphertextOnly);
            AppendSpanNetStandard20(hmac, al);
            var hash = hmac.GetHashAndReset();
            try
            {
                hash.AsSpan(0, TagSize).CopyTo(tagDestination);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(hash);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(macKeyArray);
            SecureMemoryOperations.SecureClear(al);
        }
#elif NETSTANDARD2_1
        var macKeyArray = macKey.ToArray();
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKeyArray);
            if (!associatedData.IsEmpty)
            {
                hmac.AppendData(associatedData);
            }
            hmac.AppendData(iv);
            hmac.AppendData(ciphertextOnly);
            hmac.AppendData(al);
            hmac.TryGetHashAndReset(tagDestination, out _);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(macKeyArray);
            SecureMemoryOperations.SecureClear(al);
        }
#else
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
            if (!associatedData.IsEmpty)
            {
                hmac.AppendData(associatedData);
            }
            hmac.AppendData(iv);
            hmac.AppendData(ciphertextOnly);
            hmac.AppendData(al);
            hmac.GetHashAndReset(tagDestination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(al);
        }
#endif
    }

#if NETSTANDARD2_0
    private static void AppendSpanNetStandard20(IncrementalHash hash, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        var buffer = ArrayPool<byte>.Shared.Rent(data.Length);
        try
        {
            data.CopyTo(buffer);
            hash.AppendData(buffer, 0, data.Length);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(buffer.AsSpan(0, data.Length));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
#endif

    private static void WriteUInt64BigEndian(Span<byte> destination, ulong value)
    {
#if NETSTANDARD2_0
        destination[0] = (byte)(value >> 56);
        destination[1] = (byte)(value >> 48);
        destination[2] = (byte)(value >> 40);
        destination[3] = (byte)(value >> 32);
        destination[4] = (byte)(value >> 24);
        destination[5] = (byte)(value >> 16);
        destination[6] = (byte)(value >> 8);
        destination[7] = (byte)value;
#else
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(destination, value);
#endif
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException(
                $"AES-CBC-HMAC-SHA256 key must be {KeySize} bytes (32-byte MAC key + 32-byte AES-256 key), but was {key.Length} bytes.",
                nameof(key));
        }
    }

    private static void ValidateIv(ReadOnlySpan<byte> iv)
    {
        if (iv.Length != IvSize)
        {
            throw new ArgumentException(
                $"AES-CBC-HMAC-SHA256 IV must be {IvSize} bytes, but was {iv.Length} bytes.",
                nameof(iv));
        }
    }
}
