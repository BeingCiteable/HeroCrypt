using System.Buffers;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesEax;

/// <summary>
/// Result of an AES-EAX encryption operation.
/// </summary>
public readonly struct AesEaxEncryptionResult
{
    /// <summary>The encrypted ciphertext followed by the authentication tag.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the authentication tag in bytes (1-16, default 16).</summary>
    public readonly int TagSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding tag).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - TagSize;
}

/// <summary>
/// AES-EAX (Encrypt-then-Authenticate-then-Translate) AEAD implementation
/// per Bellare, Rogaway, and Wagner (2004).
/// Supports 128-bit, 192-bit, and 256-bit AES keys, variable-length nonces,
/// and variable-length authentication tags (1-16 bytes, default 16).
/// </summary>
internal sealed class AesEaxCore
{
    internal const int BlockSize = AesConstants.BlockSize;
    internal const int DefaultNonceSize = 16;
    internal const int DefaultTagSize = 16;
    internal const int MinTagSize = 1;
    internal const int MaxTagSize = 16;

    // Shared immutable zero IV for single-block CBC emulation (never mutated; avoids per-call IV array allocation).
    private static readonly byte[] ZeroIv = new byte[BlockSize];

    // Exact 24-byte thread-local buffer for AES-192 keys (ArrayPool rounds 24 up to 32); always zeroized in finally.
    [ThreadStatic]
    private static byte[]? threadAes192KeyBuffer;

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="AesEaxCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public AesEaxCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-EAX into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the authentication tag (length determines tag size when <paramref name="tagSize"/> is omitted).</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (any non-empty length; 16 bytes recommended).</param>
    /// <param name="associatedData">Optional additional authenticated data (header).</param>
    /// <param name="tagSize">Desired authentication tag length in bytes (1-16, default 16).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if destination buffers are too small.</returns>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize)
    {
        return TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize, EffectivePolicy);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-EAX into a caller-provided buffer.
    /// Authentication tag is verified in constant time before decrypting.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding tag).</param>
    /// <param name="tag">Authentication tag (1-16 bytes).</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (header).</param>
    /// <returns><see langword="true"/> if authentication and decryption succeeded; <see langword="false"/> if destination is too small or authentication failed.</returns>
    public bool TryDecrypt(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Stateless AES-EAX encryption into caller-provided buffers.
    /// </summary>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-EAX");
        ValidateKey(key);
        ValidateNonce(nonce);
        ValidateTagSize(tagSize);
        effectivePolicy.ValidateKeySize("AES-EAX", key.Length * 8);

        if (ciphertext.Length < plaintext.Length || tag.Length < tagSize)
        {
            return false;
        }

        EncryptUnvalidated(ciphertext[..plaintext.Length], tag[..tagSize], plaintext, key, nonce, associatedData, tagSize);
        return true;
    }

    /// <summary>
    /// Stateless AES-EAX decryption into a caller-provided buffer.
    /// </summary>
    internal static bool TryDecryptStatic(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-EAX");
        ValidateKey(key);
        ValidateNonce(nonce);
        effectivePolicy.ValidateKeySize("AES-EAX", key.Length * 8);

        if (plaintext.Length < ciphertext.Length)
        {
            return false;
        }

        var plaintextOut = plaintext[..ciphertext.Length];
        if (tag.Length is < MinTagSize or > MaxTagSize)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }

        return DecryptUnvalidated(plaintextOut, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-EAX.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Optional nonce (any length; default auto-generates 16 random bytes).</param>
    /// <param name="associatedData">Optional additional authenticated data (header).</param>
    /// <param name="tagSize">Authentication tag size in bytes (1-16, default 16).</param>
    /// <param name="deterministicMode">When true and nonce is empty, uses an all-zero 16-byte nonce (testing only).</param>
    /// <returns>Encryption result containing ciphertext + tag, nonce, and metadata.</returns>
    public AesEaxEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-EAX");
        ValidateKey(key);
        ValidateTagSize(tagSize);
        effectivePolicy.ValidateKeySize("AES-EAX", key.Length * 8);

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "AES-EAX deterministic mode is not permitted by the current security policy.");
        }

        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            nonceArray = new byte[DefaultNonceSize];
            if (!deterministicMode)
            {
                SecureRandomNumberGenerator.Fill(nonceArray);
            }
        }
        else
        {
            nonceArray = nonce.ToArray();
        }

        var output = new byte[plaintext.Length + tagSize];
        EncryptUnvalidated(
            output.AsSpan(0, plaintext.Length),
            output.AsSpan(plaintext.Length, tagSize),
            plaintext,
            key,
            nonceArray,
            associatedData,
            tagSize);

        return new AesEaxEncryptionResult
        {
            Ciphertext = output,
            Nonce = nonceArray,
            TagSize = tagSize
        };
    }

    /// <summary>
    /// Decrypts ciphertext (including trailing authentication tag) using AES-EAX.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext followed by the authentication tag.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (header).</param>
    /// <param name="tagSize">Authentication tag size in bytes (1-16, default 16).</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        int tagSize = DefaultTagSize)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-EAX");
        ValidateKey(key);
        ValidateNonce(nonce);
        ValidateTagSize(tagSize);
        effectivePolicy.ValidateKeySize("AES-EAX", key.Length * 8);

        if (ciphertext.Length < tagSize)
        {
            throw new ArgumentException(
                $"Ciphertext must be at least {tagSize} bytes, but was {ciphertext.Length} bytes.",
                nameof(ciphertext));
        }

        var plaintextLength = ciphertext.Length - tagSize;
        var ciphertextOnly = ciphertext[..plaintextLength];
        var receivedTag = ciphertext.Slice(plaintextLength, tagSize);
        var plaintext = new byte[plaintextLength];

        if (!DecryptUnvalidated(plaintext, ciphertextOnly, receivedTag, key, nonce, associatedData))
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException("AES-EAX decryption failed: authentication tag mismatch.");
        }

        return plaintext;
    }

    private static void EncryptUnvalidated(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        int tagSize)
    {
#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            EncryptHardware(ciphertext, tag, plaintext, key, nonce, associatedData, tagSize);
            return;
        }
#endif
        var keyBuffer = RentExactKeyBuffer(key, out var rentedFromPool);
        var blockScratch = ArrayPool<byte>.Shared.Rent(BlockSize * 2);

        Span<byte> k1 = stackalloc byte[BlockSize];
        Span<byte> k2 = stackalloc byte[BlockSize];
        Span<byte> nTag = stackalloc byte[BlockSize];
        Span<byte> hTag = stackalloc byte[BlockSize];
        Span<byte> cTag = stackalloc byte[BlockSize];
        Span<byte> counter = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];

        try
        {
            using var aes = CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(keyBuffer, ZeroIv);
            Array.Clear(blockScratch, BlockSize, BlockSize);

            GenerateCmacSubkeys(k1, k2, encryptor, blockScratch);

            // N = OMAC_0(nonce), H = OMAC_1(associatedData)
            ComputeOmac(nTag, 0, nonce, k1, k2, encryptor, blockScratch);
            ComputeOmac(hTag, 1, associatedData, k1, k2, encryptor, blockScratch);

            // C = CTR_K(N, plaintext)
            if (!plaintext.IsEmpty)
            {
                nTag.CopyTo(counter);
                ApplyCtr(encryptor, ciphertext, plaintext, counter, keystream, blockScratch);
            }

            // C_tag = OMAC_2(ciphertext)
            ComputeOmac(cTag, 2, ciphertext, k1, k2, encryptor, blockScratch);

            // Tag = (N ^ H ^ C_tag)[0..tagSize]
            for (var i = 0; i < tagSize; i++)
            {
                tag[i] = (byte)(nTag[i] ^ hTag[i] ^ cTag[i]);
            }
        }
        finally
        {
            ReturnExactKeyBuffer(keyBuffer, rentedFromPool);
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, BlockSize * 2));
            ArrayPool<byte>.Shared.Return(blockScratch);
            SecureMemoryOperations.SecureClear(k1);
            SecureMemoryOperations.SecureClear(k2);
            SecureMemoryOperations.SecureClear(nTag);
            SecureMemoryOperations.SecureClear(hTag);
            SecureMemoryOperations.SecureClear(cTag);
            SecureMemoryOperations.SecureClear(counter);
            SecureMemoryOperations.SecureClear(keystream);
        }
    }

    private static bool DecryptUnvalidated(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            return DecryptHardware(plaintext, ciphertext, tag, key, nonce, associatedData);
        }
#endif
        var keyBuffer = RentExactKeyBuffer(key, out var rentedFromPool);
        var blockScratch = ArrayPool<byte>.Shared.Rent(BlockSize * 2);

        Span<byte> k1 = stackalloc byte[BlockSize];
        Span<byte> k2 = stackalloc byte[BlockSize];
        Span<byte> nTag = stackalloc byte[BlockSize];
        Span<byte> hTag = stackalloc byte[BlockSize];
        Span<byte> cTag = stackalloc byte[BlockSize];
        Span<byte> expectedTag = stackalloc byte[BlockSize];
        Span<byte> counter = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];

        try
        {
            using var aes = CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(keyBuffer, ZeroIv);
            Array.Clear(blockScratch, BlockSize, BlockSize);

            GenerateCmacSubkeys(k1, k2, encryptor, blockScratch);

            // Authenticate BEFORE decrypting: T' = (OMAC_0(N) ^ OMAC_1(H) ^ OMAC_2(C))[0..tau]
            ComputeOmac(nTag, 0, nonce, k1, k2, encryptor, blockScratch);
            ComputeOmac(hTag, 1, associatedData, k1, k2, encryptor, blockScratch);
            ComputeOmac(cTag, 2, ciphertext, k1, k2, encryptor, blockScratch);

            for (var i = 0; i < tag.Length; i++)
            {
                expectedTag[i] = (byte)(nTag[i] ^ hTag[i] ^ cTag[i]);
            }

            if (!SecureMemoryOperations.ConstantTimeEquals(tag, expectedTag[..tag.Length]))
            {
                SecureMemoryOperations.SecureClear(plaintext);
                return false;
            }

            // Decrypt only after tag verification succeeds
            if (!ciphertext.IsEmpty)
            {
                nTag.CopyTo(counter);
                ApplyCtr(encryptor, plaintext, ciphertext, counter, keystream, blockScratch);
            }

            return true;
        }
        finally
        {
            ReturnExactKeyBuffer(keyBuffer, rentedFromPool);
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, BlockSize * 2));
            ArrayPool<byte>.Shared.Return(blockScratch);
            SecureMemoryOperations.SecureClear(k1);
            SecureMemoryOperations.SecureClear(k2);
            SecureMemoryOperations.SecureClear(nTag);
            SecureMemoryOperations.SecureClear(hTag);
            SecureMemoryOperations.SecureClear(cTag);
            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(counter);
            SecureMemoryOperations.SecureClear(keystream);
        }
    }

    private static void GenerateCmacSubkeys(
        Span<byte> k1,
        Span<byte> k2,
        ICryptoTransform encryptor,
        byte[] blockScratch)
    {
        Span<byte> zeros = stackalloc byte[BlockSize];
        zeros.Clear();
        EncryptSingleBlockCbc(encryptor, zeros, k1, blockScratch);
        DblConstantTime(k1);
        k1.CopyTo(k2);
        DblConstantTime(k2);
    }

    /// <summary>
    /// Computes OMAC_t(data) = CMAC([t]_16 || data) without allocating or copying data.
    /// </summary>
    private static void ComputeOmac(
        Span<byte> output,
        byte tweak,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> k1,
        ReadOnlySpan<byte> k2,
        ICryptoTransform encryptor,
        byte[] blockScratch)
    {
        Span<byte> mac = stackalloc byte[BlockSize];
        Span<byte> block = stackalloc byte[BlockSize];
        block.Clear();
        block[BlockSize - 1] = tweak;

        try
        {
            if (data.IsEmpty)
            {
                // [t]_16 || empty is a single complete 16-byte block: E_K([t]_16 ^ K1)
                XorBlock(block, k1);
                EncryptSingleBlockCbc(encryptor, block, output, blockScratch);
                return;
            }

            // First block is always [t]_16 (non-final since data is non-empty)
            EncryptSingleBlockCbc(encryptor, block, mac, blockScratch);

            var blockCount = (data.Length + BlockSize - 1) / BlockSize;
            for (var i = 0; i < blockCount - 1; i++)
            {
                XorBlock(mac, data.Slice(i * BlockSize, BlockSize));
                EncryptSingleBlockCbc(encryptor, mac, mac, blockScratch);
            }

            var lastStart = (blockCount - 1) * BlockSize;
            var lastLength = data.Length - lastStart;

            if (lastLength == BlockSize)
            {
                XorBlock(mac, data.Slice(lastStart, BlockSize));
                XorBlock(mac, k1);
            }
            else
            {
                block.Clear();
                data.Slice(lastStart, lastLength).CopyTo(block);
                block[lastLength] = 0x80;
                XorBlock(mac, block);
                XorBlock(mac, k2);
            }

            EncryptSingleBlockCbc(encryptor, mac, output, blockScratch);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(mac);
            SecureMemoryOperations.SecureClear(block);
        }
    }

    private static void ApplyCtr(
        ICryptoTransform encryptor,
        Span<byte> destination,
        ReadOnlySpan<byte> source,
        Span<byte> counter,
        Span<byte> keystream,
        byte[] blockScratch)
    {
        var offset = 0;
        while (offset < source.Length)
        {
            EncryptSingleBlockCbc(encryptor, counter, keystream, blockScratch);

            var blockLen = Math.Min(BlockSize, source.Length - offset);
            for (var i = 0; i < blockLen; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ keystream[i]);
            }

            offset += blockLen;
            IncrementBigEndianCounter(counter);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void IncrementBigEndianCounter(Span<byte> counter)
    {
        for (var i = BlockSize - 1; i >= 0; i--)
        {
            if (++counter[i] != 0)
            {
                break;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void DblConstantTime(Span<byte> value)
    {
        var msb = (byte)(value[0] >> 7);
        byte carry = 0;
        for (var i = BlockSize - 1; i >= 0; i--)
        {
            var nextCarry = (byte)(value[i] >> 7);
            value[i] = (byte)((value[i] << 1) | carry);
            carry = nextCarry;
        }

        // Constant-time XOR with 0x87 when original MSB was 1
        value[BlockSize - 1] ^= (byte)(0x87 & (0 - msb));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBlock(Span<byte> target, ReadOnlySpan<byte> other)
    {
        for (var i = 0; i < BlockSize; i++)
        {
            target[i] ^= other[i];
        }
    }

    private static byte[] RentExactKeyBuffer(ReadOnlySpan<byte> key, out bool rentedFromPool)
    {
        if (key.Length == AesConstants.Aes192KeySize)
        {
            rentedFromPool = false;
            var buf = threadAes192KeyBuffer ??= new byte[AesConstants.Aes192KeySize];
            key.CopyTo(buf);
            return buf;
        }

        var rented = ArrayPool<byte>.Shared.Rent(key.Length);
        if (rented.Length == key.Length)
        {
            rentedFromPool = true;
            key.CopyTo(rented);
            return rented;
        }

        ArrayPool<byte>.Shared.Return(rented);
        rentedFromPool = false;
        return key.ToArray();
    }

    private static void ReturnExactKeyBuffer(byte[] keyBuffer, bool rentedFromPool)
    {
        SecureMemoryOperations.SecureClear(keyBuffer);
        if (rentedFromPool)
        {
            ArrayPool<byte>.Shared.Return(keyBuffer);
        }
    }

    /// <summary>
    /// Creates an AES instance configured for single-block CBC emulation (never uses ECB mode).
    /// Key and IV are passed directly to <see cref="SymmetricAlgorithm.CreateEncryptor(byte[], byte[])"/>
    /// to avoid redundant property setter/getter array clones.
    /// </summary>
    private static Aes CreateSingleBlockAes()
    {
        var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        return aes;
    }

    /// <summary>
    /// Encrypts a single 16-byte block using a stateful CBC encryptor by XORing out the prior ciphertext block
    /// stored in <c>blockScratch[16..32]</c>. Avoids ECB mode across all target frameworks.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void EncryptSingleBlockCbc(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        byte[] blockScratch)
    {
        for (var i = 0; i < BlockSize; i++)
        {
            blockScratch[i] = (byte)(input[i] ^ blockScratch[BlockSize + i]);
        }

        encryptor.TransformBlock(blockScratch, 0, BlockSize, blockScratch, BlockSize);
        blockScratch.AsSpan(BlockSize, BlockSize).CopyTo(output);
    }

#if NET8_0_OR_GREATER
    private static void EncryptHardware(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData,
        int tagSize)
    {
        var aes = new HardwareAes(key);
        try
        {
            var lVec = aes.EncryptBlock(Vector128<byte>.Zero);
            var k1Vec = DoubleVec(lVec);
            var k2Vec = DoubleVec(k1Vec);

            var nTag = ComputeOmacHardware(ref aes, 0, nonce, k1Vec, k2Vec);
            var hTag = ComputeOmacHardware(ref aes, 1, associatedData, k1Vec, k2Vec);

            if (!plaintext.IsEmpty)
            {
                ApplyCtrHardware(ref aes, ciphertext, plaintext, nTag);
            }

            var cTag = ComputeOmacHardware(ref aes, 2, ciphertext, k1Vec, k2Vec);
            var fullTag = nTag ^ hTag ^ cTag;

            if (tagSize == BlockSize)
            {
                Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(tag), fullTag);
            }
            else
            {
                Span<byte> tagBytes = stackalloc byte[BlockSize];
                Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(tagBytes), fullTag);
                tagBytes[..tagSize].CopyTo(tag);
                SecureMemoryOperations.SecureClear(tagBytes);
            }
        }
        finally
        {
            aes.Dispose();
        }
    }

    private static bool DecryptHardware(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var aes = new HardwareAes(key);
        Span<byte> expectedTag = stackalloc byte[BlockSize];
        try
        {
            var lVec = aes.EncryptBlock(Vector128<byte>.Zero);
            var k1Vec = DoubleVec(lVec);
            var k2Vec = DoubleVec(k1Vec);

            var nTag = ComputeOmacHardware(ref aes, 0, nonce, k1Vec, k2Vec);
            var hTag = ComputeOmacHardware(ref aes, 1, associatedData, k1Vec, k2Vec);
            var cTag = ComputeOmacHardware(ref aes, 2, ciphertext, k1Vec, k2Vec);
            var fullTag = nTag ^ hTag ^ cTag;

            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(expectedTag), fullTag);
            if (!SecureMemoryOperations.ConstantTimeEquals(tag, expectedTag[..tag.Length]))
            {
                SecureMemoryOperations.SecureClear(plaintext);
                return false;
            }

            if (!ciphertext.IsEmpty)
            {
                ApplyCtrHardware(ref aes, plaintext, ciphertext, nTag);
            }

            return true;
        }
        finally
        {
            aes.Dispose();
            SecureMemoryOperations.SecureClear(expectedTag);
        }
    }

    private static Vector128<byte> ComputeOmacHardware(
        ref HardwareAes aes,
        byte tweak,
        ReadOnlySpan<byte> data,
        Vector128<byte> k1Vec,
        Vector128<byte> k2Vec)
    {
        var tweakVec = Vector128<byte>.Zero.WithElement(BlockSize - 1, tweak);
        if (data.IsEmpty)
        {
            return aes.EncryptBlock(tweakVec ^ k1Vec);
        }

        var mac = aes.EncryptBlock(tweakVec);
        var fullEnd = data.Length - (data.Length % BlockSize);
        if (fullEnd == data.Length)
        {
            fullEnd -= BlockSize;
        }

        ref var dataRef = ref MemoryMarshal.GetReference(data);
        var offset = 0;
        while (offset < fullEnd)
        {
            var block = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dataRef, offset));
            mac = aes.EncryptBlock(mac ^ block);
            offset += BlockSize;
        }

        var lastLen = data.Length - offset;
        if (lastLen == BlockSize)
        {
            var last = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dataRef, offset));
            return aes.EncryptBlock(mac ^ last ^ k1Vec);
        }

        Span<byte> tail = stackalloc byte[BlockSize];
        tail.Clear();
        data.Slice(offset, lastLen).CopyTo(tail);
        tail[lastLen] = 0x80;
        var tailVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(tail));
        SecureMemoryOperations.SecureClear(tail);
        return aes.EncryptBlock(mac ^ tailVec ^ k2Vec);
    }

    private static void ApplyCtrHardware(
        ref HardwareAes aes,
        Span<byte> destination,
        ReadOnlySpan<byte> source,
        Vector128<byte> counterVec)
    {
        var offset = 0;
        ref var srcRef = ref MemoryMarshal.GetReference(source);
        ref var dstRef = ref MemoryMarshal.GetReference(destination);

        var counterHi = counterVec.AsUInt64().GetElement(0);
        var counterLo = BinaryPrimitives.ReverseEndianness(counterVec.AsUInt64().GetElement(1));

        while (offset + (BlockSize * 4) <= source.Length)
        {
            var b0 = MakeCounterBlockBe(counterHi, counterLo);
            var b1 = MakeCounterBlockBe(counterHi, unchecked(counterLo + 1UL));
            var b2 = MakeCounterBlockBe(counterHi, unchecked(counterLo + 2UL));
            var b3 = MakeCounterBlockBe(counterHi, unchecked(counterLo + 3UL));
            var prevLo = counterLo;
            counterLo = unchecked(counterLo + 4UL);
            if (counterLo < prevLo)
            {
                // Rare 64-bit carry into upper 64 bits
                counterHi = BinaryPrimitives.ReverseEndianness(unchecked(BinaryPrimitives.ReverseEndianness(counterHi) + 1UL));
                b1 = IncrementCounterVecSlow(b0, 1);
                b2 = IncrementCounterVecSlow(b0, 2);
                b3 = IncrementCounterVecSlow(b0, 3);
                counterHi = b3.AsUInt64().GetElement(0);
                counterLo = unchecked(BinaryPrimitives.ReverseEndianness(b3.AsUInt64().GetElement(1)) + 1UL);
                if (counterLo == 0)
                {
                    counterHi = BinaryPrimitives.ReverseEndianness(unchecked(BinaryPrimitives.ReverseEndianness(counterHi) + 1UL));
                }
            }

            aes.EncryptBlocks4(ref b0, ref b1, ref b2, ref b3);

            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ b0);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 16), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 16)) ^ b1);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 32), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 32)) ^ b2);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 48), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 48)) ^ b3);
            offset += BlockSize * 4;
        }

        while (offset + BlockSize <= source.Length)
        {
            var cb = MakeCounterBlockBe(counterHi, counterLo);
            var ks = aes.EncryptBlock(cb);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ ks);
            offset += BlockSize;
            counterLo = unchecked(counterLo + 1UL);
            if (counterLo == 0)
            {
                counterHi = BinaryPrimitives.ReverseEndianness(unchecked(BinaryPrimitives.ReverseEndianness(counterHi) + 1UL));
            }
        }

        var rem = source.Length - offset;
        if (rem > 0)
        {
            Span<byte> ksBytes = stackalloc byte[BlockSize];
            var ks = aes.EncryptBlock(MakeCounterBlockBe(counterHi, counterLo));
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(ksBytes), ks);
            for (var i = 0; i < rem; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ ksBytes[i]);
            }

            SecureMemoryOperations.SecureClear(ksBytes);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> MakeCounterBlockBe(ulong hiLe, ulong loBeValue)
    {
        return Vector128.Create(hiLe, BinaryPrimitives.ReverseEndianness(loBeValue)).AsByte();
    }

    private static Vector128<byte> IncrementCounterVecSlow(Vector128<byte> start, int delta)
    {
        Span<byte> buf = stackalloc byte[BlockSize];
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(buf), start);
        for (var i = 0; i < delta; i++)
        {
            IncrementBigEndianCounter(buf);
        }

        return Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(buf));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> DoubleVec(Vector128<byte> input)
    {
        var msb = (uint)(input.GetElement(0) >> 7);
        var hi = BinaryPrimitives.ReverseEndianness(input.AsUInt64().GetElement(0));
        var lo = BinaryPrimitives.ReverseEndianness(input.AsUInt64().GetElement(1));
        var hiOut = (hi << 1) | (lo >> 63);
        var loOut = (lo << 1) ^ (0x87UL & (0UL - msb));
        return Vector128.Create(
            BinaryPrimitives.ReverseEndianness(hiOut),
            BinaryPrimitives.ReverseEndianness(loOut)).AsByte();
    }
#endif

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (!AesConstants.IsValidKeySize(key.Length))
        {
            throw new ArgumentException(
                $"AES-EAX key must be 16, 24, or 32 bytes (AES-128/192/256), but was {key.Length} bytes.",
                nameof(key));
        }
    }

    private static void ValidateNonce(ReadOnlySpan<byte> nonce)
    {
        if (nonce.IsEmpty)
        {
            throw new ArgumentException("AES-EAX nonce cannot be empty.", nameof(nonce));
        }
    }

    private static void ValidateTagSize(int tagSize)
    {
        if (tagSize is < MinTagSize or > MaxTagSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tagSize),
                tagSize,
                $"AES-EAX tag size must be between {MinTagSize} and {MaxTagSize} bytes.");
        }
    }
}
