using System.Buffers;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using X86Pclmulqdq = System.Runtime.Intrinsics.X86.Pclmulqdq;
#endif
using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesGcmSiv;

/// <summary>
/// Result of an AES-GCM-SIV encryption operation.
/// </summary>
public readonly struct AesGcmSivEncryptionResult
{
    /// <summary>The encrypted ciphertext followed by the 16-byte authentication tag.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The 12-byte nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the authentication tag in bytes (always 16).</summary>
    public readonly int TagSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding tag).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - TagSize;
}

/// <summary>
/// AES-GCM-SIV (Nonce-Misuse-Resistant Authenticated Encryption) implementation per RFC 8452.
/// Supports 128-bit and 256-bit keys, 96-bit nonces, and 128-bit authentication tags.
/// </summary>
internal sealed class AesGcmSivCore
{
    internal const int BlockSize = AesConstants.BlockSize;
    internal const int NonceSize = 12;
    internal const int TagSize = 16;
    internal const int Aes128KeySize = AesConstants.Aes128KeySize;
    internal const int Aes256KeySize = AesConstants.Aes256KeySize;

    // Reduction constant for x^-1 mod (x^128 + x^127 + x^126 + x^121 + 1):
    // x^-1 = x^127 + x^126 + x^125 + x^120 => high 64-bit word = 0xE100_0000_0000_0000.
    private const ulong PolyvalReduceHi = 0xE100_0000_0000_0000UL;

    // Shared immutable zero IV for single-block CBC emulation (never mutated; avoids per-call IV array allocation).
    private static readonly byte[] ZeroIv = new byte[BlockSize];

    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmSivCore"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; resolves <see cref="SecurityPolicy.CurrentPolicy"/> when omitted.</param>
    public AesGcmSivCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM-SIV (RFC 8452) into caller-provided buffers.
    /// </summary>
    /// <param name="ciphertext">Destination buffer for ciphertext (must be at least <paramref name="plaintext"/>.Length bytes).</param>
    /// <param name="tag">Destination buffer for the 16-byte authentication tag.</param>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">16-byte (AES-128) or 32-byte (AES-256) key-generating key.</param>
    /// <param name="nonce">12-byte nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns><see langword="true"/> if encryption succeeded; <see langword="false"/> if destination buffers are too small.</returns>
    public bool TryEncrypt(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        return TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, associatedData, EffectivePolicy);
    }

    /// <summary>
    /// Decrypts and authenticates ciphertext using AES-GCM-SIV (RFC 8452) into a caller-provided buffer.
    /// On authentication failure, <paramref name="plaintext"/> is securely cleared and <see langword="false"/> is returned.
    /// </summary>
    /// <param name="plaintext">Destination buffer for plaintext (must be at least <paramref name="ciphertext"/>.Length bytes).</param>
    /// <param name="ciphertext">Input ciphertext (excluding tag).</param>
    /// <param name="tag">16-byte authentication tag.</param>
    /// <param name="key">16-byte (AES-128) or 32-byte (AES-256) key-generating key.</param>
    /// <param name="nonce">12-byte nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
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
    /// Stateless AES-GCM-SIV encryption into caller-provided buffers.
    /// </summary>
    internal static bool TryEncryptStatic(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default,
        SecurityPolicyOptions? policy = null)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSymmetric("AES-GCM-SIV");
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-GCM-SIV", key.Length * 8);

        if (ciphertext.Length < plaintext.Length || tag.Length < TagSize)
        {
            return false;
        }

        return TryEncryptUnvalidated(ciphertext[..plaintext.Length], tag[..TagSize], plaintext, key, nonce, associatedData);
    }

    /// <summary>
    /// Stateless AES-GCM-SIV decryption into a caller-provided buffer.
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
        effectivePolicy.ValidateSymmetric("AES-GCM-SIV");
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-GCM-SIV", key.Length * 8);

        if (plaintext.Length < ciphertext.Length)
        {
            return false;
        }

        var plaintextOut = plaintext[..ciphertext.Length];
        if (tag.Length != TagSize)
        {
            SecureMemoryOperations.SecureClear(plaintextOut);
            return false;
        }

        return TryDecryptUnvalidated(plaintextOut, ciphertext, tag, key, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM-SIV (RFC 8452).
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">16-byte (AES-128) or 32-byte (AES-256) key-generating key.</param>
    /// <param name="nonce">12-byte nonce. Default: auto-generated 12-byte random nonce.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <param name="deterministicMode">When true and nonce is empty, uses an all-zero 12-byte nonce.</param>
    /// <returns>Encryption result containing ciphertext + tag, nonce, and metadata.</returns>
    public AesGcmSivEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-GCM-SIV");
        ValidateKey(key);
        effectivePolicy.ValidateKeySize("AES-GCM-SIV", key.Length * 8);

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "AES-GCM-SIV deterministic mode with an implicit zero nonce is not permitted by the current security policy.");
        }

        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            nonceArray = new byte[NonceSize];
            if (!deterministicMode)
            {
                SecureRandomNumberGenerator.Fill(nonceArray);
            }
        }
        else
        {
            if (nonce.Length != NonceSize)
            {
                throw new ArgumentException($"Nonce must be {NonceSize} bytes, but was {nonce.Length} bytes.", nameof(nonce));
            }
            nonceArray = nonce.ToArray();
        }

        var output = new byte[plaintext.Length + TagSize];
        TryEncryptUnvalidated(
            output.AsSpan(0, plaintext.Length),
            output.AsSpan(plaintext.Length, TagSize),
            plaintext,
            key,
            nonceArray,
            associatedData);

        return new AesGcmSivEncryptionResult
        {
            Ciphertext = output,
            Nonce = nonceArray,
            TagSize = TagSize
        };
    }

    /// <summary>
    /// Decrypts ciphertext (including trailing 16-byte tag) using AES-GCM-SIV (RFC 8452).
    /// </summary>
    /// <param name="ciphertext">Input ciphertext followed by the 16-byte authentication tag.</param>
    /// <param name="key">16-byte (AES-128) or 32-byte (AES-256) key-generating key.</param>
    /// <param name="nonce">12-byte nonce used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data (AAD).</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-GCM-SIV");
        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-GCM-SIV", key.Length * 8);

        if (ciphertext.Length < TagSize)
        {
            throw new ArgumentException(
                $"Ciphertext must be at least {TagSize} bytes, but was {ciphertext.Length} bytes.",
                nameof(ciphertext));
        }

        var plaintextLength = ciphertext.Length - TagSize;
        var ciphertextOnly = ciphertext[..plaintextLength];
        var receivedTag = ciphertext.Slice(plaintextLength, TagSize);
        var plaintext = new byte[plaintextLength];

        if (!TryDecryptUnvalidated(plaintext, ciphertextOnly, receivedTag, key, nonce, associatedData))
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException("AES-GCM-SIV decryption failed: authentication tag mismatch.");
        }

        return plaintext;
    }

    /// <summary>
    /// Computes RFC 8452 Section 3 POLYVAL over a sequence of 16-byte blocks.
    /// Exposed internally for RFC 8452 Appendix A KAT verification.
    /// </summary>
    internal static void ComputePolyval(Span<byte> output, ReadOnlySpan<byte> h, ReadOnlySpan<byte> data)
    {
        if (output.Length < BlockSize)
        {
            throw new ArgumentException($"Output must be at least {BlockSize} bytes.", nameof(output));
        }
        if (h.Length != BlockSize)
        {
            throw new ArgumentException($"H must be {BlockSize} bytes.", nameof(h));
        }

        var hLo = BinaryHelpers.ReadUInt64LittleEndian(h, 0);
        var hHi = BinaryHelpers.ReadUInt64LittleEndian(h, 8);
        ulong sLo = 0;
        ulong sHi = 0;

        PolyvalUpdate(ref sLo, ref sHi, hLo, hHi, data);

        BinaryHelpers.WriteUInt64LittleEndian(output, 0, sLo);
        BinaryHelpers.WriteUInt64LittleEndian(output, 8, sHi);
    }

    private static bool TryEncryptUnvalidated(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
#if NET8_0_OR_GREATER
        if (HardwareAes.IsSupported)
        {
            return TryEncryptHardware(ciphertext, tag, plaintext, key, nonce, associatedData);
        }
#endif
        var keySize = key.Length;
        var rentedKey = ArrayPool<byte>.Shared.Rent(keySize);
        var keyBuffer = rentedKey.Length == keySize ? rentedKey : new byte[keySize];
        var blockScratch = ArrayPool<byte>.Shared.Rent(BlockSize * 2);

        Span<byte> msgAuthKey = stackalloc byte[BlockSize];
        Span<byte> msgEncKey = stackalloc byte[keySize];
        Span<byte> s = stackalloc byte[BlockSize];
        Span<byte> counterBlock = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];

        try
        {
            using var aes = CreateSingleBlockAes();

            DeriveKeys(aes, key, nonce, msgAuthKey, msgEncKey, keyBuffer, blockScratch);

            // Compute S = POLYVAL(msg_auth_key, pad(AAD), pad(plaintext), len64_le(AAD_bits) || len64_le(PT_bits))
            ComputePolyvalForMessage(s, msgAuthKey, associatedData, plaintext);

            // XOR nonce into first 12 bytes of S and clear MSB of byte 15
            for (var i = 0; i < NonceSize; i++)
            {
                s[i] ^= nonce[i];
            }
            s[15] &= 0x7F;

            // Encrypt S with msg_enc_key to produce the 16-byte tag, then run AES-CTR
            msgEncKey.CopyTo(keyBuffer);
            using var encryptor = aes.CreateEncryptor(keyBuffer, ZeroIv);
            Array.Clear(blockScratch, BlockSize, BlockSize);

            EncryptSingleBlockCbc(encryptor, s, tag, blockScratch);

            if (!plaintext.IsEmpty)
            {
                tag.CopyTo(counterBlock);
                counterBlock[15] |= 0x80;
                ApplyCtr(encryptor, ciphertext, plaintext, counterBlock, keystream, blockScratch);
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(msgAuthKey);
            SecureMemoryOperations.SecureClear(msgEncKey);
            SecureMemoryOperations.SecureClear(s);
            SecureMemoryOperations.SecureClear(counterBlock);
            SecureMemoryOperations.SecureClear(keystream);
            SecureMemoryOperations.SecureClear(keyBuffer);
            if (!ReferenceEquals(rentedKey, keyBuffer))
            {
                SecureMemoryOperations.SecureClear(rentedKey);
            }
            ArrayPool<byte>.Shared.Return(rentedKey);
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, BlockSize * 2));
            ArrayPool<byte>.Shared.Return(blockScratch);
        }
    }

    private static bool TryDecryptUnvalidated(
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
            return TryDecryptHardware(plaintext, ciphertext, tag, key, nonce, associatedData);
        }
#endif
        var keySize = key.Length;
        var rentedKey = ArrayPool<byte>.Shared.Rent(keySize);
        var keyBuffer = rentedKey.Length == keySize ? rentedKey : new byte[keySize];
        var blockScratch = ArrayPool<byte>.Shared.Rent(BlockSize * 2);

        Span<byte> msgAuthKey = stackalloc byte[BlockSize];
        Span<byte> msgEncKey = stackalloc byte[keySize];
        Span<byte> s = stackalloc byte[BlockSize];
        Span<byte> expectedTag = stackalloc byte[TagSize];
        Span<byte> counterBlock = stackalloc byte[BlockSize];
        Span<byte> keystream = stackalloc byte[BlockSize];

        try
        {
            using var aes = CreateSingleBlockAes();

            DeriveKeys(aes, key, nonce, msgAuthKey, msgEncKey, keyBuffer, blockScratch);

            msgEncKey.CopyTo(keyBuffer);
            using var encryptor = aes.CreateEncryptor(keyBuffer, ZeroIv);
            Array.Clear(blockScratch, BlockSize, BlockSize);

            // Decrypt ciphertext via AES-CTR using received tag with bit 127 set as initial counter
            if (!ciphertext.IsEmpty)
            {
                tag.CopyTo(counterBlock);
                counterBlock[15] |= 0x80;
                ApplyCtr(encryptor, plaintext, ciphertext, counterBlock, keystream, blockScratch);
            }

            // Recompute expected tag over AAD and candidate plaintext
            ComputePolyvalForMessage(s, msgAuthKey, associatedData, plaintext);
            for (var i = 0; i < NonceSize; i++)
            {
                s[i] ^= nonce[i];
            }
            s[15] &= 0x7F;

            EncryptSingleBlockCbc(encryptor, s, expectedTag, blockScratch);

            if (!SecureMemoryOperations.ConstantTimeEquals(tag, expectedTag))
            {
                SecureMemoryOperations.SecureClear(plaintext);
                return false;
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(msgAuthKey);
            SecureMemoryOperations.SecureClear(msgEncKey);
            SecureMemoryOperations.SecureClear(s);
            SecureMemoryOperations.SecureClear(expectedTag);
            SecureMemoryOperations.SecureClear(counterBlock);
            SecureMemoryOperations.SecureClear(keystream);
            SecureMemoryOperations.SecureClear(keyBuffer);
            if (!ReferenceEquals(rentedKey, keyBuffer))
            {
                SecureMemoryOperations.SecureClear(rentedKey);
            }
            ArrayPool<byte>.Shared.Return(rentedKey);
            SecureMemoryOperations.SecureClear(blockScratch.AsSpan(0, BlockSize * 2));
            ArrayPool<byte>.Shared.Return(blockScratch);
        }
    }

    /// <summary>
    /// Derives the 16-byte message authentication key and 16/32-byte message encryption key per RFC 8452 Section 4.
    /// </summary>
    private static void DeriveKeys(
        Aes aes,
        ReadOnlySpan<byte> keyGeneratingKey,
        ReadOnlySpan<byte> nonce,
        Span<byte> msgAuthKey,
        Span<byte> msgEncKey,
        byte[] keyBuffer,
        byte[] blockScratch)
    {
        Span<byte> inputBlock = stackalloc byte[BlockSize];
        Span<byte> outputBlock = stackalloc byte[BlockSize];

        try
        {
            keyGeneratingKey.CopyTo(keyBuffer);
            using var encryptor = aes.CreateEncryptor(keyBuffer, ZeroIv);
            Array.Clear(blockScratch, BlockSize, BlockSize);

            nonce.CopyTo(inputBlock.Slice(4, NonceSize));

            // Derive 16-byte msg_auth_key from counters 0 and 1 (first 8 bytes of each encrypted block)
            BinaryHelpers.WriteUInt32LittleEndian(inputBlock, 0, 0u);
            EncryptSingleBlockCbc(encryptor, inputBlock, outputBlock, blockScratch);
            outputBlock[..8].CopyTo(msgAuthKey[..8]);

            BinaryHelpers.WriteUInt32LittleEndian(inputBlock, 0, 1u);
            EncryptSingleBlockCbc(encryptor, inputBlock, outputBlock, blockScratch);
            outputBlock[..8].CopyTo(msgAuthKey.Slice(8, 8));

            // Derive 16-byte (AES-128) or 32-byte (AES-256) msg_enc_key from counters 2..3 or 2..5
            var encBlocks = keyGeneratingKey.Length == Aes128KeySize ? 2 : 4;
            for (var i = 0; i < encBlocks; i++)
            {
                BinaryHelpers.WriteUInt32LittleEndian(inputBlock, 0, (uint)(2 + i));
                EncryptSingleBlockCbc(encryptor, inputBlock, outputBlock, blockScratch);
                outputBlock[..8].CopyTo(msgEncKey.Slice(i * 8, 8));
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(inputBlock);
            SecureMemoryOperations.SecureClear(outputBlock);
        }
    }

    private static void ComputePolyvalForMessage(
        Span<byte> output,
        ReadOnlySpan<byte> msgAuthKey,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext)
    {
        var hLo = BinaryHelpers.ReadUInt64LittleEndian(msgAuthKey, 0);
        var hHi = BinaryHelpers.ReadUInt64LittleEndian(msgAuthKey, 8);
        ulong sLo = 0;
        ulong sHi = 0;

        PolyvalUpdate(ref sLo, ref sHi, hLo, hHi, associatedData);
        PolyvalUpdate(ref sLo, ref sHi, hLo, hHi, plaintext);

        // Final length block: 64-bit little-endian bit lengths of AAD and plaintext
        var aadBits = (ulong)associatedData.Length * 8UL;
        var ptBits = (ulong)plaintext.Length * 8UL;
        sLo ^= aadBits;
        sHi ^= ptBits;
        PolyvalMul(ref sLo, ref sHi, hLo, hHi);

        BinaryHelpers.WriteUInt64LittleEndian(output, 0, sLo);
        BinaryHelpers.WriteUInt64LittleEndian(output, 8, sHi);
    }

    private static void PolyvalUpdate(
        ref ulong sLo,
        ref ulong sHi,
        ulong hLo,
        ulong hHi,
        ReadOnlySpan<byte> data)
    {
        var offset = 0;
        var fullEnd = data.Length - (data.Length % BlockSize);

        while (offset < fullEnd)
        {
            sLo ^= BinaryHelpers.ReadUInt64LittleEndian(data, offset);
            sHi ^= BinaryHelpers.ReadUInt64LittleEndian(data, offset + 8);
            PolyvalMul(ref sLo, ref sHi, hLo, hHi);
            offset += BlockSize;
        }

        var remaining = data.Length - offset;
        if (remaining > 0)
        {
            Span<byte> padded = stackalloc byte[BlockSize];
            padded.Clear();
            data.Slice(offset, remaining).CopyTo(padded);

            sLo ^= BinaryHelpers.ReadUInt64LittleEndian(padded, 0);
            sHi ^= BinaryHelpers.ReadUInt64LittleEndian(padded, 8);
            PolyvalMul(ref sLo, ref sHi, hLo, hHi);

            SecureMemoryOperations.SecureClear(padded);
        }
    }

    /// <summary>
    /// Constant-time POLYVAL field multiplication: S = dot(S, H) = S * H * x^-128 mod (x^128 + x^127 + x^126 + x^121 + 1).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void PolyvalMul(ref ulong sLo, ref ulong sHi, ulong hLo, ulong hHi)
    {
#if NET8_0_OR_GREATER
        if (X86Pclmulqdq.IsSupported || ArmAes.IsSupported)
        {
            // Karatsuba 256-bit carryless product (z0, z1, z2, z3)
            var z01 = ClMul64(sLo, hLo);
            var z23 = ClMul64(sHi, hHi);
            var mid = ClMul64(sLo ^ sHi, hLo ^ hHi) ^ z01 ^ z23;

            var z0 = z01.GetElement(0);
            var z1 = z01.GetElement(1) ^ mid.GetElement(0);
            var z2 = z23.GetElement(0) ^ mid.GetElement(1);
            var z3 = z23.GetElement(1);

            // Two-step RFC 8452 Montgomery reduction modulo x^128 + x^127 + x^126 + x^121 + 1
            const ulong Poly = 0xC200_0000_0000_0000UL;
            var t1 = ClMul64(z0, Poly);
            z1 ^= t1.GetElement(0);
            z2 ^= t1.GetElement(1) ^ z0;

            var t2 = ClMul64(z1, Poly);
            z2 ^= t2.GetElement(0);
            z3 ^= t2.GetElement(1) ^ z1;

            sLo = z2;
            sHi = z3;
            return;
        }
#endif
        var aLo = sLo;
        var aHi = sHi;
        ulong zLo = 0;
        ulong zHi = 0;

        // Process bits 0..63 of H (from hLo)
        var b = hLo;
        for (var i = 0; i < 64; i++)
        {
            var mask = 0UL - (b & 1UL);
            zLo ^= aLo & mask;
            zHi ^= aHi & mask;

            var lsbMask = 0UL - (zLo & 1UL);
            zLo = (zLo >> 1) | (zHi << 63);
            zHi = (zHi >> 1) ^ (PolyvalReduceHi & lsbMask);

            b >>= 1;
        }

        // Process bits 64..127 of H (from hHi)
        b = hHi;
        for (var i = 0; i < 64; i++)
        {
            var mask = 0UL - (b & 1UL);
            zLo ^= aLo & mask;
            zHi ^= aHi & mask;

            var lsbMask = 0UL - (zLo & 1UL);
            zLo = (zLo >> 1) | (zHi << 63);
            zHi = (zHi >> 1) ^ (PolyvalReduceHi & lsbMask);

            b >>= 1;
        }

        sLo = zLo;
        sHi = zHi;
    }

    /// <summary>
    /// Applies RFC 8452 Section 4 AES-CTR using a 32-bit little-endian counter in bytes 0..3.
    /// </summary>
    private static void ApplyCtr(
        ICryptoTransform encryptor,
        Span<byte> destination,
        ReadOnlySpan<byte> source,
        Span<byte> counterBlock,
        Span<byte> keystream,
        byte[] blockScratch)
    {
        var offset = 0;
        var counter = BinaryHelpers.ReadUInt32LittleEndian(counterBlock, 0);

        while (offset < source.Length)
        {
            EncryptSingleBlockCbc(encryptor, counterBlock, keystream, blockScratch);

            var blockLen = Math.Min(BlockSize, source.Length - offset);
            for (var i = 0; i < blockLen; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ keystream[i]);
            }

            offset += blockLen;
            counter = unchecked(counter + 1u);
            BinaryHelpers.WriteUInt32LittleEndian(counterBlock, 0, counter);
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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> ClMul64(ulong a, ulong b)
    {
        if (X86Pclmulqdq.IsSupported)
        {
            return X86Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(a), Vector128.CreateScalar(b), 0x00);
        }

        return ArmAes.PolynomialMultiplyWideningLower(Vector64.CreateScalar(a), Vector64.CreateScalar(b)).AsUInt64();
    }

    private static bool TryEncryptHardware(
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var keySize = key.Length;
        Span<byte> msgAuthKey = stackalloc byte[BlockSize];
        Span<byte> msgEncKey = stackalloc byte[keySize];
        Span<byte> s = stackalloc byte[BlockSize];

        try
        {
            DeriveKeysHardware(key, nonce, msgAuthKey, msgEncKey);
            ComputePolyvalForMessage(s, msgAuthKey, associatedData, plaintext);

            for (var i = 0; i < NonceSize; i++)
            {
                s[i] ^= nonce[i];
            }
            s[15] &= 0x7F;

            var encAes = new HardwareAes(msgEncKey);
            try
            {
                encAes.EncryptBlock(s, tag);

                if (!plaintext.IsEmpty)
                {
                    var ctrVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(tag));
                    ctrVec = ctrVec.WithElement(15, (byte)(ctrVec.GetElement(15) | 0x80));
                    ApplyCtrHardware(ref encAes, ciphertext, plaintext, ctrVec);
                }

                return true;
            }
            finally
            {
                encAes.Dispose();
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(msgAuthKey);
            SecureMemoryOperations.SecureClear(msgEncKey);
            SecureMemoryOperations.SecureClear(s);
        }
    }

    private static bool TryDecryptHardware(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var keySize = key.Length;
        Span<byte> msgAuthKey = stackalloc byte[BlockSize];
        Span<byte> msgEncKey = stackalloc byte[keySize];
        Span<byte> s = stackalloc byte[BlockSize];
        Span<byte> expectedTag = stackalloc byte[TagSize];

        try
        {
            DeriveKeysHardware(key, nonce, msgAuthKey, msgEncKey);

            var encAes = new HardwareAes(msgEncKey);
            try
            {
                if (!ciphertext.IsEmpty)
                {
                    var ctrVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(tag));
                    ctrVec = ctrVec.WithElement(15, (byte)(ctrVec.GetElement(15) | 0x80));
                    ApplyCtrHardware(ref encAes, plaintext, ciphertext, ctrVec);
                }

                ComputePolyvalForMessage(s, msgAuthKey, associatedData, plaintext);
                for (var i = 0; i < NonceSize; i++)
                {
                    s[i] ^= nonce[i];
                }
                s[15] &= 0x7F;

                encAes.EncryptBlock(s, expectedTag);

                if (!SecureMemoryOperations.ConstantTimeEquals(tag, expectedTag))
                {
                    SecureMemoryOperations.SecureClear(plaintext);
                    return false;
                }

                return true;
            }
            finally
            {
                encAes.Dispose();
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(msgAuthKey);
            SecureMemoryOperations.SecureClear(msgEncKey);
            SecureMemoryOperations.SecureClear(s);
            SecureMemoryOperations.SecureClear(expectedTag);
        }
    }

    private static void DeriveKeysHardware(
        ReadOnlySpan<byte> keyGeneratingKey,
        ReadOnlySpan<byte> nonce,
        Span<byte> msgAuthKey,
        Span<byte> msgEncKey)
    {
        Span<byte> inputBlock = stackalloc byte[BlockSize];
        Span<byte> outputBlock = stackalloc byte[BlockSize];
        try
        {
            using var kdkAes = new HardwareAes(keyGeneratingKey);
            inputBlock.Clear();
            nonce.CopyTo(inputBlock.Slice(4, NonceSize));
            var baseVec = Unsafe.ReadUnaligned<Vector128<byte>>(ref MemoryMarshal.GetReference(inputBlock)).AsUInt32();

            var b0 = baseVec.WithElement(0, 0u).AsByte();
            var b1 = baseVec.WithElement(0, 1u).AsByte();
            var b2 = baseVec.WithElement(0, 2u).AsByte();
            var b3 = baseVec.WithElement(0, 3u).AsByte();
            kdkAes.EncryptBlocks4(ref b0, ref b1, ref b2, ref b3);

            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(msgAuthKey), b0.AsUInt64().GetElement(0));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref MemoryMarshal.GetReference(msgAuthKey), 8), b1.AsUInt64().GetElement(0));
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(msgEncKey), b2.AsUInt64().GetElement(0));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref MemoryMarshal.GetReference(msgEncKey), 8), b3.AsUInt64().GetElement(0));

            if (keyGeneratingKey.Length == Aes256KeySize)
            {
                var b4 = kdkAes.EncryptBlock(baseVec.WithElement(0, 4u).AsByte());
                var b5 = kdkAes.EncryptBlock(baseVec.WithElement(0, 5u).AsByte());
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref MemoryMarshal.GetReference(msgEncKey), 16), b4.AsUInt64().GetElement(0));
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref MemoryMarshal.GetReference(msgEncKey), 24), b5.AsUInt64().GetElement(0));
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(inputBlock);
            SecureMemoryOperations.SecureClear(outputBlock);
        }
    }

    private static void ApplyCtrHardware(
        ref HardwareAes aes,
        Span<byte> destination,
        ReadOnlySpan<byte> source,
        Vector128<byte> counterVec)
    {
        var offset = 0;
        var counterU32 = counterVec.AsUInt32();
        var counter = counterU32.GetElement(0);
        ref var srcRef = ref MemoryMarshal.GetReference(source);
        ref var dstRef = ref MemoryMarshal.GetReference(destination);

        while (offset + (BlockSize * 4) <= source.Length)
        {
            var b0 = counterU32.WithElement(0, counter).AsByte();
            var b1 = counterU32.WithElement(0, unchecked(counter + 1u)).AsByte();
            var b2 = counterU32.WithElement(0, unchecked(counter + 2u)).AsByte();
            var b3 = counterU32.WithElement(0, unchecked(counter + 3u)).AsByte();
            aes.EncryptBlocks4(ref b0, ref b1, ref b2, ref b3);

            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ b0);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 16), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 16)) ^ b1);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 32), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 32)) ^ b2);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset + 48), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset + 48)) ^ b3);

            offset += BlockSize * 4;
            counter = unchecked(counter + 4u);
        }

        while (offset + BlockSize <= source.Length)
        {
            var ks = aes.EncryptBlock(counterU32.WithElement(0, counter).AsByte());
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcRef, offset)) ^ ks);
            offset += BlockSize;
            counter = unchecked(counter + 1u);
        }

        var rem = source.Length - offset;
        if (rem > 0)
        {
            Span<byte> ksBytes = stackalloc byte[BlockSize];
            var ks = aes.EncryptBlock(counterU32.WithElement(0, counter).AsByte());
            Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(ksBytes), ks);
            for (var i = 0; i < rem; i++)
            {
                destination[offset + i] = (byte)(source[offset + i] ^ ksBytes[i]);
            }

            SecureMemoryOperations.SecureClear(ksBytes);
        }
    }
#endif

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (Aes128KeySize or Aes256KeySize))
        {
            throw new ArgumentException(
                $"AES-GCM-SIV key must be {Aes128KeySize} or {Aes256KeySize} bytes (128 or 256 bits), but was {key.Length} bytes.",
                nameof(key));
        }
    }

    private static void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        ValidateKey(key);
        if (nonce.Length != NonceSize)
        {
            throw new ArgumentException(
                $"AES-GCM-SIV nonce must be {NonceSize} bytes, but was {nonce.Length} bytes.",
                nameof(nonce));
        }
    }
}
