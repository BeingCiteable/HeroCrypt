using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesOcb;

/// <summary>
/// Result of an AES-OCB encryption operation.
/// </summary>
public readonly struct AesOcbEncryptionResult
{
    /// <summary>The encrypted ciphertext including authentication tag.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the authentication tag in bytes.</summary>
    public readonly int TagSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding tag).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - TagSize;
}

/// <summary>
/// AES-OCB (Offset Codebook Mode) implementation.
/// RFC 7253 compliant Authenticated Encryption with Associated Data (AEAD).
/// Provides high-performance authenticated encryption with parallelizable encryption.
/// </summary>
/// <remarks>
/// NOTE: OCB is patented. While patents are royalty-free for open-source software,
/// commercial use may require licensing. See RFC 7253 Section 1.5 for details.
/// </remarks>
internal sealed class AesOcbCore
{
    private SecurityPolicyOptions? Policy { get; }

    private SecurityPolicyOptions EffectivePolicy => SecurityPolicy.GetEffective(Policy);

    private const int BLOCK_SIZE = AesConstants.BlockSize;
    private const int MIN_NONCE_SIZE = 1;
    private const int MAX_NONCE_SIZE = 15;
    private const int DEFAULT_NONCE_SIZE = 12;
    private const int TAG_SIZE = 16;
    private static readonly int[] SupportedKeySizes = AesConstants.StandardKeySizes;

    /// <summary>
    /// Initializes a AesOcbCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; resolves the current policy at operation time when omitted.</param>
    public AesOcbCore(SecurityPolicyOptions? policy = null)
    {
        Policy = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-OCB.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (1-15 bytes, 12 recommended). Default: auto-generated 12-byte random nonce.</param>
    /// <param name="associatedData">Additional authenticated data. Default: empty.</param>
    /// <param name="deterministicMode">When true and nonce is empty, uses zero nonce (dangerous - only for testing). Default: false.</param>
    /// <returns>Encryption result containing ciphertext, nonce, and metadata.</returns>
    public AesOcbEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-OCB");

        if (deterministicMode && !effectivePolicy.IsDeterministicNonSivAllowed)
        {
            throw new InvalidOperationException(
                "AES-OCB deterministic mode is not permitted by the current security policy.");
        }

        // Generate random nonce if not provided and not in deterministic mode
        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            if (deterministicMode)
            {
                // Deterministic mode: use zero nonce (WARNING: dangerous for production)
                nonceArray = new byte[DEFAULT_NONCE_SIZE];
            }
            else
            {
                // Secure default: auto-generate random nonce
                nonceArray = new byte[DEFAULT_NONCE_SIZE];
                SecureRandomNumberGenerator.Fill(nonceArray);
            }
        }
        else
        {
            nonceArray = nonce.ToArray();
        }

        ValidateParameters(key, nonceArray);
        effectivePolicy.ValidateKeySize("AES-OCB", key.Length * 8);

        var ciphertext = new byte[plaintext.Length + TAG_SIZE];
        EncryptCore(ciphertext, plaintext, key, nonceArray, associatedData);

        return new AesOcbEncryptionResult
        {
            Ciphertext = ciphertext,
            Nonce = nonceArray,
            TagSize = TAG_SIZE
        };
    }

    /// <summary>
    /// Decrypts ciphertext using AES-OCB.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext including authentication tag.</param>
    /// <param name="key">AES key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption (1-15 bytes).</param>
    /// <param name="associatedData">Additional authenticated data used during encryption. Default: empty.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData = default)
    {
        var effectivePolicy = EffectivePolicy;
        effectivePolicy.ValidateSymmetric("AES-OCB");

        if (ciphertext.Length < TAG_SIZE)
        {
            throw new ArgumentException($"Ciphertext must be at least {TAG_SIZE} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        ValidateParameters(key, nonce);
        effectivePolicy.ValidateKeySize("AES-OCB", key.Length * 8);

        var plaintextLength = ciphertext.Length - TAG_SIZE;
        var plaintext = new byte[plaintextLength];

        var result = DecryptCore(plaintext, ciphertext, key, nonce, associatedData);

        if (result < 0)
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException("AES-OCB decryption failed: authentication tag mismatch.");
        }

        return plaintext;
    }

    /// <summary>
    /// Core encryption implementation.
    /// </summary>
    private int EncryptCore(
        Span<byte> ciphertext,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        ValidateParameters(key, nonce, ciphertext.Length, plaintext.Length);

        if (ciphertext.Length < plaintext.Length + TAG_SIZE)
        {
            throw new ArgumentException("Ciphertext buffer too small", nameof(ciphertext));
        }

        // Create key array once and clear it in finally block (avoid repeated allocations)
        var keyArray = key.ToArray();

        using var aes = Aes.Create();
        aes.Key = keyArray;
        // OCB offsets and authenticates each AES block; ECB supplies only the block primitive.
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        using var encryptor = aes.CreateEncryptor();

        // Reusable buffers for EncryptBlock (avoid allocations in loops)
        var inputBuffer = new byte[BLOCK_SIZE];
        var outputBuffer = new byte[BLOCK_SIZE];

        // Generate OCB state
        Span<byte> l_star = stackalloc byte[BLOCK_SIZE];
        Span<byte> l_dollar = stackalloc byte[BLOCK_SIZE];
        Span<byte> offset = stackalloc byte[BLOCK_SIZE];
        Span<byte> checksum = stackalloc byte[BLOCK_SIZE];
        // RFC 7253 Checksum_0 is the all-zero block, not uninitialized stack data.
        checksum.Clear();

        try
        {
            // Initialize L_* = ENCIPHER(K, zeros(128))
            Span<byte> zeros = stackalloc byte[BLOCK_SIZE];
            zeros.Clear();
            EncryptBlock(encryptor, l_star, zeros, inputBuffer, outputBuffer);

            // Compute L_$ = double(L_*)
            Double(l_dollar, l_star);

            // Initialize offset from nonce
            InitializeOffset(encryptor, offset, nonce, inputBuffer, outputBuffer);

            // Process plaintext blocks
            var fullBlocks = plaintext.Length / BLOCK_SIZE;
            var ciphertextOnly = ciphertext[..plaintext.Length];

            // Move stackalloc outside loop to avoid stack overflow with large data
            Span<byte> l_i = stackalloc byte[BLOCK_SIZE];
            Span<byte> tempBlock = stackalloc byte[BLOCK_SIZE];
            Span<byte> offsetXor = stackalloc byte[BLOCK_SIZE];

            for (var i = 0; i < fullBlocks; i++)
            {
                var plaintextBlock = plaintext.Slice(i * BLOCK_SIZE, BLOCK_SIZE);
                var ciphertextBlock = ciphertextOnly.Slice(i * BLOCK_SIZE, BLOCK_SIZE);

                // Offset = Offset xor L_i
                GetL(l_i, l_dollar, i + 1);
                XorBlock(offset, offset, l_i);

                // Checksum = Checksum xor Plaintext_i
                XorBlock(checksum, checksum, plaintextBlock);

                // C_i = Offset xor ENCIPHER(K, Plaintext_i xor Offset)
                XorBlock(tempBlock, plaintextBlock, offset);
                EncryptBlock(encryptor, offsetXor, tempBlock, inputBuffer, outputBuffer);
                XorBlock(ciphertextBlock, offsetXor, offset);
            }

            // Clear reused buffers
            SecureMemoryOperations.SecureClear(l_i);
            SecureMemoryOperations.SecureClear(tempBlock);
            SecureMemoryOperations.SecureClear(offsetXor);

            // Process final partial block if any
            var remaining = plaintext.Length - (fullBlocks * BLOCK_SIZE);
            if (remaining > 0)
            {
                var plaintextFinal = plaintext.Slice(fullBlocks * BLOCK_SIZE, remaining);
                var ciphertextFinal = ciphertextOnly.Slice(fullBlocks * BLOCK_SIZE, remaining);

                // Offset = Offset xor L_*
                XorBlock(offset, offset, l_star);

                // Pad = ENCIPHER(K, Offset)
                Span<byte> pad = stackalloc byte[BLOCK_SIZE];
                EncryptBlock(encryptor, pad, offset, inputBuffer, outputBuffer);

                // C_* = Plaintext_* xor Pad[1..bitlen(Plaintext_*)]
                for (var i = 0; i < remaining; i++)
                {
                    ciphertextFinal[i] = (byte)(plaintextFinal[i] ^ pad[i]);
                    checksum[i] ^= plaintextFinal[i];
                }
                checksum[remaining] ^= 0x80; // Padding

                SecureMemoryOperations.SecureClear(pad);
            }

            // Compute authentication tag
            Span<byte> tag = ciphertext.Slice(plaintext.Length, TAG_SIZE);
            ComputeTag(encryptor, tag, offset, checksum, l_star, l_dollar, associatedData, inputBuffer, outputBuffer);

            return plaintext.Length + TAG_SIZE;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(l_star);
            SecureMemoryOperations.SecureClear(l_dollar);
            SecureMemoryOperations.SecureClear(offset);
            SecureMemoryOperations.SecureClear(checksum);
            SecureMemoryOperations.SecureClear(inputBuffer);
            SecureMemoryOperations.SecureClear(outputBuffer);
            SecureMemoryOperations.SecureClear(keyArray);
        }
    }

    /// <summary>
    /// Core decryption implementation.
    /// </summary>
    private int DecryptCore(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        var plaintextLength = ciphertext.Length - TAG_SIZE;

        if (plaintext.Length < plaintextLength)
        {
            throw new ArgumentException("Plaintext buffer too small", nameof(plaintext));
        }

        // Create key array once and clear it in finally block (avoid repeated allocations)
        var keyArray = key.ToArray();

        using var aes = Aes.Create();
        aes.Key = keyArray;
        // OCB offsets and authenticates each AES block; ECB supplies only the block primitive.
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        using var encryptor = aes.CreateEncryptor();
        using var decryptor = aes.CreateDecryptor();

        // Reusable buffers for EncryptBlock/DecryptBlock (avoid allocations in loops)
        var inputBuffer = new byte[BLOCK_SIZE];
        var outputBuffer = new byte[BLOCK_SIZE];

        // Generate OCB state
        Span<byte> l_star = stackalloc byte[BLOCK_SIZE];
        Span<byte> l_dollar = stackalloc byte[BLOCK_SIZE];
        Span<byte> offset = stackalloc byte[BLOCK_SIZE];
        Span<byte> checksum = stackalloc byte[BLOCK_SIZE];
        // RFC 7253 Checksum_0 is the all-zero block, not uninitialized stack data.
        checksum.Clear();

        try
        {
            // Initialize L_* = ENCIPHER(K, zeros(128))
            Span<byte> zeros = stackalloc byte[BLOCK_SIZE];
            zeros.Clear();
            EncryptBlock(encryptor, l_star, zeros, inputBuffer, outputBuffer);

            // Compute L_$ = double(L_*)
            Double(l_dollar, l_star);

            // Initialize offset from nonce
            InitializeOffset(encryptor, offset, nonce, inputBuffer, outputBuffer);

            // Process ciphertext blocks
            var ciphertextOnly = ciphertext[..plaintextLength];
            var fullBlocks = plaintextLength / BLOCK_SIZE;

            // Move stackalloc outside loop to avoid stack overflow with large data
            Span<byte> l_i = stackalloc byte[BLOCK_SIZE];
            Span<byte> tempBlock = stackalloc byte[BLOCK_SIZE];
            Span<byte> offsetXor = stackalloc byte[BLOCK_SIZE];

            for (var i = 0; i < fullBlocks; i++)
            {
                var ciphertextBlock = ciphertextOnly.Slice(i * BLOCK_SIZE, BLOCK_SIZE);
                var plaintextBlock = plaintext.Slice(i * BLOCK_SIZE, BLOCK_SIZE);

                // Offset = Offset xor L_i
                GetL(l_i, l_dollar, i + 1);
                XorBlock(offset, offset, l_i);

                // P_i = Offset xor DECIPHER(K, C_i xor Offset)
                XorBlock(tempBlock, ciphertextBlock, offset);
                DecryptBlock(decryptor, offsetXor, tempBlock, inputBuffer, outputBuffer);
                XorBlock(plaintextBlock, offsetXor, offset);

                // Checksum = Checksum xor Plaintext_i
                XorBlock(checksum, checksum, plaintextBlock);
            }

            // Clear reused buffers
            SecureMemoryOperations.SecureClear(l_i);
            SecureMemoryOperations.SecureClear(tempBlock);
            SecureMemoryOperations.SecureClear(offsetXor);

            // Process final partial block if any
            var remaining = plaintextLength - (fullBlocks * BLOCK_SIZE);
            if (remaining > 0)
            {
                var ciphertextFinal = ciphertextOnly.Slice(fullBlocks * BLOCK_SIZE, remaining);
                var plaintextFinal = plaintext.Slice(fullBlocks * BLOCK_SIZE, remaining);

                // Offset = Offset xor L_*
                XorBlock(offset, offset, l_star);

                // Pad = ENCIPHER(K, Offset)
                Span<byte> pad = stackalloc byte[BLOCK_SIZE];
                EncryptBlock(encryptor, pad, offset, inputBuffer, outputBuffer);

                // P_* = C_* xor Pad[1..bitlen(C_*)]
                for (var i = 0; i < remaining; i++)
                {
                    plaintextFinal[i] = (byte)(ciphertextFinal[i] ^ pad[i]);
                    checksum[i] ^= plaintextFinal[i];
                }
                checksum[remaining] ^= 0x80; // Padding

                SecureMemoryOperations.SecureClear(pad);
            }

            // Verify authentication tag
            Span<byte> expectedTag = stackalloc byte[TAG_SIZE];
            ComputeTag(encryptor, expectedTag, offset, checksum, l_star, l_dollar, associatedData, inputBuffer, outputBuffer);

            var receivedTag = ciphertext.Slice(plaintextLength, TAG_SIZE);
            if (!SecureMemoryOperations.ConstantTimeEquals(expectedTag, receivedTag))
            {
                // Clear plaintext on authentication failure
                SecureMemoryOperations.SecureClear(plaintext[..plaintextLength]);
                SecureMemoryOperations.SecureClear(expectedTag);
                return -1;
            }

            SecureMemoryOperations.SecureClear(expectedTag);
            return plaintextLength;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(l_star);
            SecureMemoryOperations.SecureClear(l_dollar);
            SecureMemoryOperations.SecureClear(offset);
            SecureMemoryOperations.SecureClear(checksum);
            SecureMemoryOperations.SecureClear(inputBuffer);
            SecureMemoryOperations.SecureClear(outputBuffer);
            SecureMemoryOperations.SecureClear(keyArray);
        }
    }

    /// <summary>
    /// Initializes the offset from nonce per RFC 7253
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void InitializeOffset(ICryptoTransform encryptor, Span<byte> offset, ReadOnlySpan<byte> nonce, byte[] inputBuffer, byte[] outputBuffer)
    {
        // Nonce = num2str(TAGLEN mod 128, 7) || zeros(120 - bitlen(N)) || 1 || N
        Span<byte> nonceBlock = stackalloc byte[BLOCK_SIZE];
        nonceBlock.Clear();

        // First byte: TAGLEN mod 128 (in bits) = 128 mod 128 = 0, shifted
        var tagBits = (TAG_SIZE * 8) % 128;
        nonceBlock[0] = (byte)((tagBits << 1) | 0); // High bit reserved

        // Last bytes: nonce
        var nonceStart = BLOCK_SIZE - nonce.Length;
        nonceBlock[nonceStart - 1] |= 0x01; // Set separator bit
        nonce.CopyTo(nonceBlock[nonceStart..]);

        // bottom = str2num(Nonce) mod 64
        var bottom = nonceBlock[BLOCK_SIZE - 1] & 0x3F;

        // Nonce with bottom bits cleared
        nonceBlock[BLOCK_SIZE - 1] &= 0xC0;

        // Ktop = ENCIPHER(K, Nonce with bottom bits cleared)
        Span<byte> ktop = stackalloc byte[BLOCK_SIZE];
        EncryptBlock(encryptor, ktop, nonceBlock, inputBuffer, outputBuffer);

        // Stretch = Ktop || (Ktop[1..64] xor Ktop[9..72])
        Span<byte> stretch = stackalloc byte[24];
        ktop.CopyTo(stretch[..BLOCK_SIZE]);
        for (var i = 0; i < 8; i++)
        {
            stretch[BLOCK_SIZE + i] = (byte)(ktop[i] ^ ktop[i + 1]);
        }

        // Offset = Stretch[1 + bottom .. 128 + bottom]
        var bitOffset = bottom;
        var byteOffset = bitOffset / 8;
        var bitShift = bitOffset % 8;

        for (var i = 0; i < BLOCK_SIZE; i++)
        {
            offset[i] = (byte)((stretch[byteOffset + i] << bitShift) | (stretch[byteOffset + i + 1] >> (8 - bitShift)));
        }

        // RFC 7253 Offset_0 is exactly the selected Stretch bits; L_$ is
        // applied only when computing the authentication tag, not here.

        SecureMemoryOperations.SecureClear(nonceBlock);
        SecureMemoryOperations.SecureClear(ktop);
        SecureMemoryOperations.SecureClear(stretch);
    }

    /// <summary>
    /// Computes the authentication tag per RFC 7253
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ComputeTag(ICryptoTransform encryptor, Span<byte> tag, ReadOnlySpan<byte> offset,
        ReadOnlySpan<byte> checksum, ReadOnlySpan<byte> l_star, ReadOnlySpan<byte> l_dollar, ReadOnlySpan<byte> associatedData, byte[] inputBuffer, byte[] outputBuffer)
    {
        // Process associated data
        Span<byte> auth = stackalloc byte[BLOCK_SIZE];
        ProcessAssociatedData(encryptor, auth, associatedData, l_star, l_dollar, inputBuffer, outputBuffer);

        // Tag = ENCIPHER(K, Checksum xor Offset xor L_$) xor Auth
        Span<byte> temp = stackalloc byte[BLOCK_SIZE];
        XorBlock(temp, checksum, offset);
        XorBlock(temp, temp, l_dollar);

        EncryptBlock(encryptor, tag, temp, inputBuffer, outputBuffer);
        XorBlock(tag, tag, auth);

        SecureMemoryOperations.SecureClear(auth);
        SecureMemoryOperations.SecureClear(temp);
    }

    /// <summary>
    /// Process associated data for authentication
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ProcessAssociatedData(ICryptoTransform encryptor, Span<byte> auth, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> l_star, ReadOnlySpan<byte> l_dollar, byte[] inputBuffer, byte[] outputBuffer)
    {
        if (associatedData.IsEmpty)
        {
            auth.Clear();
            return;
        }

        Span<byte> offset = stackalloc byte[BLOCK_SIZE];
        Span<byte> sum = stackalloc byte[BLOCK_SIZE];
        // RFC 7253 HASH: Offset_0 = Sum_0 = zeros(128).
        offset.Clear();
        sum.Clear();

        try
        {
            var fullBlocks = associatedData.Length / BLOCK_SIZE;
            Span<byte> tempBlock = stackalloc byte[BLOCK_SIZE];
            Span<byte> l_i = stackalloc byte[BLOCK_SIZE];
            Span<byte> encrypted = stackalloc byte[BLOCK_SIZE];

            for (var i = 0; i < fullBlocks; i++)
            {
                var adBlock = associatedData.Slice(i * BLOCK_SIZE, BLOCK_SIZE);

                // Offset = Offset xor L_i
                GetL(l_i, l_dollar, i + 1);
                XorBlock(offset, offset, l_i);

                // Sum = Sum xor ENCIPHER(K, A_i xor Offset)
                XorBlock(tempBlock, adBlock, offset);
                EncryptBlock(encryptor, encrypted, tempBlock, inputBuffer, outputBuffer);
                XorBlock(sum, sum, encrypted);
            }
            SecureMemoryOperations.SecureClear(l_i);
            SecureMemoryOperations.SecureClear(encrypted);

            // Process final partial block if any
            var remaining = associatedData.Length - (fullBlocks * BLOCK_SIZE);
            if (remaining > 0)
            {
                var adFinal = associatedData.Slice(fullBlocks * BLOCK_SIZE, remaining);

                // Offset = Offset xor L_*
                XorBlock(offset, offset, l_star);

                // CipherInput = (A_* || 1 || zeros(127 - bitlen(A_*))) xor Offset
                tempBlock.Clear();
                adFinal.CopyTo(tempBlock);
                tempBlock[remaining] = 0x80; // Padding
                XorBlock(tempBlock, tempBlock, offset);

                EncryptBlock(encryptor, encrypted, tempBlock, inputBuffer, outputBuffer);
                XorBlock(sum, sum, encrypted);
                SecureMemoryOperations.SecureClear(encrypted);
            }

            sum.CopyTo(auth);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(offset);
            SecureMemoryOperations.SecureClear(sum);
        }
    }

    /// <summary>
    /// Gets L_i value per RFC 7253
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void GetL(Span<byte> l_i, ReadOnlySpan<byte> l_dollar, int i)
    {
        // ntz(i) = number of trailing zeros in binary representation of i
        var ntz = 0;
        var temp = i;
        while ((temp & 1) == 0)
        {
            ntz++;
            temp >>= 1;
        }

        // RFC 7253: L_0 = double(L_$), then L_ntz(i) = double^ntz(i)(L_0).
        // Using L_* here produces a mutually compatible but non-RFC wire format.
        Double(l_i, l_dollar);

        for (var j = 0; j < ntz; j++)
        {
            Double(l_i, l_i);
        }
    }

    /// <summary>
    /// Doubles a block in GF(2^128) per RFC 7253
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void Double(Span<byte> output, ReadOnlySpan<byte> input)
    {
        var carry = 0;
        for (var i = BLOCK_SIZE - 1; i >= 0; i--)
        {
            var newCarry = (input[i] & 0x80) >> 7;
            output[i] = (byte)((input[i] << 1) | carry);
            carry = newCarry;
        }

        // If the first bit was 1, XOR with 0x87 (reduction polynomial for GF(2^128))
        if (carry != 0)
        {
            output[BLOCK_SIZE - 1] ^= 0x87;
        }
    }

    /// <summary>
    /// XORs two blocks
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void XorBlock(Span<byte> output, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        for (var i = 0; i < BLOCK_SIZE; i++)
        {
            output[i] = (byte)(a[i] ^ b[i]);
        }
    }

    /// <summary>
    /// Encrypts a single block using AES-ECB
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void EncryptBlock(ICryptoTransform encryptor, Span<byte> output, ReadOnlySpan<byte> input, byte[] inputBuffer, byte[] outputBuffer)
    {
        input.CopyTo(inputBuffer);
        encryptor.TransformBlock(inputBuffer, 0, BLOCK_SIZE, outputBuffer, 0);
        outputBuffer.AsSpan(0, BLOCK_SIZE).CopyTo(output);
    }

    /// <summary>
    /// Decrypts a single block using AES-ECB
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void DecryptBlock(ICryptoTransform decryptor, Span<byte> output, ReadOnlySpan<byte> input, byte[] inputBuffer, byte[] outputBuffer)
    {
        input.CopyTo(inputBuffer);
        decryptor.TransformBlock(inputBuffer, 0, BLOCK_SIZE, outputBuffer, 0);
        outputBuffer.AsSpan(0, BLOCK_SIZE).CopyTo(output);
    }

    /// <summary>
    /// Validates parameters for AES-OCB.
    /// </summary>
    private void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int ciphertextLength, int plaintextLength)
    {
        _ = ciphertextLength;

        if (!SupportedKeySizes.Contains(key.Length))
        {
            throw new ArgumentException($"Key must be 16, 24, or 32 bytes, but was {key.Length} bytes", nameof(key));
        }
        if (nonce.Length is < MIN_NONCE_SIZE or > MAX_NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be between {MIN_NONCE_SIZE} and {MAX_NONCE_SIZE} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }
        if (plaintextLength < 0)
        {
            throw new ArgumentException("Plaintext length cannot be negative", nameof(plaintextLength));
        }
    }

    /// <summary>
    /// Validates key and nonce parameters.
    /// </summary>
    private void ValidateParameters(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (!SupportedKeySizes.Contains(key.Length))
        {
            throw new ArgumentException($"Key must be 16, 24, or 32 bytes, but was {key.Length} bytes", nameof(key));
        }
        if (nonce.Length is < MIN_NONCE_SIZE or > MAX_NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be between {MIN_NONCE_SIZE} and {MAX_NONCE_SIZE} bytes, but was {nonce.Length} bytes", nameof(nonce));
        }
    }
}
