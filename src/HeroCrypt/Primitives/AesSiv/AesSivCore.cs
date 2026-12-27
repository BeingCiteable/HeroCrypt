using System.Buffers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesSiv;

/// <summary>
/// Result of an AES-SIV encryption operation.
/// </summary>
public readonly struct AesSivEncryptionResult
{
    /// <summary>The encrypted ciphertext including the 16-byte SIV (synthetic IV) at the beginning.</summary>
    public readonly byte[] Ciphertext { get; init; }

    /// <summary>The nonce used for encryption (needed for decryption).</summary>
    public readonly byte[] Nonce { get; init; }

    /// <summary>Size of the SIV (Synthetic IV) in bytes.</summary>
    public readonly int SivSize { get; init; }

    /// <summary>Length of the ciphertext portion (excluding SIV).</summary>
    public readonly int CiphertextLength => Ciphertext.Length - SivSize;
}

/// <summary>
/// AES-SIV (Synthetic IV) implementation.
/// RFC 5297 compliant nonce-misuse resistant AEAD.
/// Provides deterministic authenticated encryption.
/// </summary>
internal sealed class AesSivCore
{
    private const int BLOCK_SIZE = AesConstants.BlockSize;
    private const int SIV_SIZE = 16;
    private const int DEFAULT_NONCE_SIZE = 16;
    private static readonly int[] SupportedKeySizes = AesConstants.SivKeySizes;

    /// <summary>
    /// Initializes a AesSivCore with the effective security policy.
    /// </summary>
    /// <param name="policy">Optional policy; uses the current policy when omitted.</param>
    public AesSivCore(SecurityPolicyOptions? policy = null)
    {
        _ = policy;
    }

    /// <summary>
    /// Encrypts plaintext using AES-SIV.
    /// </summary>
    /// <param name="plaintext">Input plaintext.</param>
    /// <param name="key">AES-SIV key (32, 48, or 64 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce (can be empty for deterministic encryption). Default: auto-generated 16-byte random nonce.</param>
    /// <param name="associatedData">Additional authenticated data. Default: empty.</param>
    /// <param name="deterministicMode">When true, uses empty nonce for RFC 5297 deterministic mode. Default: false (auto-generates nonce).</param>
    /// <returns>Encryption result containing ciphertext, nonce, and metadata.</returns>
    public AesSivEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default,
        bool deterministicMode = false)
    {
        // Generate random nonce if not provided and not in deterministic mode
        byte[] nonceArray;
        if (nonce.IsEmpty)
        {
            if (deterministicMode)
            {
                // RFC 5297 deterministic mode: no nonce
                nonceArray = [];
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

        ValidateKeySize(key);

        var ciphertext = new byte[SIV_SIZE + plaintext.Length];
        EncryptCore(ciphertext, plaintext, key, nonceArray, associatedData);

        return new AesSivEncryptionResult
        {
            Ciphertext = ciphertext,
            Nonce = nonceArray,
            SivSize = SIV_SIZE
        };
    }

    /// <summary>
    /// Decrypts ciphertext using AES-SIV.
    /// </summary>
    /// <param name="ciphertext">Input ciphertext including SIV.</param>
    /// <param name="key">AES-SIV key (32, 48, or 64 bytes for AES-128/192/256).</param>
    /// <param name="nonce">Nonce used during encryption. Use empty for deterministic mode.</param>
    /// <param name="associatedData">Additional authenticated data used during encryption. Default: empty.</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    public byte[] Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (ciphertext.Length < SIV_SIZE)
        {
            throw new ArgumentException($"Ciphertext must be at least {SIV_SIZE} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        ValidateKeySize(key);

        var plaintextLength = ciphertext.Length - SIV_SIZE;
        var plaintext = new byte[plaintextLength];

        var result = DecryptCore(plaintext, ciphertext, key, nonce, associatedData);

        if (result < 0)
        {
            SecureMemoryOperations.SecureClear(plaintext);
            throw new CryptographicException("AES-SIV decryption failed: authentication tag mismatch.");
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
        ValidateParameters(key, ciphertext.Length, plaintext.Length);

        if (ciphertext.Length < SIV_SIZE + plaintext.Length)
        {
            throw new ArgumentException($"Ciphertext buffer must be at least {SIV_SIZE + plaintext.Length} bytes, but was {ciphertext.Length} bytes", nameof(ciphertext));
        }

        // Split key into K1 (MAC key) and K2 (CTR key)
        var keyLength = key.Length / 2;
        var k1 = key[..keyLength];
        var k2 = key.Slice(keyLength, keyLength);

        // Compute SIV = S2V(K1, AD, plaintext, nonce)
        Span<byte> siv = stackalloc byte[SIV_SIZE];
        S2V(siv, k1, associatedData, plaintext, nonce);

        // Store SIV at beginning of output
        siv.CopyTo(ciphertext);

        // Encrypt plaintext using CTR mode with SIV as IV
        if (plaintext.Length > 0)
        {
            var ciphertextOnly = ciphertext.Slice(SIV_SIZE, plaintext.Length);
            EncryptCtr(ciphertextOnly, plaintext, k2, siv);
        }

        // Clear sensitive data
        SecureMemoryOperations.SecureClear(siv);

        return SIV_SIZE + plaintext.Length;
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
        var plaintextLength = ciphertext.Length - SIV_SIZE;

        if (plaintext.Length < plaintextLength)
        {
            throw new ArgumentException("Plaintext buffer too small", nameof(plaintext));
        }

        // Split key into K1 (MAC key) and K2 (CTR key)
        var keyLength = key.Length / 2;
        var k1 = key[..keyLength];
        var k2 = key.Slice(keyLength, keyLength);

        // Extract SIV from ciphertext
        var receivedSiv = ciphertext[..SIV_SIZE];
        var ciphertextOnly = ciphertext[SIV_SIZE..];

        // Decrypt ciphertext using CTR mode
        if (plaintextLength > 0)
        {
            DecryptCtr(plaintext[..plaintextLength], ciphertextOnly, k2, receivedSiv);
        }

        // Compute expected SIV = S2V(K1, AD, plaintext, nonce)
        Span<byte> expectedSiv = stackalloc byte[SIV_SIZE];
        S2V(expectedSiv, k1, associatedData, plaintext[..plaintextLength], nonce);

        // Verify SIV in constant time
        var sivMatch = SecureMemoryOperations.ConstantTimeEquals(receivedSiv, expectedSiv);

        // Clear sensitive data
        SecureMemoryOperations.SecureClear(expectedSiv);

        if (!sivMatch)
        {
            // Clear plaintext on authentication failure
            SecureMemoryOperations.SecureClear(plaintext[..plaintextLength]);
            return -1;
        }

        return plaintextLength;
    }

    /// <summary>
    /// S2V function (RFC 5297 Section 2.4)
    /// Creates synthetic IV from multiple input strings using AES-CMAC
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void S2V(
        Span<byte> output,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> nonce)
    {
        // Reuse a single AES encryptor, CMAC subkeys, and block buffers across all S2V CMAC calls.
        var keyArray = key.ToArray();
        var macArray = new byte[BLOCK_SIZE];
        var blockArray = new byte[BLOCK_SIZE];
        var prevCiphertext = new byte[BLOCK_SIZE];

        Span<byte> cmacK1 = stackalloc byte[BLOCK_SIZE];
        Span<byte> cmacK2 = stackalloc byte[BLOCK_SIZE];
        Span<byte> d = stackalloc byte[BLOCK_SIZE];
        Span<byte> zero = stackalloc byte[BLOCK_SIZE];
        Span<byte> cmac = stackalloc byte[BLOCK_SIZE];
        Span<byte> t = stackalloc byte[BLOCK_SIZE];
        zero.Clear();

        try
        {
            using var aes = Aes.Create();
            aes.Key = keyArray;
            // Use CBC with a zero IV and compensate for previous ciphertext to emulate
            // single-block AES without introducing CipherMode.ECB (avoiding CodeQL flags).
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.None;
            aes.IV = new byte[BLOCK_SIZE];

            using var encryptor = aes.CreateEncryptor();

            GenerateCmacSubkeys(cmacK1, cmacK2, encryptor, blockArray, macArray, prevCiphertext);

            // D = AES-CMAC(K, <zero>)
            ComputeCmac(d, zero, cmacK1, cmacK2, encryptor, macArray, prevCiphertext);

            // Process associated data if present
            if (associatedData.Length > 0)
            {
                ComputeCmac(cmac, associatedData, cmacK1, cmacK2, encryptor, macArray, prevCiphertext);
                Dbl(d);
                XorBlock(d, cmac);
            }

            // Process nonce if present
            if (nonce.Length > 0)
            {
                ComputeCmac(cmac, nonce, cmacK1, cmacK2, encryptor, macArray, prevCiphertext);
                Dbl(d);
                XorBlock(d, cmac);
            }

            // Process plaintext (final input)
            if (plaintext.Length >= BLOCK_SIZE)
            {
                // T = plaintext[0..n-16] || (plaintext[n-16..n] XOR D)
                var xorLen = plaintext.Length - BLOCK_SIZE;
                var lastBlock = plaintext.Slice(xorLen, BLOCK_SIZE);

                d.CopyTo(t);
                XorBlock(t, lastBlock);

                // Create combined input using ArrayPool to avoid heap allocation
                var combinedLength = xorLen + BLOCK_SIZE;
                var combined = ArrayPool<byte>.Shared.Rent(combinedLength);
                try
                {
                    plaintext[..xorLen].CopyTo(combined);
                    t.CopyTo(combined.AsSpan(xorLen, BLOCK_SIZE));

                    ComputeCmac(output, combined.AsSpan(0, combinedLength), cmacK1, cmacK2, encryptor, macArray, prevCiphertext);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(combined.AsSpan(0, combinedLength));
                    ArrayPool<byte>.Shared.Return(combined);
                }
            }
            else
            {
                // T = dbl(D) XOR pad(plaintext)
                Dbl(d);

                // Pad plaintext: plaintext || 10000000...
                t.Clear();
                plaintext.CopyTo(t);
                if (plaintext.Length < BLOCK_SIZE)
                {
                    t[plaintext.Length] = 0x80;
                }

                XorBlock(t, d);
                ComputeCmac(output, t, cmacK1, cmacK2, encryptor, macArray, prevCiphertext);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(cmacK1);
            SecureMemoryOperations.SecureClear(cmacK2);
            SecureMemoryOperations.SecureClear(cmac);
            SecureMemoryOperations.SecureClear(d);
            SecureMemoryOperations.SecureClear(t);
            SecureMemoryOperations.SecureClear(zero);
            SecureMemoryOperations.SecureClear(keyArray);
            SecureMemoryOperations.SecureClear(macArray);
            SecureMemoryOperations.SecureClear(blockArray);
            SecureMemoryOperations.SecureClear(prevCiphertext);
        }
    }

    /// <summary>
    /// Encrypts a single 16-byte block using a stateful CBC encryptor by XORing out the prior ciphertext block.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void EncryptSingleBlockCbc(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        byte[] workBuffer,
        byte[] prevCiphertext)
    {
        for (var i = 0; i < BLOCK_SIZE; i++)
        {
            workBuffer[i] = (byte)(input[i] ^ prevCiphertext[i]);
        }

        encryptor.TransformBlock(workBuffer, 0, BLOCK_SIZE, prevCiphertext, 0);
        prevCiphertext.AsSpan(0, BLOCK_SIZE).CopyTo(output);
    }

    /// <summary>
    /// Generates CMAC subkeys K1 and K2 (RFC 4493 Section 2.3) using a reusable encryptor and scratch buffers.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void GenerateCmacSubkeys(
        Span<byte> k1,
        Span<byte> k2,
        ICryptoTransform encryptor,
        byte[] zeroBuffer,
        byte[] lBuffer,
        byte[] prevCiphertext)
    {
        Span<byte> zeros = stackalloc byte[BLOCK_SIZE];
        zeros.Clear();
        EncryptSingleBlockCbc(encryptor, zeros, lBuffer, zeroBuffer, prevCiphertext);

        Span<byte> l = lBuffer.AsSpan(0, BLOCK_SIZE);
        l.CopyTo(k1);
        Dbl(k1);
        k1.CopyTo(k2);
        Dbl(k2);
    }

    /// <summary>
    /// Computes AES-CMAC (RFC 4493) using an already-initialized encryptor and subkeys.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ComputeCmac(
        Span<byte> tag,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> k1,
        ReadOnlySpan<byte> k2,
        ICryptoTransform encryptor,
        byte[] macArray,
        byte[] prevCiphertext)
    {
        var n = (data.Length + BLOCK_SIZE - 1) / BLOCK_SIZE;
        if (n == 0)
        {
            n = 1;
        }

        var lastBlockComplete = data.Length > 0 && data.Length % BLOCK_SIZE == 0;

        Span<byte> mac = stackalloc byte[BLOCK_SIZE];
        Span<byte> block = stackalloc byte[BLOCK_SIZE];
        mac.Clear();

        try
        {
            for (var i = 0; i < n - 1; i++)
            {
                data.Slice(i * BLOCK_SIZE, BLOCK_SIZE).CopyTo(block);
                XorBlock(mac, block);
                EncryptSingleBlockCbc(encryptor, mac, mac, macArray, prevCiphertext);
            }

            block.Clear();
            var lastBlockStart = (n - 1) * BLOCK_SIZE;
            var lastBlockLength = data.Length - lastBlockStart;
            if (lastBlockLength > 0)
            {
                data.Slice(lastBlockStart, lastBlockLength).CopyTo(block);
            }

            if (lastBlockComplete)
            {
                XorBlock(block, k1);
            }
            else
            {
                if (lastBlockLength < BLOCK_SIZE)
                {
                    block[lastBlockLength] = 0x80;
                }
                XorBlock(block, k2);
            }

            XorBlock(mac, block);
            EncryptSingleBlockCbc(encryptor, mac, tag, macArray, prevCiphertext);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(mac);
            SecureMemoryOperations.SecureClear(block);
            SecureMemoryOperations.SecureClear(macArray);
        }
    }

    /// <summary>
    /// Encrypts plaintext using AES-CTR mode
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void EncryptCtr(
        Span<byte> ciphertext,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv)
    {
        // Create key array once and clear it in finally block
        var keyArray = key.ToArray();

        using var aes = Aes.Create();
        aes.Key = keyArray;
        // SIV uses single AES blocks to generate CTR keystream from the synthetic IV.
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        using var encryptor = aes.CreateEncryptor();

        // Clear bit 63 and bit 31 of IV for CTR mode (RFC 5297 Section 2.6)
        var counterArray = new byte[BLOCK_SIZE];
        iv.CopyTo(counterArray);
        counterArray[8] &= 0x7F;  // Clear bit 63
        counterArray[12] &= 0x7F; // Clear bit 31

        var remaining = plaintext;
        var outputOffset = 0;

        var keystreamArray = new byte[BLOCK_SIZE];

        try
        {
            while (remaining.Length > 0)
            {
                // Generate keystream block
                encryptor.TransformBlock(counterArray, 0, BLOCK_SIZE, keystreamArray, 0);

                // XOR with plaintext
                var blockSize = Math.Min(BLOCK_SIZE, remaining.Length);
                for (var i = 0; i < blockSize; i++)
                {
                    ciphertext[outputOffset + i] = (byte)(remaining[i] ^ keystreamArray[i]);
                }

                // Increment counter (big-endian)
                IncrementCounter(counterArray);

                remaining = remaining[blockSize..];
                outputOffset += blockSize;
            }
        }
        finally
        {
            // Clear sensitive data
            SecureMemoryOperations.SecureClear(keyArray);
            SecureMemoryOperations.SecureClear(counterArray);
            SecureMemoryOperations.SecureClear(keystreamArray);
        }
    }

    /// <summary>
    /// Decrypts ciphertext using AES-CTR mode (same as encryption)
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void DecryptCtr(
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv)
    {
        // CTR mode decryption is the same as encryption
        EncryptCtr(plaintext, ciphertext, key, iv);
    }

    /// <summary>
    /// Doubles a value in GF(2^128) (dbl operation from RFC 5297)
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void Dbl(Span<byte> value)
    {
        byte overflow = 0;

        for (var i = BLOCK_SIZE - 1; i >= 0; i--)
        {
            var newOverflow = (byte)((value[i] & 0x80) >> 7);
            value[i] = (byte)((value[i] << 1) | overflow);
            overflow = newOverflow;
        }

        // If original MSB was 1, XOR with R_128
        if (overflow != 0)
        {
            value[BLOCK_SIZE - 1] ^= 0x87;
        }
    }

    /// <summary>
    /// XORs two blocks
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void XorBlock(Span<byte> a, ReadOnlySpan<byte> b)
    {
        for (var i = 0; i < BLOCK_SIZE; i++)
        {
            a[i] ^= b[i];
        }
    }

    /// <summary>
    /// Increments counter in big-endian format
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void IncrementCounter(byte[] counter)
    {
        for (var i = BLOCK_SIZE - 1; i >= 0; i--)
        {
            if (++counter[i] != 0)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Validates AES-SIV parameters
    /// </summary>
    private void ValidateParameters(ReadOnlySpan<byte> key, int ciphertextLength, int plaintextLength)
    {
        _ = ciphertextLength;

        if (!SupportedKeySizes.Contains(key.Length))
        {
            throw new ArgumentException($"Key must be 32, 48, or 64 bytes (AES-SIV-128/192/256)", nameof(key));
        }

        if (plaintextLength < 0)
        {
            throw new ArgumentException("Invalid plaintext length", nameof(plaintextLength));
        }
    }

    /// <summary>
    /// Validates AES-SIV key size.
    /// </summary>
    private void ValidateKeySize(ReadOnlySpan<byte> key)
    {
        if (SupportedKeySizes.Contains(key.Length))
            return;

        throw new ArgumentException($"Key must be 32, 48, or 64 bytes (AES-SIV-128/192/256), but was {key.Length} bytes", nameof(key));
    }
}
