using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.AesCfb;

/// <summary>
/// Provides AES-CFB (Cipher Feedback) encryption and decryption.
/// </summary>
/// <remarks>
/// <para>
/// This implements standard CFB mode as used for OpenPGP secret key encryption (RFC 4880).
/// Note: This is NOT the same as OpenPGP's CFB mode for message encryption, which uses
/// a special "resync" mechanism described in RFC 4880 Section 13.9.
/// </para>
/// <para>
/// CFB mode converts a block cipher into a stream cipher. Each block of ciphertext
/// is used as the input to the block cipher, and the output is XORed with the plaintext
/// to produce the ciphertext.
/// </para>
/// <para>
/// <b>⚠️ Security Warning - No Authentication:</b>
/// AES-CFB provides <b>confidentiality only</b> - it does NOT provide integrity or authenticity.
/// Ciphertext encrypted with CFB is vulnerable to:
/// <list type="bullet">
///   <item><b>Bit-flipping attacks:</b> An attacker can modify ciphertext bits, causing predictable changes
///   in the decrypted plaintext at the same position.</item>
///   <item><b>Silent corruption:</b> Modifications to ciphertext will not be detected during decryption.</item>
///   <item><b>Chosen-ciphertext attacks:</b> Without authentication, decryption may expose information.</item>
/// </list>
/// </para>
/// <para>
/// <b>Recommendations:</b>
/// <list type="bullet">
///   <item>For new applications, use AEAD modes like AES-GCM, ChaCha20-Poly1305, or AES-OCB instead.</item>
///   <item>For OpenPGP compatibility, use Modification Detection Code (MDC) packets (tag 19) per RFC 4880 Section 5.13.</item>
///   <item>If CFB must be used, combine with HMAC or other MAC for integrity protection.</item>
/// </list>
/// </para>
/// <para>
/// <b>This implementation is provided for:</b>
/// <list type="bullet">
///   <item>OpenPGP secret key encryption (RFC 4880 Section 5.5.3)</item>
///   <item>Interoperability with legacy systems that require CFB mode</item>
/// </list>
/// </para>
/// </remarks>
internal sealed class AesCfbCore
{
    /// <summary>
    /// AES block size in bytes.
    /// </summary>
    public const int BlockSize = 16;

#pragma warning disable IDE0052 // Remove unread private member - policy reserved for future security validation
    private readonly SecurityPolicyOptions policy;
#pragma warning restore IDE0052

    /// <summary>
    /// Initializes a new instance of the <see cref="AesCfbCore"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public AesCfbCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Encrypts data using AES-CFB mode.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <param name="key">The encryption key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="iv">The initialization vector (16 bytes).</param>
    /// <returns>The encrypted data.</returns>
    /// <exception cref="ArgumentNullException">If any parameter is null.</exception>
    /// <exception cref="ArgumentException">If IV length is not 16 bytes.</exception>
    public byte[] Encrypt(byte[] plaintext, byte[] key, byte[] iv)
    {
        ArgumentHelper.ThrowIfNull(plaintext);
        ArgumentHelper.ThrowIfNull(key);
        ArgumentHelper.ThrowIfNull(iv);

        if (iv.Length != BlockSize)
        {
            throw new ArgumentException($"IV must be {BlockSize} bytes.", nameof(iv));
        }

        return ProcessCore(plaintext, key, iv, encrypting: true);
    }

    /// <summary>
    /// Encrypts data using AES-CFB mode.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <param name="key">The encryption key.</param>
    /// <param name="iv">The initialization vector.</param>
    /// <returns>The encrypted data.</returns>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (iv.Length != BlockSize)
        {
            throw new ArgumentException($"IV must be {BlockSize} bytes.", nameof(iv));
        }

        var keyArray = key.ToArray();
        try
        {
            return ProcessCore(plaintext, keyArray, iv, encrypting: true);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
        }
    }

    /// <summary>
    /// Decrypts data using AES-CFB mode.
    /// </summary>
    /// <param name="ciphertext">The data to decrypt.</param>
    /// <param name="key">The decryption key (16, 24, or 32 bytes for AES-128/192/256).</param>
    /// <param name="iv">The initialization vector (16 bytes).</param>
    /// <returns>The decrypted data.</returns>
    /// <exception cref="ArgumentNullException">If any parameter is null.</exception>
    /// <exception cref="ArgumentException">If IV length is not 16 bytes.</exception>
    public byte[] Decrypt(byte[] ciphertext, byte[] key, byte[] iv)
    {
        ArgumentHelper.ThrowIfNull(ciphertext);
        ArgumentHelper.ThrowIfNull(key);
        ArgumentHelper.ThrowIfNull(iv);

        if (iv.Length != BlockSize)
        {
            throw new ArgumentException($"IV must be {BlockSize} bytes.", nameof(iv));
        }

        return ProcessCore(ciphertext, key, iv, encrypting: false);
    }

    /// <summary>
    /// Decrypts data using AES-CFB mode.
    /// </summary>
    /// <param name="ciphertext">The data to decrypt.</param>
    /// <param name="key">The decryption key.</param>
    /// <param name="iv">The initialization vector.</param>
    /// <returns>The decrypted data.</returns>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (iv.Length != BlockSize)
        {
            throw new ArgumentException($"IV must be {BlockSize} bytes.", nameof(iv));
        }

        var keyArray = key.ToArray();
        try
        {
            return ProcessCore(ciphertext, keyArray, iv, encrypting: false);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyArray);
        }
    }

    private static byte[] ProcessCore(ReadOnlySpan<byte> input, byte[] key, ReadOnlySpan<byte> iv, bool encrypting)
    {
        byte[] output = new byte[input.Length];
        Span<byte> fr = stackalloc byte[BlockSize]; // Feedback register
        Span<byte> fre = stackalloc byte[BlockSize]; // Encrypted feedback register
        var blockScratch = new byte[SingleBlockCipher.AesScratchSize];

        try
        {
            // Initialize FR with IV
            iv.CopyTo(fr);

            using var aes = SingleBlockCipher.CreateSingleBlockAes();
            using var encryptor = aes.CreateEncryptor(key, SingleBlockCipher.ZeroIv16); // CFB always uses encrypt operation

            int pos = 0;
            while (pos < input.Length)
            {
                // Encrypt the feedback register
                SingleBlockCipher.EncryptSingleBlock16(encryptor, fr, fre, blockScratch);

                // XOR input with encrypted FR
                int bytesToProcess = Math.Min(BlockSize, input.Length - pos);
                for (int i = 0; i < bytesToProcess; i++)
                {
                    output[pos + i] = (byte)(input[pos + i] ^ fre[i]);
                }

                // Update FR with ciphertext for next iteration
                // When encrypting, the output IS the ciphertext; when decrypting, the input IS the ciphertext
                if (encrypting)
                {
                    output.AsSpan(pos, bytesToProcess).CopyTo(fr);
                }
                else
                {
                    input.Slice(pos, bytesToProcess).CopyTo(fr);
                }

                if (bytesToProcess < BlockSize)
                {
                    fr[bytesToProcess..].Clear();
                }

                pos += bytesToProcess;
            }

            return output;
        }
        finally
        {
            // Clear sensitive intermediate state to prevent memory recovery attacks
            SecureMemoryOperations.SecureClear(fr);
            SecureMemoryOperations.SecureClear(fre);
            SecureMemoryOperations.SecureClear(blockScratch);
        }
    }
}
