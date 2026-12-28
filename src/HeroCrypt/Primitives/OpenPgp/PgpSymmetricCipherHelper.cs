using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.Camellia;
using HeroCrypt.Primitives.LegacyCiphers;
using HeroCrypt.Primitives.Twofish;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.OpenPgp;

/// <summary>
/// Provides unified block-cipher and CFB operations for all OpenPGP symmetric cipher algorithms,
/// enforcing <see cref="SecurityPolicyOptions"/> and securely clearing key schedules without using ECB mode.
/// </summary>
internal static class PgpSymmetricCipherHelper
{
    /// <summary>
    /// Represents a single-block symmetric encryptor with secure disposal of key material.
    /// </summary>
    internal interface IPgpBlockEncryptor : IDisposable
    {
        /// <summary>
        /// Gets the cipher block size in bytes (8 or 16).
        /// </summary>
        int BlockSize { get; }

        /// <summary>
        /// Encrypts a single block of <see cref="BlockSize"/> bytes.
        /// </summary>
        void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    }

    /// <summary>
    /// Represents a single-block symmetric decryptor with secure disposal of key material.
    /// </summary>
    internal interface IPgpBlockDecryptor : IDisposable
    {
        /// <summary>
        /// Gets the cipher block size in bytes (8 or 16).
        /// </summary>
        int BlockSize { get; }

        /// <summary>
        /// Decrypts a single block of <see cref="BlockSize"/> bytes.
        /// </summary>
        void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    }

    /// <summary>
    /// Returns whether the specified OpenPGP symmetric cipher algorithm is supported for encryption and decryption.
    /// </summary>
    internal static bool IsSupported(SymmetricCipherAlgorithm algorithm)
    {
#pragma warning disable CS0618 // Legacy 64-bit algorithms are supported when permitted by SecurityPolicy
        return algorithm is
            SymmetricCipherAlgorithm.Idea or
            SymmetricCipherAlgorithm.TripleDes or
            SymmetricCipherAlgorithm.Cast5 or
            SymmetricCipherAlgorithm.Blowfish or
            SymmetricCipherAlgorithm.Aes128 or
            SymmetricCipherAlgorithm.Aes192 or
            SymmetricCipherAlgorithm.Aes256 or
            SymmetricCipherAlgorithm.Twofish or
            SymmetricCipherAlgorithm.Camellia128 or
            SymmetricCipherAlgorithm.Camellia192 or
            SymmetricCipherAlgorithm.Camellia256;
#pragma warning restore CS0618
    }

    /// <summary>
    /// Returns whether the specified algorithm is a legacy 64-bit block cipher (RFC 4880 CFB/SEIPDv1 only).
    /// </summary>
    internal static bool IsLegacy64Bit(SymmetricCipherAlgorithm algorithm)
    {
#pragma warning disable CS0618
        return algorithm is
            SymmetricCipherAlgorithm.Idea or
            SymmetricCipherAlgorithm.TripleDes or
            SymmetricCipherAlgorithm.Cast5 or
            SymmetricCipherAlgorithm.Blowfish;
#pragma warning restore CS0618
    }

    /// <summary>
    /// Returns whether the specified algorithm is a 128-bit block cipher.
    /// </summary>
    internal static bool Is128BitBlockCipher(SymmetricCipherAlgorithm algorithm)
    {
        return algorithm is
            SymmetricCipherAlgorithm.Aes128 or
            SymmetricCipherAlgorithm.Aes192 or
            SymmetricCipherAlgorithm.Aes256 or
            SymmetricCipherAlgorithm.Twofish or
            SymmetricCipherAlgorithm.Camellia128 or
            SymmetricCipherAlgorithm.Camellia192 or
            SymmetricCipherAlgorithm.Camellia256;
    }

    /// <summary>
    /// Gets the key size in bytes for the specified OpenPGP symmetric cipher algorithm.
    /// </summary>
    internal static int GetKeySize(SymmetricCipherAlgorithm algorithm)
    {
#pragma warning disable CS0618
        return algorithm switch
        {
            SymmetricCipherAlgorithm.Idea => 16,
            SymmetricCipherAlgorithm.TripleDes => 24,
            SymmetricCipherAlgorithm.Cast5 => 16,
            SymmetricCipherAlgorithm.Blowfish => 16,
            SymmetricCipherAlgorithm.Aes128 => 16,
            SymmetricCipherAlgorithm.Aes192 => 24,
            SymmetricCipherAlgorithm.Aes256 => 32,
            SymmetricCipherAlgorithm.Twofish => 32,
            SymmetricCipherAlgorithm.Camellia128 => 16,
            SymmetricCipherAlgorithm.Camellia192 => 24,
            SymmetricCipherAlgorithm.Camellia256 => 32,
            _ => throw new ArgumentException($"Unknown symmetric cipher algorithm: {algorithm}", nameof(algorithm))
        };
#pragma warning restore CS0618
    }

    /// <summary>
    /// Gets the block size in bytes for the specified OpenPGP symmetric cipher algorithm.
    /// </summary>
    internal static int GetBlockSize(SymmetricCipherAlgorithm algorithm)
    {
#pragma warning disable CS0618
        return algorithm switch
        {
            SymmetricCipherAlgorithm.Idea or
            SymmetricCipherAlgorithm.TripleDes or
            SymmetricCipherAlgorithm.Cast5 or
            SymmetricCipherAlgorithm.Blowfish => 8,
            SymmetricCipherAlgorithm.Aes128 or
            SymmetricCipherAlgorithm.Aes192 or
            SymmetricCipherAlgorithm.Aes256 or
            SymmetricCipherAlgorithm.Twofish or
            SymmetricCipherAlgorithm.Camellia128 or
            SymmetricCipherAlgorithm.Camellia192 or
            SymmetricCipherAlgorithm.Camellia256 => 16,
            _ => throw new ArgumentException($"Unknown symmetric cipher algorithm: {algorithm}", nameof(algorithm))
        };
#pragma warning restore CS0618
    }

    /// <summary>
    /// Creates a block encryptor for the specified OpenPGP symmetric cipher algorithm after enforcing security policy.
    /// </summary>
    internal static IPgpBlockEncryptor CreateBlockEncryptor(
        SymmetricCipherAlgorithm algorithm,
        ReadOnlySpan<byte> key,
        SecurityPolicyOptions? policy = null)
    {
        if (!IsSupported(algorithm))
        {
            throw new NotSupportedException($"Symmetric cipher algorithm {algorithm} is not supported.");
        }

        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateOpenPgpSymmetric((byte)algorithm);

        int expectedKeySize = GetKeySize(algorithm);
        if (key.Length != expectedKeySize)
        {
            throw new ArgumentException(
                $"Key length for {algorithm} must be {expectedKeySize} bytes, but was {key.Length} bytes.",
                nameof(key));
        }

#pragma warning disable CS0618
        return algorithm switch
        {
            SymmetricCipherAlgorithm.Aes128 or
            SymmetricCipherAlgorithm.Aes192 or
            SymmetricCipherAlgorithm.Aes256 => new AesSingleBlockEncryptor(key),
            SymmetricCipherAlgorithm.Twofish => new TwofishBlockEncryptor(TwofishCore.CreateSchedule(key, effectivePolicy)),
            SymmetricCipherAlgorithm.Camellia128 or
            SymmetricCipherAlgorithm.Camellia192 or
            SymmetricCipherAlgorithm.Camellia256 => new CamelliaBlockEncryptor(CamelliaCore.CreateSchedule(key, effectivePolicy)),
            SymmetricCipherAlgorithm.TripleDes => new TripleDesBlockEncryptor(TripleDesCore.CreateSchedule(key, effectivePolicy)),
            SymmetricCipherAlgorithm.Cast5 => new Cast5BlockEncryptor(Cast5Core.CreateSchedule(key, effectivePolicy)),
            SymmetricCipherAlgorithm.Blowfish => new BlowfishBlockEncryptor(BlowfishCore.CreateSchedule(key, effectivePolicy)),
            SymmetricCipherAlgorithm.Idea => new IdeaBlockEncryptor(IdeaCore.CreateSchedule(key, effectivePolicy)),
            _ => throw new NotSupportedException($"Symmetric cipher algorithm {algorithm} is not supported.")
        };
#pragma warning restore CS0618
    }

    /// <summary>
    /// Creates a single-block AES encryptor using CBC mode with chaining compensation (no ECB mode).
    /// </summary>
    internal static IPgpBlockEncryptor CreateAesBlockEncryptor(ReadOnlySpan<byte> key)
        => new AesSingleBlockEncryptor(key);

    /// <summary>
    /// Creates a single-block AES decryptor using CBC mode with chaining compensation (no ECB mode).
    /// </summary>
    internal static IPgpBlockDecryptor CreateAesBlockDecryptor(ReadOnlySpan<byte> key)
        => new AesSingleBlockDecryptor(key);

    /// <summary>
    /// Encrypts data using full-block CFB mode (used by OpenPGP SEIPD v1 and SKESK v4).
    /// </summary>
    /// <param name="plaintext">The plaintext bytes.</param>
    /// <param name="key">The symmetric key.</param>
    /// <param name="iv">Optional initialization vector (empty defaults to an all-zero IV).</param>
    /// <param name="algorithm">The OpenPGP symmetric cipher algorithm.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The ciphertext bytes.</returns>
    internal static byte[] EncryptCfb(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv,
        SymmetricCipherAlgorithm algorithm,
        SecurityPolicyOptions? policy = null)
        => ProcessCfb(plaintext, key, iv, algorithm, encrypting: true, policy);

    /// <summary>
    /// Decrypts data using full-block CFB mode (used by OpenPGP SEIPD v1 and SKESK v4).
    /// </summary>
    /// <param name="ciphertext">The ciphertext bytes.</param>
    /// <param name="key">The symmetric key.</param>
    /// <param name="iv">Optional initialization vector (empty defaults to an all-zero IV).</param>
    /// <param name="algorithm">The OpenPGP symmetric cipher algorithm.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The plaintext bytes.</returns>
    internal static byte[] DecryptCfb(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv,
        SymmetricCipherAlgorithm algorithm,
        SecurityPolicyOptions? policy = null)
        => ProcessCfb(ciphertext, key, iv, algorithm, encrypting: false, policy);

    private static byte[] ProcessCfb(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv,
        SymmetricCipherAlgorithm algorithm,
        bool encrypting,
        SecurityPolicyOptions? policy)
    {
        using var encryptor = CreateBlockEncryptor(algorithm, key, policy);
        int blockSize = encryptor.BlockSize;

        if (!iv.IsEmpty && iv.Length != blockSize)
        {
            throw new ArgumentException($"IV must be {blockSize} bytes or empty.", nameof(iv));
        }

        byte[] output = new byte[input.Length];
        Span<byte> fr = stackalloc byte[blockSize];
        Span<byte> fre = stackalloc byte[blockSize];
        bool completed = false;

        try
        {
            if (iv.IsEmpty)
            {
                fr.Clear();
            }
            else
            {
                iv.CopyTo(fr);
            }

            int pos = 0;
            while (pos < input.Length)
            {
                encryptor.EncryptBlock(fr, fre);

                int bytesToProcess = Math.Min(blockSize, input.Length - pos);
                for (int i = 0; i < bytesToProcess; i++)
                {
                    output[pos + i] = (byte)(input[pos + i] ^ fre[i]);
                }

                if (bytesToProcess == blockSize)
                {
                    if (encrypting)
                    {
                        output.AsSpan(pos, blockSize).CopyTo(fr);
                    }
                    else
                    {
                        input.Slice(pos, blockSize).CopyTo(fr);
                    }
                }

                pos += bytesToProcess;
            }

            completed = true;
            return output;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(fr);
            SecureMemoryOperations.SecureClear(fre);
            if (!completed)
            {
                SecureMemoryOperations.SecureClear(output);
            }
        }
    }

    private sealed class AesSingleBlockEncryptor : IPgpBlockEncryptor
    {
        private readonly Aes aes;
        private readonly ICryptoTransform transform;
        private readonly byte[] inputBuffer = new byte[16];
        private readonly byte[] outputBuffer = new byte[16];
        private readonly byte[] prevCiphertext = new byte[16];
        private bool disposed;

        /// <inheritdoc />
        public int BlockSize => 16;

        internal AesSingleBlockEncryptor(ReadOnlySpan<byte> key)
        {
            byte[] keyCopy = key.ToArray();
            try
            {
                aes = Aes.Create();
                aes.Key = keyCopy;
                // Use CBC with zero IV and previous-ciphertext XOR compensation so single-block
                // AES encryption is performed without ECB mode.
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.None;
                aes.IV = new byte[16];
                transform = aes.CreateEncryptor();
            }
            finally
            {
                SecureMemoryOperations.SecureClear(keyCopy);
            }
        }

        /// <inheritdoc />
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            for (int i = 0; i < 16; i++)
            {
                inputBuffer[i] = (byte)(input[i] ^ prevCiphertext[i]);
            }

            transform.TransformBlock(inputBuffer, 0, 16, outputBuffer, 0);
            Array.Copy(outputBuffer, 0, prevCiphertext, 0, 16);
            outputBuffer.AsSpan(0, 16).CopyTo(output);
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!disposed)
            {
                transform.Dispose();
                aes.Dispose();
                SecureMemoryOperations.SecureClear(inputBuffer);
                SecureMemoryOperations.SecureClear(outputBuffer);
                SecureMemoryOperations.SecureClear(prevCiphertext);
                disposed = true;
            }
        }
    }

    private sealed class AesSingleBlockDecryptor : IPgpBlockDecryptor
    {
        private readonly Aes aes;
        private readonly ICryptoTransform transform;
        private readonly byte[] inputBuffer = new byte[16];
        private readonly byte[] outputBuffer = new byte[16];
        private readonly byte[] prevCiphertext = new byte[16];
        private bool disposed;

        /// <inheritdoc />
        public int BlockSize => 16;

        internal AesSingleBlockDecryptor(ReadOnlySpan<byte> key)
        {
            byte[] keyCopy = key.ToArray();
            try
            {
                aes = Aes.Create();
                aes.Key = keyCopy;
                // Use CBC with zero IV and previous-ciphertext XOR compensation so single-block
                // AES decryption is performed without ECB mode.
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.None;
                aes.IV = new byte[16];
                transform = aes.CreateDecryptor();
            }
            finally
            {
                SecureMemoryOperations.SecureClear(keyCopy);
            }
        }

        /// <inheritdoc />
        public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);

            input.Slice(0, 16).CopyTo(inputBuffer);
            transform.TransformBlock(inputBuffer, 0, 16, outputBuffer, 0);

            for (int i = 0; i < 16; i++)
            {
                output[i] = (byte)(outputBuffer[i] ^ prevCiphertext[i]);
            }

            Array.Copy(inputBuffer, 0, prevCiphertext, 0, 16);
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!disposed)
            {
                transform.Dispose();
                aes.Dispose();
                SecureMemoryOperations.SecureClear(inputBuffer);
                SecureMemoryOperations.SecureClear(outputBuffer);
                SecureMemoryOperations.SecureClear(prevCiphertext);
                disposed = true;
            }
        }
    }

    private sealed class TwofishBlockEncryptor(TwofishCore.TwofishKeySchedule schedule) : IPgpBlockEncryptor
    {
        /// <inheritdoc />
        public int BlockSize => TwofishCore.BlockSize;

        /// <inheritdoc />
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) => schedule.EncryptBlock(input, output);

        /// <inheritdoc />
        public void Dispose() => schedule.Dispose();
    }

    private sealed class CamelliaBlockEncryptor(CamelliaCore.CamelliaKeySchedule schedule) : IPgpBlockEncryptor
    {
        /// <inheritdoc />
        public int BlockSize => CamelliaCore.BlockSize;

        /// <inheritdoc />
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) => schedule.EncryptBlock(input, output);

        /// <inheritdoc />
        public void Dispose() => schedule.Dispose();
    }

    private sealed class TripleDesBlockEncryptor(TripleDesCore.TripleDesKeySchedule schedule) : IPgpBlockEncryptor
    {
        /// <inheritdoc />
        public int BlockSize => TripleDesCore.BlockSize;

        /// <inheritdoc />
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) => schedule.EncryptBlock(input, output);

        /// <inheritdoc />
        public void Dispose() => schedule.Dispose();
    }

    private sealed class Cast5BlockEncryptor(Cast5Core.Cast5KeySchedule schedule) : IPgpBlockEncryptor
    {
        /// <inheritdoc />
        public int BlockSize => Cast5Core.BlockSize;

        /// <inheritdoc />
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) => schedule.EncryptBlock(input, output);

        /// <inheritdoc />
        public void Dispose() => schedule.Dispose();
    }

    private sealed class BlowfishBlockEncryptor(BlowfishCore.BlowfishKeySchedule schedule) : IPgpBlockEncryptor
    {
        /// <inheritdoc />
        public int BlockSize => BlowfishCore.BlockSize;

        /// <inheritdoc />
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) => schedule.EncryptBlock(input, output);

        /// <inheritdoc />
        public void Dispose() => schedule.Dispose();
    }

    private sealed class IdeaBlockEncryptor(IdeaCore.IdeaKeySchedule schedule) : IPgpBlockEncryptor
    {
        /// <inheritdoc />
        public int BlockSize => IdeaCore.BlockSize;

        /// <inheritdoc />
        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) => schedule.EncryptBlock(input, output);

        /// <inheritdoc />
        public void Dispose() => schedule.Dispose();
    }
}
