using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Common;

/// <summary>
/// Provides single-block symmetric cipher helpers built on stateful zero-IV CBC mode with no padding.
/// </summary>
internal static class SingleBlockCipher
{
    /// <summary>
    /// AES block size in bytes (16 bytes).
    /// </summary>
    public const int AesBlockSize = AesConstants.BlockSize;

    /// <summary>
    /// TripleDES block size in bytes (8 bytes).
    /// </summary>
    public const int TripleDesBlockSize = 8;

    /// <summary>
    /// Required scratch buffer length in bytes for 16-byte single-block CBC operations.
    /// </summary>
    public const int AesScratchSize = AesBlockSize * 2;

    /// <summary>
    /// Required scratch buffer length in bytes for 8-byte single-block CBC operations.
    /// </summary>
    public const int TripleDesScratchSize = TripleDesBlockSize * 2;

    /// <summary>
    /// Shared immutable 16-byte zero IV for single-block AES CBC emulation.
    /// </summary>
    public static readonly byte[] ZeroIv16 = new byte[AesBlockSize];

    /// <summary>
    /// Shared immutable 8-byte zero IV for single-block TripleDES CBC emulation.
    /// </summary>
    public static readonly byte[] ZeroIv8 = new byte[TripleDesBlockSize];

    /// <summary>
    /// Creates an <see cref="Aes"/> instance configured for single-block CBC emulation with no padding.
    /// </summary>
    /// <returns>An <see cref="Aes"/> instance configured with <see cref="CipherMode.CBC"/> and <see cref="PaddingMode.None"/>.</returns>
    public static Aes CreateSingleBlockAes()
    {
        var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        return aes;
    }

    /// <summary>
    /// Creates a <see cref="TripleDES"/> instance configured for single-block CBC emulation with no padding.
    /// </summary>
    /// <remarks>
    /// TripleDES is retained solely for legacy OpenPGP secret-key interoperability (RFC 4880 algorithm 2).
    /// </remarks>
    /// <returns>A <see cref="TripleDES"/> instance configured with <see cref="CipherMode.CBC"/> and <see cref="PaddingMode.None"/>.</returns>
#pragma warning disable CA5350 // TripleDES is weak but needed for legacy OpenPGP support (RFC 4880)
    public static TripleDES CreateSingleBlockTripleDes()
    {
        var des3 = TripleDES.Create();
        des3.Mode = CipherMode.CBC;
        des3.Padding = PaddingMode.None;
        return des3;
    }
#pragma warning restore CA5350

    /// <summary>
    /// Encrypts a single 16-byte block using a stateful zero-IV CBC encryptor by XORing out the prior
    /// ciphertext block stored in <c>blockScratch[16..32]</c>.
    /// </summary>
    /// <param name="encryptor">A stateful CBC encryptor created with <see cref="ZeroIv16"/>.</param>
    /// <param name="input">The 16-byte input block.</param>
    /// <param name="output">The 16-byte output buffer (may alias <paramref name="input"/>).</param>
    /// <param name="blockScratch">A 32-byte scratch buffer whose upper 16 bytes track the prior ciphertext block (initially all zeros).</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void EncryptSingleBlock16(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        byte[] blockScratch)
    {
        for (var i = 0; i < AesBlockSize; i++)
        {
            blockScratch[i] = (byte)(input[i] ^ blockScratch[AesBlockSize + i]);
        }

        encryptor.TransformBlock(blockScratch, 0, AesBlockSize, blockScratch, AesBlockSize);
        blockScratch.AsSpan(AesBlockSize, AesBlockSize).CopyTo(output);
    }

    /// <summary>
    /// Decrypts a single 16-byte block using a stateful zero-IV CBC decryptor by XORing out the prior
    /// ciphertext block stored in <c>blockScratch[16..32]</c>.
    /// </summary>
    /// <param name="decryptor">A stateful CBC decryptor created with <see cref="ZeroIv16"/>.</param>
    /// <param name="input">The 16-byte input block.</param>
    /// <param name="output">The 16-byte output buffer (may alias <paramref name="input"/>).</param>
    /// <param name="blockScratch">A 32-byte scratch buffer whose upper 16 bytes track the prior ciphertext block (initially all zeros).</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void DecryptSingleBlock16(
        ICryptoTransform decryptor,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        byte[] blockScratch)
    {
        Span<byte> priorCiphertext = stackalloc byte[AesBlockSize];
        try
        {
            blockScratch.AsSpan(AesBlockSize, AesBlockSize).CopyTo(priorCiphertext);
            input.CopyTo(blockScratch.AsSpan(AesBlockSize, AesBlockSize));
            decryptor.TransformBlock(blockScratch, AesBlockSize, AesBlockSize, blockScratch, 0);

            for (var i = 0; i < AesBlockSize; i++)
            {
                output[i] = (byte)(blockScratch[i] ^ priorCiphertext[i]);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(priorCiphertext);
        }
    }

    /// <summary>
    /// Encrypts a single 8-byte block using a stateful zero-IV CBC encryptor by XORing out the prior
    /// ciphertext block stored in <c>blockScratch[8..16]</c>.
    /// </summary>
    /// <param name="encryptor">A stateful CBC encryptor created with <see cref="ZeroIv8"/>.</param>
    /// <param name="input">The 8-byte input block.</param>
    /// <param name="output">The 8-byte output buffer (may alias <paramref name="input"/>).</param>
    /// <param name="blockScratch">A 16-byte scratch buffer whose upper 8 bytes track the prior ciphertext block (initially all zeros).</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void EncryptSingleBlock8(
        ICryptoTransform encryptor,
        ReadOnlySpan<byte> input,
        Span<byte> output,
        byte[] blockScratch)
    {
        for (var i = 0; i < TripleDesBlockSize; i++)
        {
            blockScratch[i] = (byte)(input[i] ^ blockScratch[TripleDesBlockSize + i]);
        }

        encryptor.TransformBlock(blockScratch, 0, TripleDesBlockSize, blockScratch, TripleDesBlockSize);
        blockScratch.AsSpan(TripleDesBlockSize, TripleDesBlockSize).CopyTo(output);
    }
}
