using System.Runtime.CompilerServices;
using HeroCrypt.Operations;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into <paramref name="ciphertext"/> in constant memory using chunked streaming AEAD.
    /// </summary>
    /// <param name="plaintext">Readable input stream containing plaintext bytes.</param>
    /// <param name="ciphertext">Writable output stream receiving the header and authenticated ciphertext chunks.</param>
    /// <param name="key">The 32-byte symmetric encryption key.</param>
    /// <param name="algorithm">The streaming AEAD algorithm (default: <see cref="StreamingAeadAlgorithm.ChaCha20Poly1305"/>).</param>
    /// <param name="associatedData">Optional additional authenticated data bound to every chunk.</param>
    /// <param name="chunkSize">Plaintext chunk size in bytes (default: <see cref="StreamingAead.DefaultChunkSize"/>).</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void EncryptStream(
        Stream plaintext,
        Stream ciphertext,
        ReadOnlySpan<byte> key,
        StreamingAeadAlgorithm algorithm = StreamingAeadAlgorithm.ChaCha20Poly1305,
        ReadOnlySpan<byte> associatedData = default,
        int chunkSize = StreamingAead.DefaultChunkSize)
        => StreamingAead.EncryptStream(plaintext, ciphertext, key, algorithm, associatedData, chunkSize);

    /// <summary>
    /// Decrypts and authenticates <paramref name="ciphertext"/> into <paramref name="plaintext"/> in constant memory using chunked streaming AEAD.
    /// </summary>
    /// <param name="ciphertext">Readable input stream containing the streaming AEAD header and ciphertext chunks.</param>
    /// <param name="plaintext">Writable output stream receiving verified plaintext bytes.</param>
    /// <param name="key">The 32-byte symmetric encryption key used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data used during encryption.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void DecryptStream(
        Stream ciphertext,
        Stream plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData = default)
        => StreamingAead.DecryptStream(ciphertext, plaintext, key, associatedData);

    /// <summary>
    /// Asynchronously encrypts <paramref name="plaintext"/> into <paramref name="ciphertext"/> in constant memory using chunked streaming AEAD.
    /// </summary>
    /// <param name="plaintext">Readable input stream containing plaintext bytes.</param>
    /// <param name="ciphertext">Writable output stream receiving the header and authenticated ciphertext chunks.</param>
    /// <param name="key">The 32-byte symmetric encryption key.</param>
    /// <param name="algorithm">The streaming AEAD algorithm (default: <see cref="StreamingAeadAlgorithm.ChaCha20Poly1305"/>).</param>
    /// <param name="associatedData">Optional additional authenticated data bound to every chunk.</param>
    /// <param name="chunkSize">Plaintext chunk size in bytes (default: <see cref="StreamingAead.DefaultChunkSize"/>).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task representing the asynchronous encryption operation.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Task EncryptStreamAsync(
        Stream plaintext,
        Stream ciphertext,
        ReadOnlyMemory<byte> key,
        StreamingAeadAlgorithm algorithm = StreamingAeadAlgorithm.ChaCha20Poly1305,
        ReadOnlyMemory<byte> associatedData = default,
        int chunkSize = StreamingAead.DefaultChunkSize,
        CancellationToken cancellationToken = default)
        => StreamingAead.EncryptStreamAsync(plaintext, ciphertext, key, algorithm, associatedData, chunkSize, cancellationToken);

    /// <summary>
    /// Asynchronously decrypts and authenticates <paramref name="ciphertext"/> into <paramref name="plaintext"/> in constant memory using chunked streaming AEAD.
    /// </summary>
    /// <param name="ciphertext">Readable input stream containing the streaming AEAD header and ciphertext chunks.</param>
    /// <param name="plaintext">Writable output stream receiving verified plaintext bytes.</param>
    /// <param name="key">The 32-byte symmetric encryption key used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data used during encryption.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task representing the asynchronous decryption operation.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Task DecryptStreamAsync(
        Stream ciphertext,
        Stream plaintext,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default)
        => StreamingAead.DecryptStreamAsync(ciphertext, plaintext, key, associatedData, cancellationToken);
}
