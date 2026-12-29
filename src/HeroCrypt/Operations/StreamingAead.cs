using System.Buffers;
using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.AesGcm;
using HeroCrypt.Primitives.ChaCha20Poly1305;
using HeroCrypt.Primitives.XChaCha20Poly1305;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Authenticated encryption algorithm used by <see cref="StreamingAead"/>.
/// </summary>
public enum StreamingAeadAlgorithm : byte
{
    /// <summary>
    /// AES-256-GCM (32-byte key, 12-byte nonce, 16-byte tag).
    /// </summary>
    Aes256Gcm = 1,

    /// <summary>
    /// ChaCha20-Poly1305 (32-byte key, 12-byte nonce, 16-byte tag).
    /// </summary>
    ChaCha20Poly1305 = 2,

    /// <summary>
    /// XChaCha20-Poly1305 (32-byte key, 24-byte extended nonce, 16-byte tag).
    /// </summary>
    XChaCha20Poly1305 = 3
}

/// <summary>
/// Constant-memory chunked streaming AEAD encryption and decryption for arbitrarily large streams and files.
/// </summary>
/// <remarks>
/// <para>
/// Implements the ONLINE/STREAM authenticated chunked construction with:
/// </para>
/// <list type="bullet">
///   <item><b>Self-describing binary header:</b> 4-byte magic (<c>"HCSA"</c>), 1-byte version (<c>1</c>),
///   1-byte <see cref="StreamingAeadAlgorithm"/> ID, 4-byte little-endian chunk size, and random base nonce (12 or 24 bytes).</item>
///   <item><b>Per-chunk derived nonce:</b> <c>baseNonce XOR chunkIndex</c> (64-bit big-endian counter XORed into the trailing 8 bytes).</item>
///   <item><b>Per-chunk AAD binding:</b> <c>header || chunkIndex (8-byte BE) || isFinal (1 byte: 0x00 or 0x01) || associatedData</c>,
///   cryptographically preventing chunk reordering, dropping, duplication, header tampering, and stream truncation or extension.</item>
///   <item><b>Constant memory:</b> uses pooled <see cref="ArrayPool{T}"/> buffers sized to a single chunk and securely clears them in <c>finally</c> blocks.</item>
/// </list>
/// </remarks>
public static class StreamingAead
{
    /// <summary>
    /// Default plaintext chunk size in bytes (64 KiB).
    /// </summary>
    public const int DefaultChunkSize = 64 * 1024;

    /// <summary>
    /// Minimum allowed plaintext chunk size in bytes (64 bytes).
    /// </summary>
    public const int MinChunkSize = 64;

    /// <summary>
    /// Maximum allowed plaintext chunk size in bytes (16 MiB).
    /// </summary>
    public const int MaxChunkSize = 16 * 1024 * 1024;

    /// <summary>
    /// Required symmetric key size in bytes for all supported streaming AEAD algorithms (32 bytes / 256 bits).
    /// </summary>
    public const int KeySize = 32;

    /// <summary>
    /// Per-chunk authentication tag size in bytes (16 bytes / 128 bits).
    /// </summary>
    public const int TagSize = 16;

    /// <summary>
    /// Binary wire format version (1).
    /// </summary>
    public const byte FormatVersion = 1;

    private const int HeaderPrefixSize = 10; // Magic(4) + Version(1) + AlgId(1) + ChunkSize(4)
    private const int StandardNonceSize = 12;
    private const int ExtendedNonceSize = 24;
    private const int ChunkMetaAadSize = 9; // chunkIndex(8) + isFinal(1)

    private static ReadOnlySpan<byte> MagicBytes => "HCSA"u8;

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into <paramref name="ciphertext"/> in constant memory using chunked AEAD.
    /// </summary>
    /// <param name="plaintext">Readable input stream containing plaintext bytes.</param>
    /// <param name="ciphertext">Writable output stream receiving the binary header and authenticated ciphertext chunks.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="algorithm">The AEAD algorithm to use (default: <see cref="StreamingAeadAlgorithm.ChaCha20Poly1305"/>).</param>
    /// <param name="associatedData">Optional additional authenticated data bound to every chunk.</param>
    /// <param name="chunkSize">Plaintext chunk size in bytes (default: <see cref="DefaultChunkSize"/>).</param>
    public static void EncryptStream(
        Stream plaintext,
        Stream ciphertext,
        ReadOnlySpan<byte> key,
        StreamingAeadAlgorithm algorithm = StreamingAeadAlgorithm.ChaCha20Poly1305,
        ReadOnlySpan<byte> associatedData = default,
        int chunkSize = DefaultChunkSize)
    {
        ValidateStreams(plaintext, ciphertext);
        ValidateKeyAndAlgorithm(key, algorithm);
        ValidateChunkSize(chunkSize);
        ValidateAlgorithmPolicy(algorithm);

        var nonceSize = GetNonceSize(algorithm);
        var headerSize = HeaderPrefixSize + nonceSize;
        var header = new byte[headerSize];
        BuildHeader(header, algorithm, chunkSize, nonceSize);

        var plainBuffer = ArrayPool<byte>.Shared.Rent(chunkSize + 1);
        var cipherBuffer = ArrayPool<byte>.Shared.Rent(chunkSize + TagSize);
        var aadLength = headerSize + ChunkMetaAadSize + associatedData.Length;
        var aadBuffer = ArrayPool<byte>.Shared.Rent(aadLength);
        Span<byte> chunkNonce = stackalloc byte[ExtendedNonceSize];

        try
        {
            WriteExact(ciphertext, header, 0, headerSize);

            // Prepare reusable chunk AAD buffer: header || chunkIndex(8) || isFinal(1) || associatedData
            header.AsSpan(0, headerSize).CopyTo(aadBuffer.AsSpan(0, headerSize));
            if (!associatedData.IsEmpty)
            {
                associatedData.CopyTo(aadBuffer.AsSpan(headerSize + ChunkMetaAadSize, associatedData.Length));
            }

            var baseNonce = header.AsSpan(HeaderPrefixSize, nonceSize);
            var activeNonce = chunkNonce.Slice(0, nonceSize);
            var aadSpan = aadBuffer.AsSpan(0, aadLength);

            ulong chunkIndex = 0;
            var pending = 0;

            while (true)
            {
                pending += ReadUpTo(plaintext, plainBuffer, pending, (chunkSize + 1) - pending);
                var isFinal = pending <= chunkSize;
                var bytesToEncrypt = isFinal ? pending : chunkSize;

                DeriveChunkNonce(baseNonce, chunkIndex, activeNonce);
                WriteChunkAadMetadata(aadSpan, headerSize, chunkIndex, isFinal);

                EncryptChunk(
                    algorithm,
                    cipherBuffer.AsSpan(0, bytesToEncrypt),
                    cipherBuffer.AsSpan(bytesToEncrypt, TagSize),
                    plainBuffer.AsSpan(0, bytesToEncrypt),
                    key,
                    activeNonce,
                    aadSpan);

                WriteExact(ciphertext, cipherBuffer, 0, bytesToEncrypt + TagSize);

                if (isFinal)
                {
                    break;
                }

                if (chunkIndex == ulong.MaxValue)
                {
                    throw new CryptographicException("Streaming AEAD maximum chunk count exceeded.");
                }

                // Shift the 1-byte lookahead to the start of the next chunk.
                plainBuffer[0] = plainBuffer[chunkSize];
                pending = 1;
                chunkIndex++;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(chunkNonce);
            SecureMemoryOperations.SecureClear(header);
            SecureMemoryOperations.SecureClear(plainBuffer.AsSpan(0, chunkSize + 1));
            SecureMemoryOperations.SecureClear(cipherBuffer.AsSpan(0, chunkSize + TagSize));
            SecureMemoryOperations.SecureClear(aadBuffer.AsSpan(0, aadLength));
            ArrayPool<byte>.Shared.Return(plainBuffer);
            ArrayPool<byte>.Shared.Return(cipherBuffer);
            ArrayPool<byte>.Shared.Return(aadBuffer);
        }
    }

    /// <summary>
    /// Decrypts and authenticates <paramref name="ciphertext"/> into <paramref name="plaintext"/> in constant memory.
    /// </summary>
    /// <param name="ciphertext">Readable input stream containing a <see cref="StreamingAead"/> header and encrypted chunks.</param>
    /// <param name="plaintext">Writable output stream receiving verified plaintext bytes.</param>
    /// <param name="key">The 32-byte encryption key used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data used during encryption.</param>
    /// <exception cref="CryptographicException">Thrown when the header is invalid, authentication fails, or the stream is truncated or modified.</exception>
    public static void DecryptStream(
        Stream ciphertext,
        Stream plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateStreams(ciphertext, plaintext);
        ValidateKeyLength(key);

        var headerPrefix = new byte[HeaderPrefixSize];
        var prefixRead = ReadUpTo(ciphertext, headerPrefix, 0, HeaderPrefixSize);
        if (prefixRead < HeaderPrefixSize)
        {
            throw new CryptographicException("Truncated streaming AEAD header.");
        }

        ParseHeaderPrefix(headerPrefix, out var algorithm, out var chunkSize);
        ValidateAlgorithmPolicy(algorithm);

        var nonceSize = GetNonceSize(algorithm);
        var headerSize = HeaderPrefixSize + nonceSize;
        var header = new byte[headerSize];
        headerPrefix.CopyTo(header, 0);

        var nonceRead = ReadUpTo(ciphertext, header, HeaderPrefixSize, nonceSize);
        if (nonceRead < nonceSize)
        {
            SecureMemoryOperations.SecureClear(header);
            throw new CryptographicException("Truncated streaming AEAD header nonce.");
        }

        var cipherChunkCapacity = chunkSize + TagSize;
        var cipherBuffer = ArrayPool<byte>.Shared.Rent(cipherChunkCapacity + 1);
        var plainBuffer = ArrayPool<byte>.Shared.Rent(chunkSize);
        var aadLength = headerSize + ChunkMetaAadSize + associatedData.Length;
        var aadBuffer = ArrayPool<byte>.Shared.Rent(aadLength);
        Span<byte> chunkNonce = stackalloc byte[ExtendedNonceSize];

        try
        {
            header.AsSpan(0, headerSize).CopyTo(aadBuffer.AsSpan(0, headerSize));
            if (!associatedData.IsEmpty)
            {
                associatedData.CopyTo(aadBuffer.AsSpan(headerSize + ChunkMetaAadSize, associatedData.Length));
            }

            var baseNonce = header.AsSpan(HeaderPrefixSize, nonceSize);
            var activeNonce = chunkNonce.Slice(0, nonceSize);
            var aadSpan = aadBuffer.AsSpan(0, aadLength);

            ulong chunkIndex = 0;
            var pending = 0;

            while (true)
            {
                pending += ReadUpTo(ciphertext, cipherBuffer, pending, (cipherChunkCapacity + 1) - pending);
                var isFinal = pending <= cipherChunkCapacity;
                var frameLength = isFinal ? pending : cipherChunkCapacity;

                if (frameLength < TagSize)
                {
                    throw new CryptographicException("Truncated streaming AEAD ciphertext chunk.");
                }

                var ptLength = frameLength - TagSize;
                DeriveChunkNonce(baseNonce, chunkIndex, activeNonce);
                WriteChunkAadMetadata(aadSpan, headerSize, chunkIndex, isFinal);

                var ok = DecryptChunk(
                    algorithm,
                    plainBuffer.AsSpan(0, ptLength),
                    cipherBuffer.AsSpan(0, ptLength),
                    cipherBuffer.AsSpan(ptLength, TagSize),
                    key,
                    activeNonce,
                    aadSpan);

                if (!ok)
                {
                    throw new CryptographicException($"Streaming AEAD authentication failed at chunk {chunkIndex}.");
                }

                if (ptLength > 0)
                {
                    WriteExact(plaintext, plainBuffer, 0, ptLength);
                }

                if (isFinal)
                {
                    break;
                }

                if (chunkIndex == ulong.MaxValue)
                {
                    throw new CryptographicException("Streaming AEAD maximum chunk count exceeded.");
                }

                cipherBuffer[0] = cipherBuffer[cipherChunkCapacity];
                pending = 1;
                chunkIndex++;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(chunkNonce);
            SecureMemoryOperations.SecureClear(header);
            SecureMemoryOperations.SecureClear(cipherBuffer.AsSpan(0, cipherChunkCapacity + 1));
            SecureMemoryOperations.SecureClear(plainBuffer.AsSpan(0, chunkSize));
            SecureMemoryOperations.SecureClear(aadBuffer.AsSpan(0, aadLength));
            ArrayPool<byte>.Shared.Return(cipherBuffer);
            ArrayPool<byte>.Shared.Return(plainBuffer);
            ArrayPool<byte>.Shared.Return(aadBuffer);
        }
    }

    /// <summary>
    /// Asynchronously encrypts <paramref name="plaintext"/> into <paramref name="ciphertext"/> in constant memory using chunked AEAD.
    /// </summary>
    /// <param name="plaintext">Readable input stream containing plaintext bytes.</param>
    /// <param name="ciphertext">Writable output stream receiving the binary header and authenticated ciphertext chunks.</param>
    /// <param name="key">The 32-byte encryption key.</param>
    /// <param name="algorithm">The AEAD algorithm to use (default: <see cref="StreamingAeadAlgorithm.ChaCha20Poly1305"/>).</param>
    /// <param name="associatedData">Optional additional authenticated data bound to every chunk.</param>
    /// <param name="chunkSize">Plaintext chunk size in bytes (default: <see cref="DefaultChunkSize"/>).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task representing the asynchronous encryption operation.</returns>
    public static async Task EncryptStreamAsync(
        Stream plaintext,
        Stream ciphertext,
        ReadOnlyMemory<byte> key,
        StreamingAeadAlgorithm algorithm = StreamingAeadAlgorithm.ChaCha20Poly1305,
        ReadOnlyMemory<byte> associatedData = default,
        int chunkSize = DefaultChunkSize,
        CancellationToken cancellationToken = default)
    {
        ValidateStreams(plaintext, ciphertext);
        ValidateKeyAndAlgorithm(key.Span, algorithm);
        ValidateChunkSize(chunkSize);
        ValidateAlgorithmPolicy(algorithm);

        var nonceSize = GetNonceSize(algorithm);
        var headerSize = HeaderPrefixSize + nonceSize;
        var header = new byte[headerSize];
        BuildHeader(header, algorithm, chunkSize, nonceSize);

        var plainBuffer = ArrayPool<byte>.Shared.Rent(chunkSize + 1);
        var cipherBuffer = ArrayPool<byte>.Shared.Rent(chunkSize + TagSize);
        var aadLength = headerSize + ChunkMetaAadSize + associatedData.Length;
        var aadBuffer = ArrayPool<byte>.Shared.Rent(aadLength);
        var chunkNonceBuffer = new byte[nonceSize];

        try
        {
            await WriteExactAsync(ciphertext, header, 0, headerSize, cancellationToken);

            header.AsSpan(0, headerSize).CopyTo(aadBuffer.AsSpan(0, headerSize));
            if (!associatedData.IsEmpty)
            {
                associatedData.Span.CopyTo(aadBuffer.AsSpan(headerSize + ChunkMetaAadSize, associatedData.Length));
            }

            ulong chunkIndex = 0;
            var pending = 0;

            while (true)
            {
                pending += await ReadUpToAsync(
                    plaintext,
                    plainBuffer,
                    pending,
                    (chunkSize + 1) - pending,
                    cancellationToken);

                var isFinal = pending <= chunkSize;
                var bytesToEncrypt = isFinal ? pending : chunkSize;

                EncryptChunkAsyncStep(
                    algorithm,
                    header,
                    headerSize,
                    nonceSize,
                    chunkNonceBuffer,
                    aadBuffer,
                    aadLength,
                    plainBuffer,
                    cipherBuffer,
                    bytesToEncrypt,
                    key.Span,
                    chunkIndex,
                    isFinal);

                await WriteExactAsync(ciphertext, cipherBuffer, 0, bytesToEncrypt + TagSize, cancellationToken);

                if (isFinal)
                {
                    break;
                }

                if (chunkIndex == ulong.MaxValue)
                {
                    throw new CryptographicException("Streaming AEAD maximum chunk count exceeded.");
                }

                plainBuffer[0] = plainBuffer[chunkSize];
                pending = 1;
                chunkIndex++;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(chunkNonceBuffer);
            SecureMemoryOperations.SecureClear(header);
            SecureMemoryOperations.SecureClear(plainBuffer.AsSpan(0, chunkSize + 1));
            SecureMemoryOperations.SecureClear(cipherBuffer.AsSpan(0, chunkSize + TagSize));
            SecureMemoryOperations.SecureClear(aadBuffer.AsSpan(0, aadLength));
            ArrayPool<byte>.Shared.Return(plainBuffer);
            ArrayPool<byte>.Shared.Return(cipherBuffer);
            ArrayPool<byte>.Shared.Return(aadBuffer);
        }
    }

    /// <summary>
    /// Asynchronously decrypts and authenticates <paramref name="ciphertext"/> into <paramref name="plaintext"/> in constant memory.
    /// </summary>
    /// <param name="ciphertext">Readable input stream containing a <see cref="StreamingAead"/> header and encrypted chunks.</param>
    /// <param name="plaintext">Writable output stream receiving verified plaintext bytes.</param>
    /// <param name="key">The 32-byte encryption key used during encryption.</param>
    /// <param name="associatedData">Optional additional authenticated data used during encryption.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task representing the asynchronous decryption operation.</returns>
    /// <exception cref="CryptographicException">Thrown when the header is invalid, authentication fails, or the stream is truncated or modified.</exception>
    public static async Task DecryptStreamAsync(
        Stream ciphertext,
        Stream plaintext,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> associatedData = default,
        CancellationToken cancellationToken = default)
    {
        ValidateStreams(ciphertext, plaintext);
        ValidateKeyLength(key.Span);

        var headerPrefix = new byte[HeaderPrefixSize];
        var prefixRead = await ReadUpToAsync(ciphertext, headerPrefix, 0, HeaderPrefixSize, cancellationToken);
        if (prefixRead < HeaderPrefixSize)
        {
            throw new CryptographicException("Truncated streaming AEAD header.");
        }

        ParseHeaderPrefix(headerPrefix, out var algorithm, out var chunkSize);
        ValidateAlgorithmPolicy(algorithm);

        var nonceSize = GetNonceSize(algorithm);
        var headerSize = HeaderPrefixSize + nonceSize;
        var header = new byte[headerSize];
        headerPrefix.CopyTo(header, 0);

        var nonceRead = await ReadUpToAsync(ciphertext, header, HeaderPrefixSize, nonceSize, cancellationToken);
        if (nonceRead < nonceSize)
        {
            SecureMemoryOperations.SecureClear(header);
            throw new CryptographicException("Truncated streaming AEAD header nonce.");
        }

        var cipherChunkCapacity = chunkSize + TagSize;
        var cipherBuffer = ArrayPool<byte>.Shared.Rent(cipherChunkCapacity + 1);
        var plainBuffer = ArrayPool<byte>.Shared.Rent(chunkSize);
        var aadLength = headerSize + ChunkMetaAadSize + associatedData.Length;
        var aadBuffer = ArrayPool<byte>.Shared.Rent(aadLength);
        var chunkNonceBuffer = new byte[nonceSize];

        try
        {
            header.AsSpan(0, headerSize).CopyTo(aadBuffer.AsSpan(0, headerSize));
            if (!associatedData.IsEmpty)
            {
                associatedData.Span.CopyTo(aadBuffer.AsSpan(headerSize + ChunkMetaAadSize, associatedData.Length));
            }

            ulong chunkIndex = 0;
            var pending = 0;

            while (true)
            {
                pending += await ReadUpToAsync(
                    ciphertext,
                    cipherBuffer,
                    pending,
                    (cipherChunkCapacity + 1) - pending,
                    cancellationToken);

                var isFinal = pending <= cipherChunkCapacity;
                var frameLength = isFinal ? pending : cipherChunkCapacity;

                if (frameLength < TagSize)
                {
                    throw new CryptographicException("Truncated streaming AEAD ciphertext chunk.");
                }

                var ptLength = frameLength - TagSize;
                var ok = DecryptChunkAsyncStep(
                    algorithm,
                    header,
                    headerSize,
                    nonceSize,
                    chunkNonceBuffer,
                    aadBuffer,
                    aadLength,
                    plainBuffer,
                    cipherBuffer,
                    ptLength,
                    key.Span,
                    chunkIndex,
                    isFinal);

                if (!ok)
                {
                    throw new CryptographicException($"Streaming AEAD authentication failed at chunk {chunkIndex}.");
                }

                if (ptLength > 0)
                {
                    await WriteExactAsync(plaintext, plainBuffer, 0, ptLength, cancellationToken);
                }

                if (isFinal)
                {
                    break;
                }

                if (chunkIndex == ulong.MaxValue)
                {
                    throw new CryptographicException("Streaming AEAD maximum chunk count exceeded.");
                }

                cipherBuffer[0] = cipherBuffer[cipherChunkCapacity];
                pending = 1;
                chunkIndex++;
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(chunkNonceBuffer);
            SecureMemoryOperations.SecureClear(header);
            SecureMemoryOperations.SecureClear(cipherBuffer.AsSpan(0, cipherChunkCapacity + 1));
            SecureMemoryOperations.SecureClear(plainBuffer.AsSpan(0, chunkSize));
            SecureMemoryOperations.SecureClear(aadBuffer.AsSpan(0, aadLength));
            ArrayPool<byte>.Shared.Return(cipherBuffer);
            ArrayPool<byte>.Shared.Return(plainBuffer);
            ArrayPool<byte>.Shared.Return(aadBuffer);
        }
    }

    private static void EncryptChunkAsyncStep(
        StreamingAeadAlgorithm algorithm,
        byte[] header,
        int headerSize,
        int nonceSize,
        byte[] chunkNonceBuffer,
        byte[] aadBuffer,
        int aadLength,
        byte[] plainBuffer,
        byte[] cipherBuffer,
        int bytesToEncrypt,
        ReadOnlySpan<byte> key,
        ulong chunkIndex,
        bool isFinal)
    {
        var baseNonce = header.AsSpan(HeaderPrefixSize, nonceSize);
        var activeNonce = chunkNonceBuffer.AsSpan(0, nonceSize);
        var aadSpan = aadBuffer.AsSpan(0, aadLength);

        DeriveChunkNonce(baseNonce, chunkIndex, activeNonce);
        WriteChunkAadMetadata(aadSpan, headerSize, chunkIndex, isFinal);

        EncryptChunk(
            algorithm,
            cipherBuffer.AsSpan(0, bytesToEncrypt),
            cipherBuffer.AsSpan(bytesToEncrypt, TagSize),
            plainBuffer.AsSpan(0, bytesToEncrypt),
            key,
            activeNonce,
            aadSpan);
    }

    private static bool DecryptChunkAsyncStep(
        StreamingAeadAlgorithm algorithm,
        byte[] header,
        int headerSize,
        int nonceSize,
        byte[] chunkNonceBuffer,
        byte[] aadBuffer,
        int aadLength,
        byte[] plainBuffer,
        byte[] cipherBuffer,
        int ptLength,
        ReadOnlySpan<byte> key,
        ulong chunkIndex,
        bool isFinal)
    {
        var baseNonce = header.AsSpan(HeaderPrefixSize, nonceSize);
        var activeNonce = chunkNonceBuffer.AsSpan(0, nonceSize);
        var aadSpan = aadBuffer.AsSpan(0, aadLength);

        DeriveChunkNonce(baseNonce, chunkIndex, activeNonce);
        WriteChunkAadMetadata(aadSpan, headerSize, chunkIndex, isFinal);

        return DecryptChunk(
            algorithm,
            plainBuffer.AsSpan(0, ptLength),
            cipherBuffer.AsSpan(0, ptLength),
            cipherBuffer.AsSpan(ptLength, TagSize),
            key,
            activeNonce,
            aadSpan);
    }

    private static void ValidateStreams(Stream input, Stream output)
    {
        ArgumentHelper.ThrowIfNull(input);
        ArgumentHelper.ThrowIfNull(output);

        if (!input.CanRead)
        {
            throw new ArgumentException("Input stream must be readable.", nameof(input));
        }

        if (!output.CanWrite)
        {
            throw new ArgumentException("Output stream must be writable.", nameof(output));
        }
    }

    private static void ValidateKeyLength(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"Key must be {KeySize} bytes, but was {key.Length} bytes.", nameof(key));
        }
    }

    private static void ValidateKeyAndAlgorithm(ReadOnlySpan<byte> key, StreamingAeadAlgorithm algorithm)
    {
        ValidateKeyLength(key);
        if (algorithm is not (StreamingAeadAlgorithm.Aes256Gcm or StreamingAeadAlgorithm.ChaCha20Poly1305 or StreamingAeadAlgorithm.XChaCha20Poly1305))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported streaming AEAD algorithm.");
        }
    }

    private static void ValidateChunkSize(int chunkSize)
    {
        if (chunkSize is < MinChunkSize or > MaxChunkSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(chunkSize),
                chunkSize,
                $"Chunk size must be between {MinChunkSize} and {MaxChunkSize} bytes.");
        }
    }

    private static void ValidateAlgorithmPolicy(StreamingAeadAlgorithm algorithm)
    {
        var policy = SecurityPolicy.CurrentPolicy;
        switch (algorithm)
        {
            case StreamingAeadAlgorithm.Aes256Gcm:
                policy.ValidateSymmetric("AES-GCM");
                policy.ValidateKeySize("AES-GCM", KeySize * 8);
                break;
            case StreamingAeadAlgorithm.ChaCha20Poly1305:
                policy.ValidateSymmetric("CHACHA20-POLY1305");
                break;
            case StreamingAeadAlgorithm.XChaCha20Poly1305:
                policy.ValidateSymmetric("XCHACHA20-POLY1305");
                break;
            default:
                throw new CryptographicException($"Unsupported streaming AEAD algorithm ID: {(byte)algorithm}.");
        }
    }

    private static int GetNonceSize(StreamingAeadAlgorithm algorithm) => algorithm switch
    {
        StreamingAeadAlgorithm.Aes256Gcm => StandardNonceSize,
        StreamingAeadAlgorithm.ChaCha20Poly1305 => StandardNonceSize,
        StreamingAeadAlgorithm.XChaCha20Poly1305 => ExtendedNonceSize,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported streaming AEAD algorithm.")
    };

    private static void BuildHeader(byte[] header, StreamingAeadAlgorithm algorithm, int chunkSize, int nonceSize)
    {
        MagicBytes.CopyTo(header.AsSpan(0, 4));
        header[4] = FormatVersion;
        header[5] = (byte)algorithm;
        BinaryHelpers.WriteUInt32LittleEndian(header.AsSpan(6, 4), (uint)chunkSize);
        SecureRandomNumberGenerator.Fill(header.AsSpan(HeaderPrefixSize, nonceSize));
    }

    private static void ParseHeaderPrefix(
        ReadOnlySpan<byte> prefix,
        out StreamingAeadAlgorithm algorithm,
        out int chunkSize)
    {
        if (!prefix.Slice(0, 4).SequenceEqual(MagicBytes))
        {
            throw new CryptographicException("Invalid streaming AEAD header magic.");
        }

        if (prefix[4] != FormatVersion)
        {
            throw new CryptographicException($"Unsupported streaming AEAD format version: {prefix[4]}.");
        }

        var algId = (StreamingAeadAlgorithm)prefix[5];
        if (algId is not (StreamingAeadAlgorithm.Aes256Gcm or StreamingAeadAlgorithm.ChaCha20Poly1305 or StreamingAeadAlgorithm.XChaCha20Poly1305))
        {
            throw new CryptographicException($"Unsupported streaming AEAD algorithm ID: {prefix[5]}.");
        }

        var rawChunkSize = BinaryHelpers.ReadUInt32LittleEndian(prefix.Slice(6, 4));
        if (rawChunkSize < MinChunkSize || rawChunkSize > MaxChunkSize)
        {
            throw new CryptographicException($"Invalid streaming AEAD chunk size: {rawChunkSize}.");
        }

        algorithm = algId;
        chunkSize = (int)rawChunkSize;
    }

    private static void DeriveChunkNonce(ReadOnlySpan<byte> baseNonce, ulong chunkIndex, Span<byte> destination)
    {
        baseNonce.CopyTo(destination);
        var offset = destination.Length - 8;
        destination[offset + 0] ^= (byte)(chunkIndex >> 56);
        destination[offset + 1] ^= (byte)(chunkIndex >> 48);
        destination[offset + 2] ^= (byte)(chunkIndex >> 40);
        destination[offset + 3] ^= (byte)(chunkIndex >> 32);
        destination[offset + 4] ^= (byte)(chunkIndex >> 24);
        destination[offset + 5] ^= (byte)(chunkIndex >> 16);
        destination[offset + 6] ^= (byte)(chunkIndex >> 8);
        destination[offset + 7] ^= (byte)chunkIndex;
    }

    private static void WriteChunkAadMetadata(Span<byte> aad, int offset, ulong chunkIndex, bool isFinal)
    {
        aad[offset + 0] = (byte)(chunkIndex >> 56);
        aad[offset + 1] = (byte)(chunkIndex >> 48);
        aad[offset + 2] = (byte)(chunkIndex >> 40);
        aad[offset + 3] = (byte)(chunkIndex >> 32);
        aad[offset + 4] = (byte)(chunkIndex >> 24);
        aad[offset + 5] = (byte)(chunkIndex >> 16);
        aad[offset + 6] = (byte)(chunkIndex >> 8);
        aad[offset + 7] = (byte)chunkIndex;
        aad[offset + 8] = isFinal ? (byte)0x01 : (byte)0x00;
    }

    private static void EncryptChunk(
        StreamingAeadAlgorithm algorithm,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad)
    {
        var ok = algorithm switch
        {
            StreamingAeadAlgorithm.Aes256Gcm => AesGcmCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, aad),
            StreamingAeadAlgorithm.ChaCha20Poly1305 => ChaCha20Poly1305Core.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, aad),
            StreamingAeadAlgorithm.XChaCha20Poly1305 => XChaCha20Poly1305Core.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, aad),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Unsupported streaming AEAD algorithm.")
        };

        if (!ok)
        {
            throw new CryptographicException("Streaming AEAD chunk encryption failed.");
        }
    }

    private static bool DecryptChunk(
        StreamingAeadAlgorithm algorithm,
        Span<byte> plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad) => algorithm switch
        {
            StreamingAeadAlgorithm.Aes256Gcm => AesGcmCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, aad),
            StreamingAeadAlgorithm.ChaCha20Poly1305 => ChaCha20Poly1305Core.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, aad),
            StreamingAeadAlgorithm.XChaCha20Poly1305 => XChaCha20Poly1305Core.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, aad),
            _ => false
        };

    private static int ReadUpTo(Stream stream, byte[] buffer, int offset, int count)
    {
        var total = 0;
        while (total < count)
        {
            var read = stream.Read(buffer, offset + total, count - total);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static void WriteExact(Stream stream, byte[] buffer, int offset, int count)
    {
        stream.Write(buffer, offset, count);
    }

    private static async Task<int> ReadUpToAsync(
        Stream stream,
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        var total = 0;
        while (total < count)
        {
#if NETSTANDARD2_0
            var read = await stream.ReadAsync(buffer, offset + total, count - total, cancellationToken);
#else
            var read = await stream.ReadAsync(buffer.AsMemory(offset + total, count - total), cancellationToken);
#endif
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static async Task WriteExactAsync(
        Stream stream,
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
#if NETSTANDARD2_0
        await stream.WriteAsync(buffer, offset, count, cancellationToken);
#else
        await stream.WriteAsync(buffer.AsMemory(offset, count), cancellationToken);
#endif
    }
}
