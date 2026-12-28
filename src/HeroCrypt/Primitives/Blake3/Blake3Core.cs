using System.Buffers;
using System.Runtime.CompilerServices;
using System.Text;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Blake3;

/// <summary>
/// Pure-managed BLAKE3 cryptographic hash function implementation.
/// Supports standard hash mode, 32-byte keyed MAC mode, context-based key derivation mode,
/// arbitrary-length extendable output (XOF), and streaming incremental hashing.
/// </summary>
internal static class Blake3Core
{
    /// <summary>Default output digest length in bytes (32 bytes / 256 bits).</summary>
    public const int DefaultDigestSize = 32;

    /// <summary>Required key length in bytes for keyed mode (32 bytes / 256 bits).</summary>
    public const int KeySize = 32;

    /// <summary>Compression block size in bytes (64 bytes).</summary>
    public const int BlockSize = 64;

    /// <summary>Merkle tree leaf chunk size in bytes (1024 bytes).</summary>
    public const int ChunkSize = 1024;

    private const int MaxCvStackDepth = 54;

    private const uint FlagChunkStart = 1u << 0;
    private const uint FlagChunkEnd = 1u << 1;
    private const uint FlagParent = 1u << 2;
    private const uint FlagRoot = 1u << 3;
    private const uint FlagKeyedHash = 1u << 4;
    private const uint FlagDeriveKeyContext = 1u << 5;
    private const uint FlagDeriveKeyMaterial = 1u << 6;

    private static readonly uint[] Iv =
    [
        0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
        0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
    ];

    private static readonly byte[] MsgPermutation =
    [
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
    ];

    /// <summary>
    /// Computes the BLAKE3 hash of <paramref name="data"/> with the requested <paramref name="outputLength"/>.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="outputLength">The desired output length in bytes (must be positive, default: 32).</param>
    /// <returns>The computed BLAKE3 output bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static byte[] Hash(ReadOnlySpan<byte> data, int outputLength = DefaultDigestSize)
    {
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        var output = new byte[outputLength];
        ComputeZeroAlloc(Iv, 0u, data, output);
        return output;
    }

    /// <summary>
    /// Computes the keyed BLAKE3 MAC of <paramref name="data"/> using a 32-byte <paramref name="key"/>.
    /// </summary>
    /// <param name="key">The 32-byte secret key.</param>
    /// <param name="data">The input data to authenticate.</param>
    /// <param name="outputLength">The desired output length in bytes (must be positive, default: 32).</param>
    /// <returns>The computed keyed BLAKE3 output bytes.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static byte[] HashKeyed(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, int outputLength = DefaultDigestSize)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"BLAKE3 key must be exactly {KeySize} bytes.", nameof(key));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        var output = new byte[outputLength];
        TryHashKeyed(key, data, output, outputLength, out _);
        return output;
    }

    /// <summary>
    /// Derives key material using BLAKE3 derive-key mode from a context string and input key material.
    /// </summary>
    /// <param name="context">The application-specific context string (UTF-8 encoded).</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="outputLength">The desired output length in bytes (must be positive, default: 32).</param>
    /// <returns>The derived key bytes.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="context"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static byte[] DeriveKey(string context, ReadOnlySpan<byte> keyMaterial, int outputLength = DefaultDigestSize)
    {
        ArgumentHelper.ThrowIfNull(context);
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        var output = new byte[outputLength];
        TryDeriveKey(context, keyMaterial, output, outputLength, out _);
        return output;
    }

    /// <summary>
    /// Derives key material using BLAKE3 derive-key mode from UTF-8 context bytes and input key material.
    /// </summary>
    /// <param name="context">The UTF-8 encoded application-specific context bytes.</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="outputLength">The desired output length in bytes (must be positive, default: 32).</param>
    /// <returns>The derived key bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static byte[] DeriveKey(ReadOnlySpan<byte> context, ReadOnlySpan<byte> keyMaterial, int outputLength = DefaultDigestSize)
    {
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        var output = new byte[outputLength];
        TryDeriveKey(context, keyMaterial, output, outputLength, out _);
        return output;
    }

    /// <summary>
    /// Attempts to compute the default 32-byte BLAKE3 digest of <paramref name="data"/> into <paramref name="destination"/>
    /// with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryHash(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        if (destination.Length < DefaultDigestSize)
        {
            bytesWritten = 0;
            return false;
        }

        ComputeZeroAlloc(Iv, 0u, data, destination[..DefaultDigestSize]);
        bytesWritten = DefaultDigestSize;
        return true;
    }

    /// <summary>
    /// Attempts to compute <paramref name="outputLength"/> bytes of BLAKE3 extendable output (XOF)
    /// into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The buffer to receive the BLAKE3 output.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static bool TryHash(ReadOnlySpan<byte> data, Span<byte> destination, int outputLength, out int bytesWritten)
    {
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        if (destination.Length < outputLength)
        {
            bytesWritten = 0;
            return false;
        }

        ComputeZeroAlloc(Iv, 0u, data, destination[..outputLength]);
        bytesWritten = outputLength;
        return true;
    }

    /// <summary>
    /// Computes BLAKE3 extendable output (XOF) filling the entire <paramref name="destination"/> span with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The non-empty buffer to fill with BLAKE3 output.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <c>destination.Length</c>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was non-empty; otherwise, <see langword="false"/>.</returns>
    public static bool TryHashXof(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
    {
        if (destination.IsEmpty)
        {
            bytesWritten = 0;
            return false;
        }

        ComputeZeroAlloc(Iv, 0u, data, destination);
        bytesWritten = destination.Length;
        return true;
    }

    /// <summary>
    /// Attempts to compute the default 32-byte keyed BLAKE3 MAC into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="key">The 32-byte secret key.</param>
    /// <param name="data">The input data to authenticate.</param>
    /// <param name="destination">The buffer to receive the 32-byte MAC.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes.</exception>
    public static bool TryHashKeyed(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten)
    {
        return TryHashKeyed(key, data, destination, DefaultDigestSize, out bytesWritten);
    }

    /// <summary>
    /// Attempts to compute <paramref name="outputLength"/> bytes of keyed BLAKE3 output into <paramref name="destination"/>
    /// with zero heap allocations.
    /// </summary>
    /// <param name="key">The 32-byte secret key.</param>
    /// <param name="data">The input data to authenticate.</param>
    /// <param name="destination">The buffer to receive the output.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="key"/> is not 32 bytes.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static bool TryHashKeyed(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"BLAKE3 key must be exactly {KeySize} bytes.", nameof(key));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        if (destination.Length < outputLength)
        {
            bytesWritten = 0;
            return false;
        }

        Span<uint> keyWords = stackalloc uint[8];
        try
        {
            ReadWordsLittleEndian(key, keyWords);
            ComputeZeroAlloc(keyWords, FlagKeyedHash, data, destination[..outputLength]);
            bytesWritten = outputLength;
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyWords);
        }
    }

    /// <summary>
    /// Attempts to derive <paramref name="outputLength"/> bytes using BLAKE3 derive-key mode from UTF-8 context bytes
    /// with zero heap allocations.
    /// </summary>
    /// <param name="context">The UTF-8 encoded context string bytes.</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="destination">The buffer to receive the derived key bytes.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static bool TryDeriveKey(
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> keyMaterial,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten)
    {
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        if (destination.Length < outputLength)
        {
            bytesWritten = 0;
            return false;
        }

        Span<byte> contextKeyBytes = stackalloc byte[KeySize];
        Span<uint> contextKeyWords = stackalloc uint[8];
        try
        {
            ComputeZeroAlloc(Iv, FlagDeriveKeyContext, context, contextKeyBytes);
            ReadWordsLittleEndian(contextKeyBytes, contextKeyWords);
            ComputeZeroAlloc(contextKeyWords, FlagDeriveKeyMaterial, keyMaterial, destination[..outputLength]);
            bytesWritten = outputLength;
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(contextKeyBytes);
            SecureMemoryOperations.SecureClear(contextKeyWords);
        }
    }

    /// <summary>
    /// Attempts to derive key material filling <paramref name="destination"/> using BLAKE3 derive-key mode
    /// from UTF-8 context bytes with zero heap allocations.
    /// </summary>
    /// <param name="context">The UTF-8 encoded context string bytes.</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="destination">The non-empty buffer to fill with derived key bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <c>destination.Length</c>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was non-empty; otherwise, <see langword="false"/>.</returns>
    public static bool TryDeriveKey(
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> keyMaterial,
        Span<byte> destination,
        out int bytesWritten)
    {
        if (destination.IsEmpty)
        {
            bytesWritten = 0;
            return false;
        }

        return TryDeriveKey(context, keyMaterial, destination, destination.Length, out bytesWritten);
    }

    /// <summary>
    /// Attempts to derive <paramref name="outputLength"/> bytes using BLAKE3 derive-key mode from a string context.
    /// Zero-allocation for contexts up to 256 UTF-8 bytes.
    /// </summary>
    /// <param name="context">The application-specific context string.</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="destination">The buffer to receive the derived key bytes.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="context"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static bool TryDeriveKey(
        string context,
        ReadOnlySpan<byte> keyMaterial,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten)
    {
        ArgumentHelper.ThrowIfNull(context);
        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        if (destination.Length < outputLength)
        {
            bytesWritten = 0;
            return false;
        }

        var utf8ByteCount = Encoding.UTF8.GetByteCount(context);
        if (utf8ByteCount <= 256)
        {
            Span<byte> contextBytes = stackalloc byte[utf8ByteCount];
            try
            {
                if (utf8ByteCount > 0)
                {
#if NETSTANDARD2_0
                    EncodeUtf8(context, contextBytes);
#else
                    Encoding.UTF8.GetBytes(context.AsSpan(), contextBytes);
#endif
                }

                return TryDeriveKey(contextBytes, keyMaterial, destination, outputLength, out bytesWritten);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(contextBytes);
            }
        }

        var rented = ArrayPool<byte>.Shared.Rent(utf8ByteCount);
        try
        {
            Encoding.UTF8.GetBytes(context, 0, context.Length, rented, 0);
            return TryDeriveKey(rented.AsSpan(0, utf8ByteCount), keyMaterial, destination, outputLength, out bytesWritten);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, utf8ByteCount));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Attempts to derive key material filling <paramref name="destination"/> using BLAKE3 derive-key mode from a string context.
    /// </summary>
    /// <param name="context">The application-specific context string.</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="destination">The non-empty buffer to fill with derived key bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <c>destination.Length</c>; otherwise, 0.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was non-empty; otherwise, <see langword="false"/>.</returns>
    public static bool TryDeriveKey(
        string context,
        ReadOnlySpan<byte> keyMaterial,
        Span<byte> destination,
        out int bytesWritten)
    {
        ArgumentHelper.ThrowIfNull(context);
        if (destination.IsEmpty)
        {
            bytesWritten = 0;
            return false;
        }

        return TryDeriveKey(context, keyMaterial, destination, destination.Length, out bytesWritten);
    }

    /// <summary>
    /// Creates an incremental BLAKE3 hasher in standard hash mode.
    /// </summary>
    public static Incremental CreateIncremental() => new(Iv, 0u);

    /// <summary>
    /// Creates an incremental BLAKE3 hasher in keyed MAC mode.
    /// </summary>
    /// <param name="key">The 32-byte secret key.</param>
    public static Incremental CreateKeyedIncremental(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"BLAKE3 key must be exactly {KeySize} bytes.", nameof(key));
        }

        Span<uint> keyWords = stackalloc uint[8];
        try
        {
            ReadWordsLittleEndian(key, keyWords);
            return new Incremental(keyWords, FlagKeyedHash);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keyWords);
        }
    }

    /// <summary>
    /// Creates an incremental BLAKE3 hasher in derive-key mode.
    /// </summary>
    /// <param name="context">The UTF-8 encoded application-specific context bytes.</param>
    public static Incremental CreateDeriveKeyIncremental(ReadOnlySpan<byte> context)
    {
        Span<byte> contextKeyBytes = stackalloc byte[KeySize];
        Span<uint> contextKeyWords = stackalloc uint[8];
        try
        {
            ComputeZeroAlloc(Iv, FlagDeriveKeyContext, context, contextKeyBytes);
            ReadWordsLittleEndian(contextKeyBytes, contextKeyWords);
            return new Incremental(contextKeyWords, FlagDeriveKeyMaterial);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(contextKeyBytes);
            SecureMemoryOperations.SecureClear(contextKeyWords);
        }
    }

#if NETSTANDARD2_0
    private static unsafe void EncodeUtf8(string text, Span<byte> destination)
    {
        fixed (char* pChars = text)
        fixed (byte* pBytes = destination)
        {
            Encoding.UTF8.GetBytes(pChars, text.Length, pBytes, destination.Length);
        }
    }
#endif

    private static void ComputeZeroAlloc(
        ReadOnlySpan<uint> keyWords,
        uint baseFlags,
        ReadOnlySpan<byte> input,
        Span<byte> destination)
    {
        Span<uint> cvStack = stackalloc uint[MaxCvStackDepth * 8];
        Span<uint> chunkCv = stackalloc uint[8];
        Span<uint> blockWords = stackalloc uint[16];
        Span<uint> m = stackalloc uint[16];
        Span<uint> tempM = stackalloc uint[16];
        Span<uint> state = stackalloc uint[16];
        Span<byte> paddedBlock = stackalloc byte[BlockSize];
        Span<byte> outBlock = stackalloc byte[BlockSize];

        try
        {
            // Fast path for single-chunk inputs (<= 1024 bytes, including empty input)
            if (input.Length <= ChunkSize)
            {
                keyWords.CopyTo(chunkCv);
                var offset = 0;
                var blocksCompressed = 0;

                while (input.Length - offset > BlockSize)
                {
                    ReadWordsLittleEndian(input.Slice(offset, BlockSize), blockWords);
                    var flags = baseFlags | (blocksCompressed == 0 ? FlagChunkStart : 0u);
                    Compress(chunkCv, blockWords, 0UL, BlockSize, flags, state, m, tempM);
                    state[..8].CopyTo(chunkCv);
                    offset += BlockSize;
                    blocksCompressed++;
                }

                var finalLen = input.Length - offset;
                paddedBlock.Clear();
                if (finalLen > 0)
                {
                    input.Slice(offset, finalLen).CopyTo(paddedBlock);
                }

                ReadWordsLittleEndian(paddedBlock, blockWords);
                var rootFlags = baseFlags | FlagChunkEnd | (blocksCompressed == 0 ? FlagChunkStart : 0u);
                ExtractRootOutput(chunkCv, blockWords, (uint)finalLen, rootFlags, destination, state, m, tempM, outBlock);
                return;
            }

            // Multi-chunk Merkle tree path (> 1024 bytes)
            var stackCount = 0;
            ulong chunkCounter = 0;
            var pos = 0;

            while (input.Length - pos > ChunkSize)
            {
                CompressFullChunk(
                    keyWords,
                    baseFlags,
                    input.Slice(pos, ChunkSize),
                    chunkCounter,
                    chunkCv,
                    blockWords,
                    state,
                    m,
                    tempM);

                chunkCounter++;
                var totalChunks = chunkCounter;

                // Merge completed subtrees while totalChunks is even
                while ((totalChunks & 1UL) == 0UL)
                {
                    stackCount--;
                    var leftCv = cvStack.Slice(stackCount * 8, 8);
                    leftCv.CopyTo(blockWords[..8]);
                    chunkCv.CopyTo(blockWords.Slice(8, 8));
                    Compress(keyWords, blockWords, 0UL, BlockSize, baseFlags | FlagParent, state, m, tempM);
                    state[..8].CopyTo(chunkCv);
                    totalChunks >>= 1;
                }

                chunkCv.CopyTo(cvStack.Slice(stackCount * 8, 8));
                stackCount++;
                pos += ChunkSize;
            }

            // Compress final chunk (1..1024 bytes) into chunkCv
            CompressPartialChunk(
                keyWords,
                baseFlags,
                input[pos..],
                chunkCounter,
                chunkCv,
                blockWords,
                paddedBlock,
                state,
                m,
                tempM);

            // Merge right-to-left up to the root parent node
            while (stackCount > 1)
            {
                stackCount--;
                var leftCv = cvStack.Slice(stackCount * 8, 8);
                leftCv.CopyTo(blockWords[..8]);
                chunkCv.CopyTo(blockWords.Slice(8, 8));
                Compress(keyWords, blockWords, 0UL, BlockSize, baseFlags | FlagParent, state, m, tempM);
                state[..8].CopyTo(chunkCv);
            }

            // Final root parent node combines cvStack[0] (left) and chunkCv (right)
            cvStack[..8].CopyTo(blockWords[..8]);
            chunkCv.CopyTo(blockWords.Slice(8, 8));
            ExtractRootOutput(keyWords, blockWords, BlockSize, baseFlags | FlagParent, destination, state, m, tempM, outBlock);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(cvStack);
            SecureMemoryOperations.SecureClear(chunkCv);
            SecureMemoryOperations.SecureClear(blockWords);
            SecureMemoryOperations.SecureClear(m);
            SecureMemoryOperations.SecureClear(tempM);
            SecureMemoryOperations.SecureClear(state);
            SecureMemoryOperations.SecureClear(paddedBlock);
            SecureMemoryOperations.SecureClear(outBlock);
        }
    }

    private static void CompressFullChunk(
        ReadOnlySpan<uint> keyWords,
        uint baseFlags,
        ReadOnlySpan<byte> chunk,
        ulong chunkCounter,
        Span<uint> cvOut,
        Span<uint> blockWords,
        Span<uint> state,
        Span<uint> m,
        Span<uint> tempM)
    {
        keyWords.CopyTo(cvOut);

        for (var blockIndex = 0; blockIndex < 16; blockIndex++)
        {
            ReadWordsLittleEndian(chunk.Slice(blockIndex * BlockSize, BlockSize), blockWords);
            var flags = baseFlags;
            if (blockIndex == 0)
            {
                flags |= FlagChunkStart;
            }
            else if (blockIndex == 15)
            {
                flags |= FlagChunkEnd;
            }

            Compress(cvOut, blockWords, chunkCounter, BlockSize, flags, state, m, tempM);
            state[..8].CopyTo(cvOut);
        }
    }

    private static void CompressPartialChunk(
        ReadOnlySpan<uint> keyWords,
        uint baseFlags,
        ReadOnlySpan<byte> chunk,
        ulong chunkCounter,
        Span<uint> cvOut,
        Span<uint> blockWords,
        Span<byte> paddedBlock,
        Span<uint> state,
        Span<uint> m,
        Span<uint> tempM)
    {
        keyWords.CopyTo(cvOut);

        var offset = 0;
        var blocksCompressed = 0;
        while (chunk.Length - offset > BlockSize)
        {
            ReadWordsLittleEndian(chunk.Slice(offset, BlockSize), blockWords);
            var flags = baseFlags | (blocksCompressed == 0 ? FlagChunkStart : 0u);
            Compress(cvOut, blockWords, chunkCounter, BlockSize, flags, state, m, tempM);
            state[..8].CopyTo(cvOut);
            offset += BlockSize;
            blocksCompressed++;
        }

        var finalLen = chunk.Length - offset;
        paddedBlock.Clear();
        if (finalLen > 0)
        {
            chunk.Slice(offset, finalLen).CopyTo(paddedBlock);
        }

        ReadWordsLittleEndian(paddedBlock, blockWords);
        var finalFlags = baseFlags | FlagChunkEnd | (blocksCompressed == 0 ? FlagChunkStart : 0u);
        Compress(cvOut, blockWords, chunkCounter, (uint)finalLen, finalFlags, state, m, tempM);
        state[..8].CopyTo(cvOut);
    }

    private static void ExtractRootOutput(
        ReadOnlySpan<uint> inputCv,
        ReadOnlySpan<uint> blockWords,
        uint blockLen,
        uint flags,
        Span<byte> destination,
        Span<uint> state,
        Span<uint> m,
        Span<uint> tempM,
        Span<byte> outBlock)
    {
        ulong outputBlockCounter = 0;
        var outOffset = 0;
        var rootFlags = flags | FlagRoot;

        while (outOffset < destination.Length)
        {
            Compress(inputCv, blockWords, outputBlockCounter, blockLen, rootFlags, state, m, tempM);

            var remaining = destination.Length - outOffset;
            if (remaining >= BlockSize)
            {
                WriteWordsLittleEndian(state, destination.Slice(outOffset, BlockSize));
                outOffset += BlockSize;
            }
            else
            {
                WriteWordsLittleEndian(state, outBlock);
                outBlock[..remaining].CopyTo(destination.Slice(outOffset, remaining));
                outOffset += remaining;
            }

            outputBlockCounter++;
        }
    }

    private static void Compress(
        ReadOnlySpan<uint> cv,
        ReadOnlySpan<uint> blockWords,
        ulong counter,
        uint blockLen,
        uint flags,
        Span<uint> state,
        Span<uint> m,
        Span<uint> tempM)
    {
        state[0] = cv[0];
        state[1] = cv[1];
        state[2] = cv[2];
        state[3] = cv[3];
        state[4] = cv[4];
        state[5] = cv[5];
        state[6] = cv[6];
        state[7] = cv[7];
        state[8] = Iv[0];
        state[9] = Iv[1];
        state[10] = Iv[2];
        state[11] = Iv[3];
        state[12] = (uint)counter;
        state[13] = (uint)(counter >> 32);
        state[14] = blockLen;
        state[15] = flags;

        blockWords.CopyTo(m);

        for (var round = 0; round < 7; round++)
        {
            // Column step
            G(state, 0, 4, 8, 12, m[0], m[1]);
            G(state, 1, 5, 9, 13, m[2], m[3]);
            G(state, 2, 6, 10, 14, m[4], m[5]);
            G(state, 3, 7, 11, 15, m[6], m[7]);

            // Diagonal step
            G(state, 0, 5, 10, 15, m[8], m[9]);
            G(state, 1, 6, 11, 12, m[10], m[11]);
            G(state, 2, 7, 8, 13, m[12], m[13]);
            G(state, 3, 4, 9, 14, m[14], m[15]);

            if (round < 6)
            {
                for (var i = 0; i < 16; i++)
                {
                    tempM[i] = m[MsgPermutation[i]];
                }

                tempM.CopyTo(m);
            }
        }

        for (var i = 0; i < 8; i++)
        {
            state[i] ^= state[i + 8];
            state[i + 8] ^= cv[i];
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(Span<uint> v, int a, int b, int c, int d, uint mx, uint my)
    {
        unchecked
        {
            v[a] = v[a] + v[b] + mx;
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 12);
            v[a] = v[a] + v[b] + my;
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 8);
            v[c] = v[c] + v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 7);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReadWordsLittleEndian(ReadOnlySpan<byte> source, Span<uint> words)
    {
        for (var i = 0; i < words.Length; i++)
        {
            words[i] = BinaryHelpers.ReadUInt32LittleEndian(source, i * 4);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteWordsLittleEndian(ReadOnlySpan<uint> words, Span<byte> destination)
    {
        for (var i = 0; i < words.Length; i++)
        {
            BinaryHelpers.WriteUInt32LittleEndian(destination, i * 4, words[i]);
        }
    }

    /// <summary>
    /// Incremental BLAKE3 hasher supporting streaming updates of arbitrary chunk sizes and arbitrary-length XOF finalization.
    /// </summary>
    internal sealed class Incremental : IDisposable
    {
        private readonly uint[] keyWords = new uint[8];
        private readonly uint baseFlags;
        private readonly uint[] cvStack = new uint[MaxCvStackDepth * 8];
        private readonly uint[] chunkCv = new uint[8];
        private readonly byte[] block = new byte[BlockSize];
        private int stackCount;
        private ulong chunkCounter;
        private int blockLen;
        private int blocksCompressed;
        private bool disposed;

        internal Incremental(ReadOnlySpan<uint> keyWords, uint baseFlags)
        {
            keyWords.CopyTo(this.keyWords);
            keyWords.CopyTo(chunkCv);
            this.baseFlags = baseFlags;
        }

        private int CurrentChunkLength => (blocksCompressed * BlockSize) + blockLen;

        /// <summary>
        /// Appends data to the incremental BLAKE3 computation.
        /// </summary>
        /// <param name="input">The input bytes to absorb.</param>
        public void AppendData(ReadOnlySpan<byte> input)
        {
            if (input.IsEmpty)
            {
                return;
            }

            Span<uint> blockWords = stackalloc uint[16];
            Span<uint> state = stackalloc uint[16];
            Span<uint> m = stackalloc uint[16];
            Span<uint> tempM = stackalloc uint[16];
            Span<uint> completedCv = stackalloc uint[8];

            try
            {
                var offset = 0;
                while (offset < input.Length)
                {
                    if (CurrentChunkLength == ChunkSize)
                    {
                        // Finalize completed chunk and push/merge onto CV stack
                        ReadWordsLittleEndian(block, blockWords);
                        var endFlags = baseFlags | FlagChunkEnd | (blocksCompressed == 0 ? FlagChunkStart : 0u);
                        Compress(chunkCv, blockWords, chunkCounter, BlockSize, endFlags, state, m, tempM);
                        state[..8].CopyTo(completedCv);

                        chunkCounter++;
                        var totalChunks = chunkCounter;

                        while ((totalChunks & 1UL) == 0UL)
                        {
                            stackCount--;
                            var leftCv = cvStack.AsSpan(stackCount * 8, 8);
                            leftCv.CopyTo(blockWords[..8]);
                            completedCv.CopyTo(blockWords.Slice(8, 8));
                            Compress(keyWords, blockWords, 0UL, BlockSize, baseFlags | FlagParent, state, m, tempM);
                            state[..8].CopyTo(completedCv);
                            totalChunks >>= 1;
                        }

                        completedCv.CopyTo(cvStack.AsSpan(stackCount * 8, 8));
                        stackCount++;

                        // Reset chunk state for next chunk
                        keyWords.CopyTo(chunkCv);
                        block.AsSpan().Clear();
                        blockLen = 0;
                        blocksCompressed = 0;
                    }

                    var want = Math.Min(ChunkSize - CurrentChunkLength, input.Length - offset);
                    var chunkSlice = input.Slice(offset, want);
                    var slicePos = 0;

                    while (slicePos < chunkSlice.Length)
                    {
                        if (blockLen == BlockSize)
                        {
                            ReadWordsLittleEndian(block, blockWords);
                            var blockFlags = baseFlags | (blocksCompressed == 0 ? FlagChunkStart : 0u);
                            Compress(chunkCv, blockWords, chunkCounter, BlockSize, blockFlags, state, m, tempM);
                            state[..8].CopyTo(chunkCv);
                            blocksCompressed++;
                            blockLen = 0;
                            block.AsSpan().Clear();
                        }

                        var take = Math.Min(BlockSize - blockLen, chunkSlice.Length - slicePos);
                        chunkSlice.Slice(slicePos, take).CopyTo(block.AsSpan(blockLen));
                        blockLen += take;
                        slicePos += take;
                    }

                    offset += want;
                }
            }
            finally
            {
                SecureMemoryOperations.SecureClear(blockWords);
                SecureMemoryOperations.SecureClear(state);
                SecureMemoryOperations.SecureClear(m);
                SecureMemoryOperations.SecureClear(tempM);
                SecureMemoryOperations.SecureClear(completedCv);
            }
        }

        /// <summary>
        /// Finalizes the incremental hash and fills <paramref name="destination"/> with BLAKE3 output.
        /// Does not mutate internal state, allowing repeated reads or further updates.
        /// </summary>
        /// <param name="destination">The buffer to fill with output bytes.</param>
        public void FinalizeHash(Span<byte> destination)
        {
            if (destination.IsEmpty)
            {
                return;
            }

            Span<byte> paddedBlock = stackalloc byte[BlockSize];
            Span<uint> blockWords = stackalloc uint[16];
            Span<uint> state = stackalloc uint[16];
            Span<uint> m = stackalloc uint[16];
            Span<uint> tempM = stackalloc uint[16];
            Span<uint> rightCv = stackalloc uint[8];
            Span<byte> outBlock = stackalloc byte[BlockSize];

            try
            {
                paddedBlock.Clear();
                if (blockLen > 0)
                {
                    block.AsSpan(0, blockLen).CopyTo(paddedBlock);
                }

                ReadWordsLittleEndian(paddedBlock, blockWords);
                var chunkEndFlags = baseFlags | FlagChunkEnd | (blocksCompressed == 0 ? FlagChunkStart : 0u);

                if (stackCount == 0)
                {
                    ExtractRootOutput(chunkCv, blockWords, (uint)blockLen, chunkEndFlags, destination, state, m, tempM, outBlock);
                    return;
                }

                Compress(chunkCv, blockWords, chunkCounter, (uint)blockLen, chunkEndFlags, state, m, tempM);
                state[..8].CopyTo(rightCv);

                var remainingStack = stackCount;
                while (remainingStack > 1)
                {
                    remainingStack--;
                    var leftCv = cvStack.AsSpan(remainingStack * 8, 8);
                    leftCv.CopyTo(blockWords[..8]);
                    rightCv.CopyTo(blockWords.Slice(8, 8));
                    Compress(keyWords, blockWords, 0UL, BlockSize, baseFlags | FlagParent, state, m, tempM);
                    state[..8].CopyTo(rightCv);
                }

                cvStack.AsSpan(0, 8).CopyTo(blockWords[..8]);
                rightCv.CopyTo(blockWords.Slice(8, 8));
                ExtractRootOutput(keyWords, blockWords, BlockSize, baseFlags | FlagParent, destination, state, m, tempM, outBlock);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(paddedBlock);
                SecureMemoryOperations.SecureClear(blockWords);
                SecureMemoryOperations.SecureClear(state);
                SecureMemoryOperations.SecureClear(m);
                SecureMemoryOperations.SecureClear(tempM);
                SecureMemoryOperations.SecureClear(rightCv);
                SecureMemoryOperations.SecureClear(outBlock);
            }
        }

        /// <summary>
        /// Finalizes the incremental hash and returns <paramref name="outputLength"/> bytes.
        /// </summary>
        /// <param name="outputLength">The desired positive output length in bytes.</param>
        /// <returns>The computed BLAKE3 digest.</returns>
        public byte[] FinalizeHash(int outputLength = DefaultDigestSize)
        {
            if (outputLength <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
            }

            var output = new byte[outputLength];
            FinalizeHash(output);
            return output;
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (disposed)
            {
                return;
            }

            SecureMemoryOperations.SecureClear(keyWords);
            SecureMemoryOperations.SecureClear(cvStack);
            SecureMemoryOperations.SecureClear(chunkCv);
            SecureMemoryOperations.SecureClear(block);
            disposed = true;
        }
    }
}
