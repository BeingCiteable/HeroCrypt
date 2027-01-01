using System.Buffers;
using System.Runtime.CompilerServices;
#if NET8_0_OR_GREATER
using System.Runtime.InteropServices;
#endif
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
        // Fast path for single-chunk inputs (<= 1024 bytes, including empty input) — avoids 1,728 B cvStack allocation/clear
        if (input.Length <= ChunkSize)
        {
            ComputeSingleChunk(keyWords, baseFlags, input, destination);
            return;
        }

        Span<uint> cvStack = stackalloc uint[MaxCvStackDepth * 8];
        Span<uint> chunkCv = stackalloc uint[8];
        Span<uint> blockWords = stackalloc uint[16];
        Span<uint> state = stackalloc uint[16];
        Span<byte> paddedBlock = stackalloc byte[BlockSize];
        Span<byte> outBlock = stackalloc byte[BlockSize];

        try
        {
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
                    chunkCv);

                chunkCounter++;
                var totalChunks = chunkCounter;

                // Merge completed subtrees while totalChunks is even
                while ((totalChunks & 1UL) == 0UL)
                {
                    stackCount--;
                    var leftCv = cvStack.Slice(stackCount * 8, 8);
                    leftCv.CopyTo(blockWords[..8]);
                    chunkCv.CopyTo(blockWords.Slice(8, 8));
                    keyWords.CopyTo(chunkCv);
                    CompressCv(chunkCv, blockWords, 0UL, BlockSize, baseFlags | FlagParent);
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
                paddedBlock);

            // Merge right-to-left up to the root parent node
            while (stackCount > 1)
            {
                stackCount--;
                var leftCv = cvStack.Slice(stackCount * 8, 8);
                leftCv.CopyTo(blockWords[..8]);
                chunkCv.CopyTo(blockWords.Slice(8, 8));
                keyWords.CopyTo(chunkCv);
                CompressCv(chunkCv, blockWords, 0UL, BlockSize, baseFlags | FlagParent);
            }

            // Final root parent node combines cvStack[0] (left) and chunkCv (right)
            cvStack[..8].CopyTo(blockWords[..8]);
            chunkCv.CopyTo(blockWords.Slice(8, 8));
            ExtractRootOutput(keyWords, blockWords, BlockSize, baseFlags | FlagParent, destination, state, outBlock);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(cvStack);
            SecureMemoryOperations.SecureClear(chunkCv);
            SecureMemoryOperations.SecureClear(blockWords);
            SecureMemoryOperations.SecureClear(state);
            SecureMemoryOperations.SecureClear(paddedBlock);
            SecureMemoryOperations.SecureClear(outBlock);
        }
    }

    private static void ComputeSingleChunk(
        ReadOnlySpan<uint> keyWords,
        uint baseFlags,
        ReadOnlySpan<byte> input,
        Span<byte> destination)
    {
        Span<uint> chunkCv = stackalloc uint[8];
        Span<uint> blockWords = stackalloc uint[16];
        Span<uint> state = stackalloc uint[16];
        Span<byte> paddedBlock = stackalloc byte[BlockSize];
        Span<byte> outBlock = stackalloc byte[BlockSize];

        try
        {
            keyWords.CopyTo(chunkCv);
            var offset = 0;
            var blocksCompressed = 0;

            while (input.Length - offset > BlockSize)
            {
                var flags = baseFlags | (blocksCompressed == 0 ? FlagChunkStart : 0u);
                CompressCvFromBytes(chunkCv, input.Slice(offset, BlockSize), 0UL, BlockSize, flags);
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
            ExtractRootOutput(chunkCv, blockWords, (uint)finalLen, rootFlags, destination, state, outBlock);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(chunkCv);
            SecureMemoryOperations.SecureClear(blockWords);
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
        Span<uint> cvOut)
    {
        keyWords.CopyTo(cvOut);

        for (var blockIndex = 0; blockIndex < 16; blockIndex++)
        {
            var flags = baseFlags;
            if (blockIndex == 0)
            {
                flags |= FlagChunkStart;
            }
            else if (blockIndex == 15)
            {
                flags |= FlagChunkEnd;
            }

            CompressCvFromBytes(cvOut, chunk.Slice(blockIndex * BlockSize, BlockSize), chunkCounter, BlockSize, flags);
        }
    }

    private static void CompressPartialChunk(
        ReadOnlySpan<uint> keyWords,
        uint baseFlags,
        ReadOnlySpan<byte> chunk,
        ulong chunkCounter,
        Span<uint> cvOut,
        Span<uint> blockWords,
        Span<byte> paddedBlock)
    {
        keyWords.CopyTo(cvOut);

        var offset = 0;
        var blocksCompressed = 0;
        while (chunk.Length - offset > BlockSize)
        {
            var flags = baseFlags | (blocksCompressed == 0 ? FlagChunkStart : 0u);
            CompressCvFromBytes(cvOut, chunk.Slice(offset, BlockSize), chunkCounter, BlockSize, flags);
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
        CompressCv(cvOut, blockWords, chunkCounter, (uint)finalLen, finalFlags);
    }

    private static void ExtractRootOutput(
        ReadOnlySpan<uint> inputCv,
        ReadOnlySpan<uint> blockWords,
        uint blockLen,
        uint flags,
        Span<byte> destination,
        Span<uint> state,
        Span<byte> outBlock)
    {
        ulong outputBlockCounter = 0;
        var outOffset = 0;
        var rootFlags = flags | FlagRoot;

        while (outOffset < destination.Length)
        {
            CompressOutput(inputCv, blockWords, outputBlockCounter, blockLen, rootFlags, state);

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

    private static void CompressCvFromBytes(
        Span<uint> cvInOut,
        ReadOnlySpan<byte> block64,
        ulong counter,
        uint blockLen,
        uint flags)
    {
        uint m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15;
#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            ref var r = ref MemoryMarshal.GetReference(block64);
            m0 = Unsafe.ReadUnaligned<uint>(ref r);
            m1 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 4));
            m2 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 8));
            m3 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 12));
            m4 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 16));
            m5 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 20));
            m6 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 24));
            m7 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 28));
            m8 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 32));
            m9 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 36));
            m10 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 40));
            m11 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 44));
            m12 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 48));
            m13 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 52));
            m14 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 56));
            m15 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, 60));
        }
        else
#endif
        {
            m0 = BinaryHelpers.ReadUInt32LittleEndian(block64, 0);
            m1 = BinaryHelpers.ReadUInt32LittleEndian(block64, 4);
            m2 = BinaryHelpers.ReadUInt32LittleEndian(block64, 8);
            m3 = BinaryHelpers.ReadUInt32LittleEndian(block64, 12);
            m4 = BinaryHelpers.ReadUInt32LittleEndian(block64, 16);
            m5 = BinaryHelpers.ReadUInt32LittleEndian(block64, 20);
            m6 = BinaryHelpers.ReadUInt32LittleEndian(block64, 24);
            m7 = BinaryHelpers.ReadUInt32LittleEndian(block64, 28);
            m8 = BinaryHelpers.ReadUInt32LittleEndian(block64, 32);
            m9 = BinaryHelpers.ReadUInt32LittleEndian(block64, 36);
            m10 = BinaryHelpers.ReadUInt32LittleEndian(block64, 40);
            m11 = BinaryHelpers.ReadUInt32LittleEndian(block64, 44);
            m12 = BinaryHelpers.ReadUInt32LittleEndian(block64, 48);
            m13 = BinaryHelpers.ReadUInt32LittleEndian(block64, 52);
            m14 = BinaryHelpers.ReadUInt32LittleEndian(block64, 56);
            m15 = BinaryHelpers.ReadUInt32LittleEndian(block64, 60);
        }

        uint s0 = cvInOut[0], s1 = cvInOut[1], s2 = cvInOut[2], s3 = cvInOut[3];
        uint s4 = cvInOut[4], s5 = cvInOut[5], s6 = cvInOut[6], s7 = cvInOut[7];
        uint s8 = 0x6A09E667u, s9 = 0xBB67AE85u, s10 = 0x3C6EF372u, s11 = 0xA54FF53Au;
        uint s12 = (uint)counter, s13 = (uint)(counter >> 32), s14 = blockLen, s15 = flags;

        CompressCore(
            ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);

        cvInOut[0] = s0 ^ s8;
        cvInOut[1] = s1 ^ s9;
        cvInOut[2] = s2 ^ s10;
        cvInOut[3] = s3 ^ s11;
        cvInOut[4] = s4 ^ s12;
        cvInOut[5] = s5 ^ s13;
        cvInOut[6] = s6 ^ s14;
        cvInOut[7] = s7 ^ s15;
    }

    private static void CompressCv(
        Span<uint> cvInOut,
        ReadOnlySpan<uint> blockWords,
        ulong counter,
        uint blockLen,
        uint flags)
    {
        uint s0 = cvInOut[0], s1 = cvInOut[1], s2 = cvInOut[2], s3 = cvInOut[3];
        uint s4 = cvInOut[4], s5 = cvInOut[5], s6 = cvInOut[6], s7 = cvInOut[7];
        uint s8 = 0x6A09E667u, s9 = 0xBB67AE85u, s10 = 0x3C6EF372u, s11 = 0xA54FF53Au;
        uint s12 = (uint)counter, s13 = (uint)(counter >> 32), s14 = blockLen, s15 = flags;

        CompressCore(
            ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            blockWords[0], blockWords[1], blockWords[2], blockWords[3],
            blockWords[4], blockWords[5], blockWords[6], blockWords[7],
            blockWords[8], blockWords[9], blockWords[10], blockWords[11],
            blockWords[12], blockWords[13], blockWords[14], blockWords[15]);

        cvInOut[0] = s0 ^ s8;
        cvInOut[1] = s1 ^ s9;
        cvInOut[2] = s2 ^ s10;
        cvInOut[3] = s3 ^ s11;
        cvInOut[4] = s4 ^ s12;
        cvInOut[5] = s5 ^ s13;
        cvInOut[6] = s6 ^ s14;
        cvInOut[7] = s7 ^ s15;
    }

    private static void CompressOutput(
        ReadOnlySpan<uint> cv,
        ReadOnlySpan<uint> blockWords,
        ulong counter,
        uint blockLen,
        uint flags,
        Span<uint> stateOut)
    {
        uint cv0 = cv[0], cv1 = cv[1], cv2 = cv[2], cv3 = cv[3];
        uint cv4 = cv[4], cv5 = cv[5], cv6 = cv[6], cv7 = cv[7];
        uint s0 = cv0, s1 = cv1, s2 = cv2, s3 = cv3;
        uint s4 = cv4, s5 = cv5, s6 = cv6, s7 = cv7;
        uint s8 = 0x6A09E667u, s9 = 0xBB67AE85u, s10 = 0x3C6EF372u, s11 = 0xA54FF53Au;
        uint s12 = (uint)counter, s13 = (uint)(counter >> 32), s14 = blockLen, s15 = flags;

        CompressCore(
            ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            blockWords[0], blockWords[1], blockWords[2], blockWords[3],
            blockWords[4], blockWords[5], blockWords[6], blockWords[7],
            blockWords[8], blockWords[9], blockWords[10], blockWords[11],
            blockWords[12], blockWords[13], blockWords[14], blockWords[15]);

        stateOut[0] = s0 ^ s8;
        stateOut[1] = s1 ^ s9;
        stateOut[2] = s2 ^ s10;
        stateOut[3] = s3 ^ s11;
        stateOut[4] = s4 ^ s12;
        stateOut[5] = s5 ^ s13;
        stateOut[6] = s6 ^ s14;
        stateOut[7] = s7 ^ s15;
        stateOut[8] = s8 ^ cv0;
        stateOut[9] = s9 ^ cv1;
        stateOut[10] = s10 ^ cv2;
        stateOut[11] = s11 ^ cv3;
        stateOut[12] = s12 ^ cv4;
        stateOut[13] = s13 ^ cv5;
        stateOut[14] = s14 ^ cv6;
        stateOut[15] = s15 ^ cv7;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CompressCore(
        ref uint s0, ref uint s1, ref uint s2, ref uint s3,
        ref uint s4, ref uint s5, ref uint s6, ref uint s7,
        ref uint s8, ref uint s9, ref uint s10, ref uint s11,
        ref uint s12, ref uint s13, ref uint s14, ref uint s15,
        uint m0, uint m1, uint m2, uint m3,
        uint m4, uint m5, uint m6, uint m7,
        uint m8, uint m9, uint m10, uint m11,
        uint m12, uint m13, uint m14, uint m15)
    {
        // Round 0
        Round(ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);

        // Round 1
        Round(ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8);

        // Round 2
        Round(ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m3, m4, m10, m12, m13, m2, m7, m14, m6, m5, m9, m0, m11, m15, m8, m1);

        // Round 3
        Round(ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m10, m7, m12, m9, m14, m3, m13, m15, m4, m0, m11, m2, m5, m8, m1, m6);

        // Round 4
        Round(ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m12, m13, m9, m11, m15, m10, m14, m8, m7, m2, m5, m3, m0, m1, m6, m4);

        // Round 5
        Round(ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m9, m14, m11, m5, m8, m12, m15, m1, m13, m3, m0, m10, m2, m6, m4, m7);

        // Round 6
        Round(ref s0, ref s1, ref s2, ref s3, ref s4, ref s5, ref s6, ref s7,
            ref s8, ref s9, ref s10, ref s11, ref s12, ref s13, ref s14, ref s15,
            m11, m15, m5, m0, m1, m9, m8, m6, m14, m10, m2, m12, m3, m4, m7, m13);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Round(
        ref uint s0, ref uint s1, ref uint s2, ref uint s3,
        ref uint s4, ref uint s5, ref uint s6, ref uint s7,
        ref uint s8, ref uint s9, ref uint s10, ref uint s11,
        ref uint s12, ref uint s13, ref uint s14, ref uint s15,
        uint m0, uint m1, uint m2, uint m3,
        uint m4, uint m5, uint m6, uint m7,
        uint m8, uint m9, uint m10, uint m11,
        uint m12, uint m13, uint m14, uint m15)
    {
        // Column step
        G(ref s0, ref s4, ref s8, ref s12, m0, m1);
        G(ref s1, ref s5, ref s9, ref s13, m2, m3);
        G(ref s2, ref s6, ref s10, ref s14, m4, m5);
        G(ref s3, ref s7, ref s11, ref s15, m6, m7);

        // Diagonal step
        G(ref s0, ref s5, ref s10, ref s15, m8, m9);
        G(ref s1, ref s6, ref s11, ref s12, m10, m11);
        G(ref s2, ref s7, ref s8, ref s13, m12, m13);
        G(ref s3, ref s4, ref s9, ref s14, m14, m15);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(ref uint a, ref uint b, ref uint c, ref uint d, uint mx, uint my)
    {
        unchecked
        {
            a = a + b + mx;
            d = BitOperations.RotateRight(d ^ a, 16);
            c += d;
            b = BitOperations.RotateRight(b ^ c, 12);
            a = a + b + my;
            d = BitOperations.RotateRight(d ^ a, 8);
            c += d;
            b = BitOperations.RotateRight(b ^ c, 7);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReadWordsLittleEndian(ReadOnlySpan<byte> source, Span<uint> words)
    {
#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            ref var src = ref MemoryMarshal.GetReference(source);
            ref var dst = ref MemoryMarshal.GetReference(words);
            for (var i = 0; i < words.Length; i++)
            {
                Unsafe.Add(ref dst, i) = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref src, i * 4));
            }

            return;
        }
#endif
        for (var i = 0; i < words.Length; i++)
        {
            words[i] = BinaryHelpers.ReadUInt32LittleEndian(source, i * 4);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteWordsLittleEndian(ReadOnlySpan<uint> words, Span<byte> destination)
    {
#if NET8_0_OR_GREATER
        if (BitConverter.IsLittleEndian)
        {
            ref var src = ref MemoryMarshal.GetReference(words);
            ref var dst = ref MemoryMarshal.GetReference(destination);
            for (var i = 0; i < words.Length; i++)
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, i * 4), Unsafe.Add(ref src, i));
            }

            return;
        }
#endif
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
            Span<uint> completedCv = stackalloc uint[8];

            try
            {
                var offset = 0;
                while (offset < input.Length)
                {
                    if (CurrentChunkLength == ChunkSize)
                    {
                        // Finalize completed chunk and push/merge onto CV stack
                        var endFlags = baseFlags | FlagChunkEnd | (blocksCompressed == 0 ? FlagChunkStart : 0u);
                        chunkCv.AsSpan().CopyTo(completedCv);
                        CompressCvFromBytes(completedCv, block, chunkCounter, BlockSize, endFlags);

                        chunkCounter++;
                        var totalChunks = chunkCounter;

                        while ((totalChunks & 1UL) == 0UL)
                        {
                            stackCount--;
                            var leftCv = cvStack.AsSpan(stackCount * 8, 8);
                            leftCv.CopyTo(blockWords[..8]);
                            completedCv.CopyTo(blockWords.Slice(8, 8));
                            keyWords.AsSpan().CopyTo(completedCv);
                            CompressCv(completedCv, blockWords, 0UL, BlockSize, baseFlags | FlagParent);
                            totalChunks >>= 1;
                        }

                        completedCv.CopyTo(cvStack.AsSpan(stackCount * 8, 8));
                        stackCount++;

                        // Reset chunk state for next chunk
                        keyWords.CopyTo(chunkCv, 0);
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
                            var blockFlags = baseFlags | (blocksCompressed == 0 ? FlagChunkStart : 0u);
                            CompressCvFromBytes(chunkCv, block, chunkCounter, BlockSize, blockFlags);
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
                    ExtractRootOutput(chunkCv, blockWords, (uint)blockLen, chunkEndFlags, destination, state, outBlock);
                    return;
                }

                chunkCv.AsSpan().CopyTo(rightCv);
                CompressCv(rightCv, blockWords, chunkCounter, (uint)blockLen, chunkEndFlags);

                var remainingStack = stackCount;
                while (remainingStack > 1)
                {
                    remainingStack--;
                    var leftCv = cvStack.AsSpan(remainingStack * 8, 8);
                    leftCv.CopyTo(blockWords[..8]);
                    rightCv.CopyTo(blockWords.Slice(8, 8));
                    keyWords.AsSpan().CopyTo(rightCv);
                    CompressCv(rightCv, blockWords, 0UL, BlockSize, baseFlags | FlagParent);
                }

                cvStack.AsSpan(0, 8).CopyTo(blockWords[..8]);
                rightCv.CopyTo(blockWords.Slice(8, 8));
                ExtractRootOutput(keyWords, blockWords, BlockSize, baseFlags | FlagParent, destination, state, outBlock);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(paddedBlock);
                SecureMemoryOperations.SecureClear(blockWords);
                SecureMemoryOperations.SecureClear(state);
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
