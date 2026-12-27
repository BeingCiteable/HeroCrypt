using HeroCrypt.Primitives.Common;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
#if NET5_0_OR_GREATER
using System.Runtime.Intrinsics.X86;
#endif
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.ChaCha20;

/// <summary>
/// High-performance ChaCha20 stream cipher implementation
/// Implements RFC 8439 with SIMD optimizations when available
/// </summary>
internal sealed class ChaCha20Core
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the ChaCha20Core class
    /// </summary>
    /// <param name="policy">Security policy options</param>
    public ChaCha20Core(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// ChaCha20 constants "expand 32-byte k"
    /// </summary>
    private static readonly uint[] Constants = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

    /// <summary>
    /// Key size in bytes
    /// </summary>
    public const int KEY_SIZE = 32;

    /// <summary>
    /// Nonce size in bytes
    /// </summary>
    public const int NONCE_SIZE = 12;

    /// <summary>
    /// Block size in bytes
    /// </summary>
    public const int BLOCK_SIZE = 64;

    /// <summary>
    /// Checks if hardware acceleration is available
    /// </summary>
    public bool IsHardwareAccelerated =>
#if NET5_0_OR_GREATER
        Avx2.IsSupported;
#else
        false;
#endif

    /// <summary>
    /// Encrypts or decrypts data using ChaCha20
    /// </summary>
    /// <param name="output">Output buffer</param>
    /// <param name="input">Input buffer</param>
    /// <param name="key">32-byte key</param>
    /// <param name="nonce">12-byte nonce</param>
    /// <param name="counter">Initial counter value</param>
    public void Transform(Span<byte> output, ReadOnlySpan<byte> input, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce, uint counter = 0)
    {
        TransformStatic(output, input, key, nonce, counter);
    }

    /// <summary>
    /// Stateless zero-allocation ChaCha20 stream transform.
    /// </summary>
    /// <param name="output">Output buffer</param>
    /// <param name="input">Input buffer</param>
    /// <param name="key">32-byte key</param>
    /// <param name="nonce">12-byte nonce</param>
    /// <param name="counter">Initial counter value</param>
    internal static void TransformStatic(Span<byte> output, ReadOnlySpan<byte> input, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce, uint counter = 0)
    {
        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }
        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes", nameof(nonce));
        }
        if (output.Length < input.Length)
        {
            throw new ArgumentException("Output buffer too small", nameof(output));
        }

        // Preflight the entire request before touching the caller's output. The
        // last allowed IETF ChaCha20 block uses counter uint.MaxValue; wrapping
        // would reuse counter 0 with the same key and nonce.
        if (!input.IsEmpty && counter + (ulong)((input.Length - 1) / BLOCK_SIZE) > uint.MaxValue)
        {
            throw new CryptographicException("ChaCha20 counter overflow: requested input exceeds the remaining counter space.");
        }

        // Hoist all stackalloc buffers outside loops and wipe on normal and exceptional exits.
        Span<uint> state = stackalloc uint[16];
        Span<uint> workingState = stackalloc uint[16];
        Span<byte> keystream = stackalloc byte[BLOCK_SIZE];
        try
        {
            InitializeState(state, key, nonce, counter);

            int inputOffset = 0;
            int outputOffset = 0;
            int remaining = input.Length;

            // Process full 64-byte blocks
            while (remaining >= BLOCK_SIZE)
            {
                GenerateKeystreamCore(keystream, state, workingState);

                var inSlice = input.Slice(inputOffset, BLOCK_SIZE);
                var outSlice = output.Slice(outputOffset, BLOCK_SIZE);
                for (int i = 0; i < BLOCK_SIZE; i++)
                {
                    outSlice[i] = (byte)(inSlice[i] ^ keystream[i]);
                }

                inputOffset += BLOCK_SIZE;
                outputOffset += BLOCK_SIZE;
                remaining -= BLOCK_SIZE;

                // The last counter value is valid for the final block. Only
                // advance when another block still needs processing.
                if (remaining > 0)
                {
                    IncrementCounter(state, 1);
                }
            }

            // Process final partial block
            if (remaining > 0)
            {
                GenerateKeystreamCore(keystream, state, workingState);
                for (int i = 0; i < remaining; i++)
                {
                    output[outputOffset + i] = (byte)(input[inputOffset + i] ^ keystream[i]);
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(keystream);
            SecureMemoryOperations.SecureClear(workingState);
            SecureMemoryOperations.SecureClear(state);
        }
    }

    /// <summary>
    /// Generates a single 64-byte ChaCha20 keystream block for the given key, nonce, and counter.
    /// Used for RFC 8439 Poly1305 one-time key derivation (counter = 0).
    /// </summary>
    internal static void GenerateBlock(Span<byte> output, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter = 0)
    {
        if (output.Length < BLOCK_SIZE)
        {
            throw new ArgumentException($"Output must be at least {BLOCK_SIZE} bytes", nameof(output));
        }
        if (key.Length != KEY_SIZE)
        {
            throw new ArgumentException($"Key must be {KEY_SIZE} bytes", nameof(key));
        }
        if (nonce.Length != NONCE_SIZE)
        {
            throw new ArgumentException($"Nonce must be {NONCE_SIZE} bytes", nameof(nonce));
        }

        Span<uint> state = stackalloc uint[16];
        Span<uint> workingState = stackalloc uint[16];
        try
        {
            InitializeState(state, key, nonce, counter);
            GenerateKeystreamCore(output, state, workingState);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(workingState);
            SecureMemoryOperations.SecureClear(state);
        }
    }

    /// <summary>
    /// Generates a keystream block
    /// </summary>
    /// <param name="output">64-byte output buffer</param>
    /// <param name="state">ChaCha20 state</param>
    public void GenerateKeystream(Span<byte> output, ReadOnlySpan<uint> state)
    {
        if (output.Length < BLOCK_SIZE)
        {
            throw new ArgumentException($"Output must be at least {BLOCK_SIZE} bytes", nameof(output));
        }

        // Reject malformed state before any output changes.
        if (state.Length != 16)
        {
            throw new ArgumentException("State must contain exactly 16 words", nameof(state));
        }

        Span<uint> workingState = stackalloc uint[16];
        try
        {
            GenerateKeystreamCore(output, state, workingState);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(workingState);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void GenerateKeystreamCore(Span<byte> output, ReadOnlySpan<uint> state, Span<uint> workingState)
    {
        state.CopyTo(workingState);

        // Perform 20 rounds (10 double rounds)
        ChaChaUtils.DoubleRound(workingState);

        // Add initial state
        for (int i = 0; i < 16; i++)
        {
            workingState[i] += state[i];
        }

        // Convert to bytes
        for (int i = 0; i < 16; i++)
        {
            uint value = workingState[i];
            output[i * 4] = (byte)value;
            output[(i * 4) + 1] = (byte)(value >> 8);
            output[(i * 4) + 2] = (byte)(value >> 16);
            output[(i * 4) + 3] = (byte)(value >> 24);
        }
    }

    /// <summary>
    /// Initializes ChaCha20 state
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void InitializeState(Span<uint> state, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter)
    {
        // constants
        state[0] = Constants[0];
        state[1] = Constants[1];
        state[2] = Constants[2];
        state[3] = Constants[3];

        // Key
        for (int i = 0; i < 8; i++)
        {
            state[4 + i] =
                key[i * 4] |
                ((uint)key[(i * 4) + 1] << 8) |
                ((uint)key[(i * 4) + 2] << 16) |
                ((uint)key[(i * 4) + 3] << 24);
        }

        // Counter
        state[12] = counter;

        // Nonce
        for (int i = 0; i < 3; i++)
        {
            state[13 + i] =
                nonce[i * 4] |
                ((uint)nonce[(i * 4) + 1] << 8) |
                ((uint)nonce[(i * 4) + 2] << 16) |
                ((uint)nonce[(i * 4) + 3] << 24);
        }
    }

    /// <summary>
    /// Increments the counter in the state with overflow detection
    /// </summary>
    /// <exception cref="CryptographicException">Thrown when counter would overflow and cause keystream reuse</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void IncrementCounter(Span<uint> state, uint increment)
    {
        // Check for counter overflow to prevent keystream reuse (catastrophic security failure)
        // ChaCha20 counter is 32-bit, wrapping would cause same keystream to be generated
        var currentCounter = state[12];
        if (currentCounter > uint.MaxValue - increment)
        {
            throw new CryptographicException(
                "ChaCha20 counter overflow: cannot encrypt more than 256GB with a single key/nonce pair.");
        }
        state[12] = currentCounter + increment;
    }

    /// <summary>
    /// Seeks to a specific position in the stream
    /// </summary>
    /// <param name="state">ChaCha20 state</param>
    /// <param name="position">Position in bytes</param>
    public void Seek(Span<uint> state, long position)
    {
#if NETSTANDARD
        if (position < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(position));
        }
#else
        ArgumentOutOfRangeException.ThrowIfNegative(position);
#endif

        long blockNumber = position / BLOCK_SIZE;
        if (blockNumber > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(position), "Position exceeds the 32-bit ChaCha20 counter space.");
        }

        state[12] = (uint)blockNumber;
    }

    /// <summary>
    /// Gets the current position in the stream
    /// </summary>
    /// <param name="state">ChaCha20 state</param>
    /// <returns>Position in bytes</returns>
    public long GetPosition(ReadOnlySpan<uint> state)
    {
        return (long)state[12] * BLOCK_SIZE;
    }
}
