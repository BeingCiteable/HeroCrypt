using System.Buffers;
using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Common;

#if !NETSTANDARD

/// <summary>
/// Balloon Hashing implementation.
/// A memory-hard password hashing function resistant to cache-timing attacks.
///
/// Based on "Balloon Hashing: A Memory-Hard Function Providing Provable
/// Protection Against Sequential Attacks" by Dan Boneh, Henry Corrigan-Gibbs, and Stuart Schechter.
/// </summary>
public static class BalloonHashing
{
    /// <summary>
    /// Minimum space cost (memory usage in blocks).
    /// </summary>
    public const int MIN_SPACE_COST = 1;

    /// <summary>
    /// Maximum space cost (memory usage in blocks) enforced to prevent denial of service.
    /// </summary>
    public const int MAX_SPACE_COST = 1_048_576;

    /// <summary>
    /// Minimum time cost (mixing rounds).
    /// </summary>
    public const int MIN_TIME_COST = 1;

    /// <summary>
    /// Maximum time cost (mixing rounds) enforced to prevent denial of service.
    /// </summary>
    public const int MAX_TIME_COST = 10_000;

    /// <summary>
    /// Minimum number of pseudorandom dependencies (delta) per block per round.
    /// </summary>
    public const int MIN_DELTA = 1;

    /// <summary>
    /// Default number of pseudorandom dependencies (delta) per block per round per the BCGS paper.
    /// </summary>
    public const int DEFAULT_DELTA = 3;

    /// <summary>
    /// Maximum number of pseudorandom dependencies (delta) enforced to prevent denial of service.
    /// </summary>
    public const int MAX_DELTA = 64;

    /// <summary>
    /// Default space cost in blocks.
    /// </summary>
    public const int DEFAULT_SPACE_COST = 16;

    /// <summary>
    /// Default time cost in rounds.
    /// </summary>
    public const int DEFAULT_TIME_COST = 20;

    /// <summary>
    /// Default output length in bytes.
    /// </summary>
    public const int DEFAULT_OUTPUT_LENGTH = 32;

    /// <summary>
    /// Maximum output length in bytes enforced to prevent denial of service.
    /// </summary>
    public const int MAX_OUTPUT_LENGTH = 1024 * 1024;

    /// <summary>
    /// Maximum buffer memory usage in bytes (128 MiB) enforced to prevent denial of service.
    /// </summary>
    public const long DEFAULT_MAX_MEMORY = 128L * 1024 * 1024;

    /// <summary>
    /// Computes Balloon hash of a password using the default delta parameter.
    /// Preserved for binary and reflection compatibility with earlier signatures.
    /// </summary>
    /// <param name="password">Password to hash.</param>
    /// <param name="salt">Salt (recommended: 16+ bytes).</param>
    /// <param name="spaceCost">Space cost (memory usage in blocks).</param>
    /// <param name="timeCost">Time cost (number of mixing rounds).</param>
    /// <param name="outputLength">Output hash length in bytes.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    /// <returns>Derived hash.</returns>
    public static byte[] Hash(
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        int spaceCost,
        int timeCost,
        int outputLength,
        HashAlgorithmName? hashAlgorithm) =>
        Hash(password, salt, SecurityPolicy.CurrentPolicy, spaceCost, timeCost, outputLength, hashAlgorithm, DEFAULT_DELTA);

    /// <summary>
    /// Computes Balloon hash of a password.
    /// </summary>
    /// <param name="password">Password to hash.</param>
    /// <param name="salt">Salt (recommended: 16+ bytes).</param>
    /// <param name="spaceCost">Space cost (memory usage in blocks).</param>
    /// <param name="timeCost">Time cost (number of mixing rounds).</param>
    /// <param name="outputLength">Output hash length in bytes.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    /// <param name="delta">Number of pseudorandom dependencies per block per round (default: 3 per BCGS paper).</param>
    /// <returns>Derived hash.</returns>
    public static byte[] Hash(
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        int spaceCost = DEFAULT_SPACE_COST,
        int timeCost = DEFAULT_TIME_COST,
        int outputLength = DEFAULT_OUTPUT_LENGTH,
        HashAlgorithmName? hashAlgorithm = null,
        int delta = DEFAULT_DELTA) =>
        Hash(password, salt, SecurityPolicy.CurrentPolicy, spaceCost, timeCost, outputLength, hashAlgorithm, delta);

    /// <summary>
    /// Computes a Balloon hash under an explicit security policy.
    /// </summary>
    /// <param name="password">Password to hash.</param>
    /// <param name="salt">Salt.</param>
    /// <param name="policy">Security policy for cryptographic validation.</param>
    /// <param name="spaceCost">Space cost in blocks.</param>
    /// <param name="timeCost">Number of mixing rounds.</param>
    /// <param name="outputLength">Output hash length in bytes.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    /// <param name="delta">Number of pseudorandom dependencies per block per round (default: 3 per BCGS paper).</param>
    /// <returns>Derived hash.</returns>
    public static byte[] Hash(
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        SecurityPolicyOptions policy,
        int spaceCost = DEFAULT_SPACE_COST,
        int timeCost = DEFAULT_TIME_COST,
        int outputLength = DEFAULT_OUTPUT_LENGTH,
        HashAlgorithmName? hashAlgorithm = null,
        int delta = DEFAULT_DELTA)
    {
        ArgumentHelper.ThrowIfNull(policy);
        policy.ValidateKdf("BALLOON");

        var algo = hashAlgorithm ?? HashAlgorithmName.SHA256;
        policy.ValidateHash(algo.Name ?? "Unknown");
        var hashLength = HashAlgorithmHelper.GetHashLength(algo);

        ValidateParameters(spaceCost, timeCost, outputLength, delta, hashLength);

        var buffer = new byte[spaceCost][];
        try
        {
            ulong counter = 0;

            // Step 1: Expand input into buffer
            Expand(buffer, password, salt, algo, ref counter);

            // Step 2: Mix buffer contents (timeCost rounds, delta random edges per block)
            for (var t = 0; t < timeCost; t++)
            {
                Mix(buffer, t, delta, algo, ref counter);
            }

            // Step 3: Extract output
            return Extract(buffer, outputLength, algo);
        }
        finally
        {
            foreach (var block in buffer)
            {
                if (block != null)
                {
                    SecureMemoryOperations.SecureClear(block);
                }
            }
        }
    }

    /// <summary>
    /// Computes Balloon hash with string password and generates random salt.
    /// </summary>
    /// <param name="password">Password string.</param>
    /// <param name="spaceCost">Space cost.</param>
    /// <param name="timeCost">Time cost.</param>
    /// <param name="outputLength">Output length.</param>
    /// <param name="delta">Number of pseudorandom dependencies per block per round (default: 3 per BCGS paper).</param>
    /// <returns>Hash with embedded salt (first 16 bytes are salt).</returns>
    public static byte[] HashWithRandomSalt(
        string password,
        int spaceCost = DEFAULT_SPACE_COST,
        int timeCost = DEFAULT_TIME_COST,
        int outputLength = DEFAULT_OUTPUT_LENGTH,
        int delta = DEFAULT_DELTA)
    {
        var passwordBytes = System.Text.Encoding.UTF8.GetBytes(password);
        var salt = new byte[16];

        SecureRandomNumberGenerator.Fill(salt);

        try
        {
            var hash = Hash(passwordBytes, salt, spaceCost, timeCost, outputLength, delta: delta);

            // Prepend salt to hash
            var result = new byte[salt.Length + hash.Length];
            salt.CopyTo(result, 0);
            hash.CopyTo(result, salt.Length);

            SecureMemoryOperations.SecureClear(hash);
            return result;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(passwordBytes);
            SecureMemoryOperations.SecureClear(salt);
        }
    }

    /// <summary>
    /// Verifies a password against a hash.
    /// </summary>
    /// <param name="password">Password to verify.</param>
    /// <param name="hashWithSalt">Hash with embedded salt (from HashWithRandomSalt).</param>
    /// <param name="spaceCost">Space cost used during hashing.</param>
    /// <param name="timeCost">Time cost used during hashing.</param>
    /// <param name="delta">Number of pseudorandom dependencies per block per round (default: 3 per BCGS paper).</param>
    /// <returns>True if password matches.</returns>
    public static bool Verify(
        string password,
        byte[] hashWithSalt,
        int spaceCost = DEFAULT_SPACE_COST,
        int timeCost = DEFAULT_TIME_COST,
        int delta = DEFAULT_DELTA)
    {
        if (hashWithSalt.Length < 16)
        {
            throw new ArgumentException("Hash too short to contain salt", nameof(hashWithSalt));
        }

        var passwordBytes = System.Text.Encoding.UTF8.GetBytes(password);
        var salt = hashWithSalt.AsSpan(0, 16);
        var expectedHash = hashWithSalt.AsSpan(16);

        try
        {
            var computedHash = Hash(passwordBytes, salt, spaceCost, timeCost, expectedHash.Length, delta: delta);

            var result = SecureMemoryOperations.ConstantTimeEquals(computedHash, expectedHash);

            SecureMemoryOperations.SecureClear(computedHash);
            return result;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(passwordBytes);
        }
    }

    /// <summary>
    /// Expand: Initialize buffer from password and salt per BCGS Algorithm 1.
    /// buf[0] = H(cnt++, password, salt)
    /// buf[m] = H(cnt++, buf[m - 1])
    /// </summary>
    private static void Expand(byte[][] buffer, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, HashAlgorithmName algo, ref ulong counter)
    {
        var spaceCost = buffer.Length;
        var initialLength = 8 + password.Length + salt.Length;
        var initialBuffer = ArrayPool<byte>.Shared.Rent(initialLength);

        try
        {
            var input = initialBuffer.AsSpan(0, initialLength);
            BinaryHelpers.WriteUInt64LittleEndian(input[..8], counter++);
            password.CopyTo(input[8..]);
            salt.CopyTo(input[(8 + password.Length)..]);
            buffer[0] = ComputeHash(input, algo);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(initialBuffer, clearArray: true);
        }

        if (spaceCost <= 1)
        {
            return;
        }

        var blockLength = buffer[0].Length;
        var chainLength = 8 + blockLength;
        var chainBuffer = ArrayPool<byte>.Shared.Rent(chainLength);

        try
        {
            var input = chainBuffer.AsSpan(0, chainLength);
            for (var m = 1; m < spaceCost; m++)
            {
                BinaryHelpers.WriteUInt64LittleEndian(input[..8], counter++);
                buffer[m - 1].CopyTo(input[8..]);
                buffer[m] = ComputeHash(input, algo);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chainBuffer, clearArray: true);
        }
    }

    /// <summary>
    /// Mix: Perform one mixing round per BCGS Algorithm 1 with delta pseudorandom dependencies.
    /// </summary>
    private static void Mix(byte[][] buffer, int round, int delta, HashAlgorithmName algo, ref ulong counter)
    {
        var spaceCost = buffer.Length;
        var blockLength = buffer[0].Length;
        var inputLength = 8 + blockLength + blockLength;
        var inputBuffer = ArrayPool<byte>.Shared.Rent(inputLength);
        Span<byte> indexInput = stackalloc byte[8 + 8 + 8 + 8]; // cnt || round || m || i (all LE64)

        try
        {
            var input = inputBuffer.AsSpan(0, inputLength);

            for (var m = 0; m < spaceCost; m++)
            {
                // Compute prev = (m - 1) mod spaceCost
                var prev = (m == 0) ? spaceCost - 1 : m - 1;

                // Step 2a: buffer[m] = H(cnt++, buffer[prev], buffer[m])
                BinaryHelpers.WriteUInt64LittleEndian(input[..8], counter++);
                buffer[prev].CopyTo(input[8..]);
                buffer[m].CopyTo(input[(8 + blockLength)..]);

                var newValue = ComputeHash(input, algo);
                SecureMemoryOperations.SecureClear(buffer[m]);
                buffer[m] = newValue;

                // Step 2b: Hash in delta pseudorandom blocks using explicit little-endian unsigned modulo.
                for (var i = 0; i < delta; i++)
                {
                    BinaryHelpers.WriteUInt64LittleEndian(indexInput[..8], counter++);
                    BinaryHelpers.WriteUInt64LittleEndian(indexInput.Slice(8, 8), (ulong)round);
                    BinaryHelpers.WriteUInt64LittleEndian(indexInput.Slice(16, 8), (ulong)m);
                    BinaryHelpers.WriteUInt64LittleEndian(indexInput.Slice(24, 8), (ulong)i);

                    var idxBlock = ComputeHash(indexInput, algo);
                    int other;
                    try
                    {
                        // Unsigned little-endian modulo avoids Math.Abs(int.MinValue) overflow and host endianness.
                        other = (int)(BinaryHelpers.ReadUInt64LittleEndian(idxBlock.AsSpan(0, 8)) % (ulong)spaceCost);
                    }
                    finally
                    {
                        SecureMemoryOperations.SecureClear(idxBlock);
                    }

                    BinaryHelpers.WriteUInt64LittleEndian(input[..8], counter++);
                    buffer[m].CopyTo(input[8..]);
                    buffer[other].CopyTo(input[(8 + blockLength)..]);

                    newValue = ComputeHash(input, algo);
                    SecureMemoryOperations.SecureClear(buffer[m]);
                    buffer[m] = newValue;
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(indexInput);
            ArrayPool<byte>.Shared.Return(inputBuffer, clearArray: true);
        }
    }

    /// <summary>
    /// Extract: Generate final output from buffer.
    /// </summary>
    private static byte[] Extract(byte[][] buffer, int outputLength, HashAlgorithmName algo)
    {
        var lastBlock = buffer[^1];
        var ownsLastBlock = false;

        if (outputLength <= lastBlock.Length)
        {
            var output = new byte[outputLength];
            Array.Copy(lastBlock, output, outputLength);
            return output;
        }

        // If output length exceeds hash length, chain-derive additional bytes.
        var result = new byte[outputLength];
        var pos = 0;

        try
        {
            while (pos < outputLength)
            {
                var chunk = ComputeHash(lastBlock, algo);
                var toCopy = Math.Min(chunk.Length, outputLength - pos);
                Array.Copy(chunk, 0, result, pos, toCopy);
                pos += toCopy;

                if (pos < outputLength)
                {
                    if (ownsLastBlock)
                    {
                        SecureMemoryOperations.SecureClear(lastBlock);
                    }

                    lastBlock = chunk;
                    ownsLastBlock = true;
                }
                else
                {
                    SecureMemoryOperations.SecureClear(chunk);
                }
            }

            return result;
        }
        finally
        {
            if (ownsLastBlock)
            {
                SecureMemoryOperations.SecureClear(lastBlock);
            }
        }
    }

    /// <summary>
    /// Computes hash of input using specified algorithm.
    /// </summary>
    private static byte[] ComputeHash(ReadOnlySpan<byte> input, HashAlgorithmName algo)
    {
        if (algo == HashAlgorithmName.SHA256)
        {
            return ComputeHashSha256(input);
        }
        if (algo == HashAlgorithmName.SHA512)
        {
            return ComputeHashSha512(input);
        }
        if (algo == HashAlgorithmName.SHA384)
        {
            return ComputeHashSha384(input);
        }

        throw new NotSupportedException($"Hash algorithm {algo.Name} not supported");
    }

    private static byte[] ComputeHashSha256(ReadOnlySpan<byte> input)
    {
#if NETSTANDARD
        using var sha = SHA256.Create();
        return sha.ComputeHash(input.ToArray());
#else
        return SHA256.HashData(input);
#endif
    }

    private static byte[] ComputeHashSha512(ReadOnlySpan<byte> input)
    {
#if NETSTANDARD
        using var sha = SHA512.Create();
        return sha.ComputeHash(input.ToArray());
#else
        return SHA512.HashData(input);
#endif
    }

    private static byte[] ComputeHashSha384(ReadOnlySpan<byte> input)
    {
#if NETSTANDARD
        using var sha = SHA384.Create();
        return sha.ComputeHash(input.ToArray());
#else
        return SHA384.HashData(input);
#endif
    }

    /// <summary>
    /// Validates parameters including resource upper bounds to prevent DoS.
    /// </summary>
    private static void ValidateParameters(int spaceCost, int timeCost, int outputLength, int delta, int hashLength)
    {
        if (spaceCost < MIN_SPACE_COST || spaceCost > MAX_SPACE_COST)
        {
            throw new ArgumentException($"Space cost must be between {MIN_SPACE_COST} and {MAX_SPACE_COST}", nameof(spaceCost));
        }

        var requiredMemory = (long)spaceCost * hashLength;
        if (requiredMemory > DEFAULT_MAX_MEMORY)
        {
            throw new ArgumentException($"Space cost requires too much memory: {requiredMemory} bytes (max: {DEFAULT_MAX_MEMORY})", nameof(spaceCost));
        }

        if (timeCost < MIN_TIME_COST || timeCost > MAX_TIME_COST)
        {
            throw new ArgumentException($"Time cost must be between {MIN_TIME_COST} and {MAX_TIME_COST}", nameof(timeCost));
        }

        if (delta < MIN_DELTA || delta > MAX_DELTA)
        {
            throw new ArgumentException($"Delta must be between {MIN_DELTA} and {MAX_DELTA}", nameof(delta));
        }

        if (outputLength <= 0 || outputLength > MAX_OUTPUT_LENGTH)
        {
            throw new ArgumentException($"Output length must be between 1 and {MAX_OUTPUT_LENGTH}", nameof(outputLength));
        }
    }

    /// <summary>
    /// Gets information about Balloon Hashing.
    /// </summary>
    public static string GetInfo()
    {
        return $"Balloon Hashing - Memory-hard password hashing function. " +
               $"Default space cost: {DEFAULT_SPACE_COST} blocks, time cost: {DEFAULT_TIME_COST} rounds, delta: {DEFAULT_DELTA}. " +
               $"Resistant to cache-timing attacks and parallel attacks.";
    }

    /// <summary>
    /// Gets recommended parameters for security level.
    /// </summary>
    /// <param name="level">Security level (1-5, where 5 is highest).</param>
    /// <returns>Tuple of (spaceCost, timeCost).</returns>
    public static (int spaceCost, int timeCost) GetRecommendedParameters(int level)
    {
        return level switch
        {
            1 => (8, 10),      // Fast: 8 blocks, 10 rounds
            2 => (16, 20),     // Balanced: 16 blocks, 20 rounds (default)
            3 => (32, 30),     // Secure: 32 blocks, 30 rounds
            4 => (64, 40),     // High: 64 blocks, 40 rounds
            5 => (128, 50),    // Maximum: 128 blocks, 50 rounds
            _ => throw new ArgumentException("Security level must be between 1 and 5", nameof(level))
        };
    }
}
#endif
