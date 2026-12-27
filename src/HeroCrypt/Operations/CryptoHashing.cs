#if NETSTANDARD2_0
using System.Buffers;
#endif
using System.Security.Cryptography;
using HeroCrypt.Primitives.Ripemd160;
using HeroCrypt.Primitives.Sha;
using HeroCrypt.Security;

namespace HeroCrypt.Operations;

/// <summary>
/// Stateless, lock-free, zero-allocation <see cref="Span{T}"/> hashing operations across
/// SHA-2, SHA-3, SHAKE, and RIPEMD-160 with full <see cref="SecurityPolicy"/> enforcement.
/// </summary>
/// <remarks>
/// <para>
/// Unlike fluent <see cref="HashBuilder"/> instances, methods on <see cref="CryptoHashing"/>
/// require no builder allocation, no internal locking, and write directly into caller-provided
/// <see cref="Span{T}"/> buffers.
/// </para>
/// <para>
/// SHA-3 and SHAKE automatically use hardware/OS-accelerated .NET implementations when supported
/// on the current platform, and seamlessly fall back to HeroCrypt's pure-managed zero-allocation
/// FIPS 202 Keccak sponge across all target frameworks (including <c>netstandard2.0</c>,
/// <c>netstandard2.1</c>, and macOS).
/// </para>
/// </remarks>
public static class CryptoHashing
{
    /// <summary>Digest length in bytes for SHA-256 (32 bytes).</summary>
    public const int Sha256DigestSize = 32;

    /// <summary>Digest length in bytes for SHA-384 (48 bytes).</summary>
    public const int Sha384DigestSize = 48;

    /// <summary>Digest length in bytes for SHA-512 (64 bytes).</summary>
    public const int Sha512DigestSize = 64;

    /// <summary>Digest length in bytes for SHA3-256 (32 bytes).</summary>
    public const int Sha3_256DigestSize = 32;

    /// <summary>Digest length in bytes for SHA3-384 (48 bytes).</summary>
    public const int Sha3_384DigestSize = 48;

    /// <summary>Digest length in bytes for SHA3-512 (64 bytes).</summary>
    public const int Sha3_512DigestSize = 64;

    /// <summary>Digest length in bytes for RIPEMD-160 (20 bytes).</summary>
    public const int Ripemd160DigestSize = Ripemd160Core.DigestSize;

    /// <summary>
    /// Attempts to compute the SHA-256 digest of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeSha256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHA-256");

#if NET8_0_OR_GREATER
        return SHA256.TryHashData(data, destination, out bytesWritten);
#elif NETSTANDARD2_1_OR_GREATER
        if (destination.Length < Sha256DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

        using var sha = SHA256.Create();
        return sha.TryComputeHash(data, destination, out bytesWritten);
#else
        return TryComputeNetStandard20Sha(data, destination, Sha256DigestSize, SHA256.Create, out bytesWritten);
#endif
    }

    /// <summary>
    /// Attempts to compute the SHA-384 digest of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 48-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 48; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeSha384(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHA-384");

#if NET8_0_OR_GREATER
        return SHA384.TryHashData(data, destination, out bytesWritten);
#elif NETSTANDARD2_1_OR_GREATER
        if (destination.Length < Sha384DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

        using var sha = SHA384.Create();
        return sha.TryComputeHash(data, destination, out bytesWritten);
#else
        return TryComputeNetStandard20Sha(data, destination, Sha384DigestSize, SHA384.Create, out bytesWritten);
#endif
    }

    /// <summary>
    /// Attempts to compute the SHA-512 digest of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 64-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 64; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeSha512(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHA-512");

#if NET8_0_OR_GREATER
        return SHA512.TryHashData(data, destination, out bytesWritten);
#elif NETSTANDARD2_1_OR_GREATER
        if (destination.Length < Sha512DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

        using var sha = SHA512.Create();
        return sha.TryComputeHash(data, destination, out bytesWritten);
#else
        return TryComputeNetStandard20Sha(data, destination, Sha512DigestSize, SHA512.Create, out bytesWritten);
#endif
    }

    /// <summary>
    /// Attempts to compute the SHA3-256 digest of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeSha3_256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHA3-256");

        if (destination.Length < Sha3_256DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

#if NET8_0_OR_GREATER
        if (SHA3_256.IsSupported)
        {
            return SHA3_256.TryHashData(data, destination, out bytesWritten);
        }
#endif
        KeccakCore.ComputeSha3_256(data, destination);
        bytesWritten = Sha3_256DigestSize;
        return true;
    }

    /// <summary>
    /// Attempts to compute the SHA3-384 digest of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 48-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 48; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeSha3_384(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHA3-384");

        if (destination.Length < Sha3_384DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

#if NET8_0_OR_GREATER
        if (SHA3_384.IsSupported)
        {
            return SHA3_384.TryHashData(data, destination, out bytesWritten);
        }
#endif
        KeccakCore.ComputeSha3_384(data, destination);
        bytesWritten = Sha3_384DigestSize;
        return true;
    }

    /// <summary>
    /// Attempts to compute the SHA3-512 digest of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 64-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 64; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeSha3_512(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHA3-512");

        if (destination.Length < Sha3_512DigestSize)
        {
            bytesWritten = 0;
            return false;
        }

#if NET8_0_OR_GREATER
        if (SHA3_512.IsSupported)
        {
            return SHA3_512.TryHashData(data, destination, out bytesWritten);
        }
#endif
        KeccakCore.ComputeSha3_512(data, destination);
        bytesWritten = Sha3_512DigestSize;
        return true;
    }

    /// <summary>
    /// Computes SHAKE128 output filling the entire <paramref name="destination"/> span.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The non-empty buffer to fill with SHAKE128 output.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <c>destination.Length</c>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was non-empty; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeShake128(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHAKE128");

        if (destination.IsEmpty)
        {
            bytesWritten = 0;
            return false;
        }

#if NET9_0_OR_GREATER
        if (Shake128.IsSupported)
        {
            Shake128.HashData(data, destination);
            bytesWritten = destination.Length;
            return true;
        }
#endif
        KeccakCore.ComputeShake128(data, destination);
        bytesWritten = destination.Length;
        return true;
    }

    /// <summary>
    /// Attempts to compute <paramref name="outputLength"/> bytes of SHAKE128 output into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the SHAKE128 output.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static bool TryComputeShake128(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHAKE128");

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        if (destination.Length < outputLength)
        {
            bytesWritten = 0;
            return false;
        }

        var target = destination[..outputLength];
#if NET9_0_OR_GREATER
        if (Shake128.IsSupported)
        {
            Shake128.HashData(data, target);
            bytesWritten = outputLength;
            return true;
        }
#endif
        KeccakCore.ComputeShake128(data, target);
        bytesWritten = outputLength;
        return true;
    }

    /// <summary>
    /// Computes SHAKE256 output filling the entire <paramref name="destination"/> span.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The non-empty buffer to fill with SHAKE256 output.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <c>destination.Length</c>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was non-empty; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeShake256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHAKE256");

        if (destination.IsEmpty)
        {
            bytesWritten = 0;
            return false;
        }

#if NET9_0_OR_GREATER
        if (Shake256.IsSupported)
        {
            Shake256.HashData(data, destination);
            bytesWritten = destination.Length;
            return true;
        }
#endif
        KeccakCore.ComputeShake256(data, destination);
        bytesWritten = destination.Length;
        return true;
    }

    /// <summary>
    /// Attempts to compute <paramref name="outputLength"/> bytes of SHAKE256 output into <paramref name="destination"/>.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the SHAKE256 output.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    public static bool TryComputeShake256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("SHAKE256");

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be positive.");
        }

        if (destination.Length < outputLength)
        {
            bytesWritten = 0;
            return false;
        }

        var target = destination[..outputLength];
#if NET9_0_OR_GREATER
        if (Shake256.IsSupported)
        {
            Shake256.HashData(data, target);
            bytesWritten = outputLength;
            return true;
        }
#endif
        KeccakCore.ComputeShake256(data, target);
        bytesWritten = outputLength;
        return true;
    }

    /// <summary>
    /// Attempts to compute the RIPEMD-160 digest of <paramref name="data"/> into <paramref name="destination"/>.
    /// </summary>
    /// <remarks>
    /// RIPEMD-160 is blocked under <see cref="SecurityLevel.Strict"/> and <see cref="SecurityLevel.Compliance"/> policies.
    /// </remarks>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 20-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 20; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    public static bool TryComputeRipemd160(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash("RIPEMD-160");
        return Ripemd160Core.TryHash(data, destination, out bytesWritten);
    }

#if NETSTANDARD2_0
    private static bool TryComputeNetStandard20Sha(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        int digestSize,
        Func<HashAlgorithm> createAlgorithm,
        out int bytesWritten)
    {
        if (destination.Length < digestSize)
        {
            bytesWritten = 0;
            return false;
        }

        using var sha = createAlgorithm();
        if (data.IsEmpty)
        {
            var emptyHash = sha.ComputeHash([]);
            emptyHash.CopyTo(destination);
            bytesWritten = digestSize;
            return true;
        }

        var rented = ArrayPool<byte>.Shared.Rent(data.Length);
        try
        {
            data.CopyTo(rented);
            var hash = sha.ComputeHash(rented, 0, data.Length);
            hash.CopyTo(destination);
            bytesWritten = digestSize;
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, data.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
    }
#endif
}
