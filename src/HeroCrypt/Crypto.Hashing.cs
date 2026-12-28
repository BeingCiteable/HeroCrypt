using System.Runtime.CompilerServices;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Blake2b;
using HeroCrypt.Security;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class Crypto
{
    /// <summary>
    /// Attempts to compute the SHA-224 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <remarks>
    /// SHA-224 is blocked under <see cref="SecurityLevel.Strict"/> policy.
    /// </remarks>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 28-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 28; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha224(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha224(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the SHA-256 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha256(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the SHA-384 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 48-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 48; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha384(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha384(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the SHA-512 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 64-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 64; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha512(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha512(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the SHA-512/256 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha512_256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha512_256(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the SHA3-256 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha3_256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha3_256(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the SHA3-384 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 48-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 48; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha3_384(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha3_384(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the SHA3-512 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 64-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 64; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashSha3_512(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeSha3_512(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Computes SHAKE128 extendable output filling the entire <paramref name="destination"/> span with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The non-empty buffer to fill with SHAKE128 output.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <c>destination.Length</c>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was non-empty; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryShake128(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeShake128(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute <paramref name="outputLength"/> bytes of SHAKE128 extendable output into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the SHAKE128 output.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryShake128(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeShake128(data, destination, outputLength, out bytesWritten, policy);

    /// <summary>
    /// Computes SHAKE256 extendable output filling the entire <paramref name="destination"/> span with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The non-empty buffer to fill with SHAKE256 output.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <c>destination.Length</c>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was non-empty; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryShake256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeShake256(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute <paramref name="outputLength"/> bytes of SHAKE256 extendable output into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the SHAKE256 output.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="outputLength"/> is not positive.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryShake256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeShake256(data, destination, outputLength, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute the RIPEMD-160 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <remarks>
    /// RIPEMD-160 is blocked under <see cref="SecurityLevel.Strict"/> and <see cref="SecurityLevel.Compliance"/> policies.
    /// </remarks>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 20-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 20; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashRipemd160(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeRipemd160(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Computes a BLAKE2b hash (RFC 7693) directly into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The destination buffer to receive the hash digest.</param>
    /// <param name="bytesWritten">
    /// When this method returns, contains the number of bytes written to <paramref name="destination"/>,
    /// or <c>0</c> if <paramref name="destination"/> is smaller than <paramref name="outputLength"/>.
    /// </param>
    /// <param name="outputLength">The desired digest length in bytes (1-64, default: 64).</param>
    /// <param name="key">Optional key for keyed hashing / MAC mode (0-64 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 16 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 16 bytes).</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if the digest was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    /// <exception cref="SecurityPolicyException">Thrown when BLAKE2b is disallowed by the active <see cref="SecurityPolicy"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="outputLength"/>, <paramref name="key"/>, <paramref name="salt"/>, or <paramref name="personalization"/> is invalid.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashBlake2b(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = CryptoAead.Blake2bDefaultHashSize,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default,
        SecurityPolicyOptions? policy = null)
        => Blake2bCore.TryComputeHashStatic(
            data,
            destination,
            out bytesWritten,
            outputLength,
            key,
            salt,
            personalization,
            policy);

    /// <summary>
    /// Attempts to compute the BLAKE2s-256 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashBlake2s256(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeBlake2s256(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Computes a BLAKE2s hash (RFC 7693) directly into a caller-provided buffer with zero heap allocations.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="destination">The destination buffer to receive the hash digest.</param>
    /// <param name="bytesWritten">
    /// When this method returns, contains the number of bytes written to <paramref name="destination"/>,
    /// or <c>0</c> if <paramref name="destination"/> is smaller than <paramref name="outputLength"/>.
    /// </param>
    /// <param name="outputLength">The desired digest length in bytes (1-32, default: 32).</param>
    /// <param name="key">Optional key for keyed hashing / MAC mode (0-32 bytes).</param>
    /// <param name="salt">Optional salt value (must be empty or exactly 8 bytes).</param>
    /// <param name="personalization">Optional personalization value (must be empty or exactly 8 bytes).</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if the digest was written to <paramref name="destination"/>; <see langword="false"/> if <paramref name="destination"/> is too small.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashBlake2s(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = CryptoHashing.Blake2s256DigestSize,
        ReadOnlySpan<byte> key = default,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> personalization = default,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeBlake2s(
            data,
            destination,
            out bytesWritten,
            outputLength,
            key,
            salt,
            personalization,
            policy);

    /// <summary>
    /// Attempts to compute the default 32-byte BLAKE3 digest of <paramref name="data"/> into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the 32-byte digest.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives 32; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashBlake3(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeBlake3(data, destination, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute <paramref name="outputLength"/> bytes of BLAKE3 extendable output (XOF)
    /// into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="data">The input bytes to hash.</param>
    /// <param name="destination">The buffer to receive the BLAKE3 output.</param>
    /// <param name="outputLength">The desired positive output length in bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashBlake3(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        int outputLength,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeBlake3(data, destination, outputLength, out bytesWritten, policy);

    /// <summary>
    /// Attempts to compute a keyed BLAKE3 MAC into <paramref name="destination"/> with zero heap allocations.
    /// </summary>
    /// <param name="key">The 32-byte secret key.</param>
    /// <param name="data">The input bytes to authenticate.</param>
    /// <param name="destination">The buffer to receive the keyed output.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="outputLength">The desired positive output length in bytes (default: 32).</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryHashBlake3Keyed(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = CryptoHashing.Blake3DigestSize,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryComputeBlake3Keyed(key, data, destination, out bytesWritten, outputLength, policy);

    /// <summary>
    /// Attempts to derive key material using BLAKE3 derive-key mode from UTF-8 context bytes with zero heap allocations.
    /// </summary>
    /// <param name="context">The UTF-8 encoded application-specific context bytes.</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="destination">The buffer to receive the derived key bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="outputLength">The desired positive output length in bytes (default: 32).</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDeriveBlake3Key(
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> keyMaterial,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = CryptoHashing.Blake3DigestSize,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryDeriveBlake3Key(context, keyMaterial, destination, out bytesWritten, outputLength, policy);

    /// <summary>
    /// Attempts to derive key material using BLAKE3 derive-key mode from a context string.
    /// </summary>
    /// <param name="context">The application-specific context string.</param>
    /// <param name="keyMaterial">The input key material.</param>
    /// <param name="destination">The buffer to receive the derived key bytes.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, receives <paramref name="outputLength"/>; otherwise, 0.</param>
    /// <param name="outputLength">The desired positive output length in bytes (default: 32).</param>
    /// <param name="policy">Optional security policy override. If <see langword="null"/>, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="destination"/> was large enough; otherwise, <see langword="false"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryDeriveBlake3Key(
        string context,
        ReadOnlySpan<byte> keyMaterial,
        Span<byte> destination,
        out int bytesWritten,
        int outputLength = CryptoHashing.Blake3DigestSize,
        SecurityPolicyOptions? policy = null)
        => CryptoHashing.TryDeriveBlake3Key(context, keyMaterial, destination, out bytesWritten, outputLength, policy);
}
