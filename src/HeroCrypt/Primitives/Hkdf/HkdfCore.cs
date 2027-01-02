using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.Hkdf;

/// <summary>
/// HKDF (HMAC-based Key Derivation Function) implementation
/// RFC 5869 compliant implementation for extracting and expanding keys
/// </summary>
internal sealed class HkdfCore
{
    /// <summary>
    /// Maximum output key material length for HKDF-Expand
    /// </summary>
    public const int MAX_OUTPUT_LENGTH = 255 * 64; // 255 * hash_len for SHA-512

    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="HkdfCore"/> class with the specified security policy.
    /// </summary>
    /// <param name="policy">The security policy to use for validation. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public HkdfCore(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Performs HKDF key derivation (Extract + Expand)
    /// </summary>
    /// <param name="ikm">Input key material</param>
    /// <param name="salt">Salt value (optional, can be empty)</param>
    /// <param name="info">Application-specific context information (optional)</param>
    /// <param name="length">Length of output key material</param>
    /// <param name="hashAlgorithm">Hash algorithm to use</param>
    /// <returns>Derived key material</returns>
    public byte[] DeriveKey(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        int length,
        HashAlgorithmName hashAlgorithm) =>
        DeriveKeyStatic(ikm, salt, info, length, hashAlgorithm, policy);

    /// <summary>
    /// Stateless HKDF key derivation (Extract + Expand) returning a newly allocated array.
    /// </summary>
    internal static byte[] DeriveKeyStatic(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        int length,
        HashAlgorithmName hashAlgorithm,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        if (length <= 0)
        {
            throw new ArgumentException("Length must be positive", nameof(length));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (length > 255 * hashLength)
        {
            throw new ArgumentException($"Length too large for hash algorithm (max: {255 * hashLength})", nameof(length));
        }

        byte[] output = new byte[length];
        try
        {
            DeriveKeyInternal(ikm, salt, info, output, hashAlgorithm, hashLength);
            return output;
        }
        catch
        {
            SecureMemoryOperations.SecureClear(output.AsSpan());
            throw;
        }
    }

    /// <summary>
    /// Performs HKDF key derivation (Extract + Expand) directly into a caller-provided buffer.
    /// </summary>
    /// <param name="ikm">Input key material.</param>
    /// <param name="salt">Salt value (optional, can be empty).</param>
    /// <param name="info">Application-specific context information (optional).</param>
    /// <param name="output">Destination buffer whose length specifies the derived key length.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    public void DeriveKey(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        HashAlgorithmName hashAlgorithm) =>
        DeriveKeyStatic(ikm, salt, info, output, hashAlgorithm, policy);

    /// <summary>
    /// Stateless HKDF key derivation directly into a caller-provided buffer (0 B/op on .NET 8+).
    /// </summary>
    internal static void DeriveKeyStatic(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        HashAlgorithmName hashAlgorithm,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        if (output.IsEmpty)
        {
            throw new ArgumentException("Output buffer cannot be empty", nameof(output));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (output.Length > 255 * hashLength)
        {
            throw new ArgumentException($"Length too large for hash algorithm (max: {255 * hashLength})", nameof(output));
        }

        DeriveKeyInternal(ikm, salt, info, output, hashAlgorithm, hashLength);
    }

    /// <summary>
    /// Attempts to perform HKDF key derivation (Extract + Expand) directly into a caller-provided buffer.
    /// </summary>
    /// <param name="ikm">Input key material.</param>
    /// <param name="salt">Salt value (optional, can be empty).</param>
    /// <param name="info">Application-specific context information (optional).</param>
    /// <param name="output">Destination buffer for derived key material.</param>
    /// <param name="length">Desired output key length in bytes.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    /// <param name="bytesWritten">When this method returns true, contains the number of bytes written.</param>
    /// <returns>True if key derivation succeeded; false if the destination buffer is too small.</returns>
    public bool TryDeriveKey(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        int length,
        HashAlgorithmName hashAlgorithm,
        out int bytesWritten) =>
        TryDeriveKeyStatic(ikm, salt, info, output, length, hashAlgorithm, out bytesWritten, policy);

    /// <summary>
    /// Stateless attempt to perform HKDF key derivation directly into a caller-provided buffer (0 B/op on .NET 8+).
    /// </summary>
    internal static bool TryDeriveKeyStatic(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        int length,
        HashAlgorithmName hashAlgorithm,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        if (ikm.IsEmpty)
        {
            throw new ArgumentException("Input key material cannot be empty", nameof(ikm));
        }
        if (length <= 0)
        {
            throw new ArgumentException("Length must be positive", nameof(length));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (length > 255 * hashLength)
        {
            throw new ArgumentException($"Length too large for hash algorithm (max: {255 * hashLength})", nameof(length));
        }

        if (output.Length < length)
        {
            bytesWritten = 0;
            return false;
        }

        DeriveKeyInternal(ikm, salt, info, output[..length], hashAlgorithm, hashLength);
        bytesWritten = length;
        return true;
    }

    private static void DeriveKeyInternal(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        HashAlgorithmName hashAlgorithm,
        int hashLength)
    {
        if (ikm.IsEmpty)
        {
            throw new ArgumentException("Input key material cannot be empty", nameof(ikm));
        }

#if NET8_0_OR_GREATER
        if (info.Length <= 256 && IsSupportedStaticHmac(hashAlgorithm))
        {
            Span<byte> prk = stackalloc byte[hashLength];
            try
            {
                ExtractInto(ikm, salt, prk, hashAlgorithm, hashLength);
                ExpandInto(prk, info, output, hashAlgorithm, hashLength);
                return;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(prk);
            }
        }

        HKDF.DeriveKey(hashAlgorithm, ikm, output, salt, info);
#else
        Span<byte> prk = stackalloc byte[hashLength];
        try
        {
            ExtractInto(ikm, salt, prk, hashAlgorithm, hashLength);
            ExpandInto(prk, info, output, hashAlgorithm, hashLength);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(prk);
        }
#endif
    }

    /// <summary>
    /// HKDF-Extract: Extracts a pseudorandom key from input key material
    /// </summary>
    /// <param name="ikm">Input key material</param>
    /// <param name="salt">Salt value (optional)</param>
    /// <param name="hashAlgorithm">Hash algorithm to use</param>
    /// <returns>Pseudorandom key</returns>
    public byte[] Extract(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        HashAlgorithmName hashAlgorithm) =>
        ExtractStatic(ikm, salt, hashAlgorithm, policy);

    /// <summary>
    /// Stateless HKDF-Extract returning a newly allocated PRK array.
    /// </summary>
    internal static byte[] ExtractStatic(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        HashAlgorithmName hashAlgorithm,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        byte[] prk = new byte[hashLength];
        ExtractInto(ikm, salt, prk, hashAlgorithm, hashLength);
        return prk;
    }

    /// <summary>
    /// HKDF-Extract: Extracts a pseudorandom key directly into a caller-provided buffer.
    /// </summary>
    /// <param name="ikm">Input key material.</param>
    /// <param name="salt">Salt value (optional).</param>
    /// <param name="prk">Destination buffer of at least the hash output length.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    /// <returns>The number of bytes written to <paramref name="prk"/>.</returns>
    public int Extract(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        Span<byte> prk,
        HashAlgorithmName hashAlgorithm) =>
        ExtractStatic(ikm, salt, prk, hashAlgorithm, policy);

    /// <summary>
    /// Stateless HKDF-Extract directly into a caller-provided buffer.
    /// </summary>
    internal static int ExtractStatic(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        Span<byte> prk,
        HashAlgorithmName hashAlgorithm,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (prk.Length < hashLength)
        {
            throw new ArgumentException($"Destination buffer too small (required: {hashLength})", nameof(prk));
        }

        ExtractInto(ikm, salt, prk[..hashLength], hashAlgorithm, hashLength);
        return hashLength;
    }

    /// <summary>
    /// Attempts to perform HKDF-Extract directly into a caller-provided buffer.
    /// </summary>
    /// <param name="ikm">Input key material.</param>
    /// <param name="salt">Salt value (optional).</param>
    /// <param name="prk">Destination buffer for the pseudorandom key.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    /// <param name="bytesWritten">When this method returns true, contains the number of bytes written.</param>
    /// <returns>True if extraction succeeded; false if <paramref name="prk"/> is smaller than the hash length.</returns>
    public bool TryExtract(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        Span<byte> prk,
        HashAlgorithmName hashAlgorithm,
        out int bytesWritten) =>
        TryExtractStatic(ikm, salt, prk, hashAlgorithm, out bytesWritten, policy);

    /// <summary>
    /// Stateless attempt to perform HKDF-Extract directly into a caller-provided buffer.
    /// </summary>
    internal static bool TryExtractStatic(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        Span<byte> prk,
        HashAlgorithmName hashAlgorithm,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        if (ikm.IsEmpty)
        {
            throw new ArgumentException("Input key material cannot be empty", nameof(ikm));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (prk.Length < hashLength)
        {
            bytesWritten = 0;
            return false;
        }

        ExtractInto(ikm, salt, prk[..hashLength], hashAlgorithm, hashLength);
        bytesWritten = hashLength;
        return true;
    }

    /// <summary>
    /// Internal Extract implementation without policy validation (called after validation at entry point)
    /// </summary>
    private static void ExtractInto(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> salt,
        Span<byte> destination,
        HashAlgorithmName hashAlgorithm,
        int hashLength)
    {
        if (ikm.IsEmpty)
        {
            throw new ArgumentException("Input key material cannot be empty", nameof(ikm));
        }

#if NET8_0_OR_GREATER
        if (IsSupportedStaticHmac(hashAlgorithm))
        {
            Span<byte> zeroSalt = stackalloc byte[hashLength];
            if (salt.IsEmpty)
            {
                zeroSalt.Clear();
            }

            TryComputeHmacStatic(hashAlgorithm, salt.IsEmpty ? zeroSalt : salt, ikm, destination);
            return;
        }

        HKDF.Extract(hashAlgorithm, ikm, salt, destination);
#else
        // If salt is empty, use zero-filled salt of hash length
        byte[] actualSalt = salt.IsEmpty ? new byte[hashLength] : salt.ToArray();
        byte[] ikmArray = ikm.ToArray();

        try
        {
            using var hmac = HashAlgorithmHelper.CreateHmac(hashAlgorithm, actualSalt);
#if NETSTANDARD2_1_OR_GREATER
            if (!hmac.TryComputeHash(ikmArray, destination, out _))
            {
                throw new InvalidOperationException("HMAC computation failed");
            }
#else
            byte[] hash = hmac.ComputeHash(ikmArray);
            try
            {
                hash.AsSpan().CopyTo(destination);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(hash);
            }
#endif
        }
        finally
        {
            // Clear sensitive key material
            SecureMemoryOperations.SecureClear(ikmArray);
            SecureMemoryOperations.SecureClear(actualSalt);
        }
#endif
    }

    /// <summary>
    /// HKDF-Expand: Expands a pseudorandom key to desired length
    /// </summary>
    /// <param name="prk">Pseudorandom key from Extract phase</param>
    /// <param name="info">Application-specific context information</param>
    /// <param name="length">Desired output length</param>
    /// <param name="hashAlgorithm">Hash algorithm to use</param>
    /// <returns>Output key material</returns>
    public byte[] Expand(
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info,
        int length,
        HashAlgorithmName hashAlgorithm) =>
        ExpandStatic(prk, info, length, hashAlgorithm, policy);

    /// <summary>
    /// Stateless HKDF-Expand returning a newly allocated OKM array.
    /// </summary>
    internal static byte[] ExpandStatic(
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info,
        int length,
        HashAlgorithmName hashAlgorithm,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        if (length <= 0)
        {
            throw new ArgumentException("Length must be positive", nameof(length));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (length > 255 * hashLength)
        {
            throw new ArgumentException($"Length too large (max: {255 * hashLength})", nameof(length));
        }

        byte[] okm = new byte[length];
        try
        {
            ExpandInto(prk, info, okm, hashAlgorithm, hashLength);
            return okm;
        }
        catch
        {
            SecureMemoryOperations.SecureClear(okm.AsSpan());
            throw;
        }
    }

    /// <summary>
    /// HKDF-Expand: Expands a pseudorandom key directly into a caller-provided buffer.
    /// </summary>
    /// <param name="prk">Pseudorandom key from Extract phase.</param>
    /// <param name="info">Application-specific context information.</param>
    /// <param name="output">Destination buffer whose length specifies the desired output length.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    public void Expand(
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        HashAlgorithmName hashAlgorithm) =>
        ExpandStatic(prk, info, output, hashAlgorithm, policy);

    /// <summary>
    /// Stateless HKDF-Expand directly into a caller-provided buffer.
    /// </summary>
    internal static void ExpandStatic(
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        HashAlgorithmName hashAlgorithm,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        if (output.IsEmpty)
        {
            throw new ArgumentException("Output buffer cannot be empty", nameof(output));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (output.Length > 255 * hashLength)
        {
            throw new ArgumentException($"Length too large (max: {255 * hashLength})", nameof(output));
        }

        ExpandInto(prk, info, output, hashAlgorithm, hashLength);
    }

    /// <summary>
    /// Attempts to perform HKDF-Expand directly into a caller-provided buffer.
    /// </summary>
    /// <param name="prk">Pseudorandom key from Extract phase.</param>
    /// <param name="info">Application-specific context information.</param>
    /// <param name="output">Destination buffer for output key material.</param>
    /// <param name="length">Desired output length in bytes.</param>
    /// <param name="hashAlgorithm">Hash algorithm to use.</param>
    /// <param name="bytesWritten">When this method returns true, contains the number of bytes written.</param>
    /// <returns>True if expansion succeeded; false if <paramref name="output"/> is smaller than <paramref name="length"/>.</returns>
    public bool TryExpand(
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        int length,
        HashAlgorithmName hashAlgorithm,
        out int bytesWritten) =>
        TryExpandStatic(prk, info, output, length, hashAlgorithm, out bytesWritten, policy);

    /// <summary>
    /// Stateless attempt to perform HKDF-Expand directly into a caller-provided buffer.
    /// </summary>
    internal static bool TryExpandStatic(
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        int length,
        HashAlgorithmName hashAlgorithm,
        out int bytesWritten,
        SecurityPolicyOptions? policy = null)
    {
        SecurityPolicy.GetEffective(policy).ValidateHash(hashAlgorithm.Name ?? "Unknown");

        if (prk.IsEmpty)
        {
            throw new ArgumentException("Pseudorandom key cannot be empty", nameof(prk));
        }
        if (length <= 0)
        {
            throw new ArgumentException("Length must be positive", nameof(length));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (length > 255 * hashLength)
        {
            throw new ArgumentException($"Length too large (max: {255 * hashLength})", nameof(length));
        }

        if (output.Length < length)
        {
            bytesWritten = 0;
            return false;
        }

        ExpandInto(prk, info, output[..length], hashAlgorithm, hashLength);
        bytesWritten = length;
        return true;
    }

    /// <summary>
    /// Internal Expand implementation without policy validation (called after validation at entry point)
    /// </summary>
    private static void ExpandInto(
        ReadOnlySpan<byte> prk,
        ReadOnlySpan<byte> info,
        Span<byte> output,
        HashAlgorithmName hashAlgorithm,
        int hashLength)
    {
        if (prk.IsEmpty)
        {
            throw new ArgumentException("Pseudorandom key cannot be empty", nameof(prk));
        }

#if NET8_0_OR_GREATER
        if (info.Length <= 256 && IsSupportedStaticHmac(hashAlgorithm))
        {
            var outLength = output.Length;
            var blockCount = (outLength + hashLength - 1) / hashLength;
            Span<byte> input = stackalloc byte[hashLength + info.Length + 1];
            Span<byte> tBuf = stackalloc byte[hashLength];
            try
            {
                var prevLen = 0;
                for (var i = 1; i <= blockCount; i++)
                {
                    var offset = 0;
                    if (prevLen > 0)
                    {
                        tBuf.CopyTo(input);
                        offset = hashLength;
                    }

                    if (!info.IsEmpty)
                    {
                        info.CopyTo(input[offset..]);
                        offset += info.Length;
                    }

                    input[offset] = (byte)i;
                    TryComputeHmacStatic(hashAlgorithm, prk, input[..(offset + 1)], tBuf);
                    prevLen = hashLength;

                    var copyLen = Math.Min(hashLength, outLength - ((i - 1) * hashLength));
                    tBuf[..copyLen].CopyTo(output.Slice((i - 1) * hashLength, copyLen));
                }

                return;
            }
            catch
            {
                SecureMemoryOperations.SecureClear(output);
                throw;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(input);
                SecureMemoryOperations.SecureClear(tBuf);
            }
        }

        if (prk.Length >= hashLength)
        {
            HKDF.Expand(hashAlgorithm, prk, output, info);
            return;
        }
#endif

        int length = output.Length;
        int n = (length + hashLength - 1) / hashLength; // Ceiling division
        byte[] t = []; // T(0) = empty string
        byte[] counter = new byte[1];

        byte[]? prkArray = null;
        byte[]? infoArray = null;

        try
        {
            // Protect each owned copy even if a later allocation fails.
            prkArray = prk.ToArray();
            infoArray = info.IsEmpty ? null : info.ToArray();
            using var hmac = HashAlgorithmHelper.CreateHmac(hashAlgorithm, prkArray);

            for (int i = 1; i <= n; i++)
            {
                // T(i) = HMAC-Hash(PRK, T(i-1) | info | i)
                hmac.Initialize();

                if (t.Length > 0)
                {
                    _ = hmac.TransformBlock(t, 0, t.Length, null, 0);
                    // TransformBlock consumes T(i-1) synchronously; clear it before losing the reference.
                    SecureMemoryOperations.SecureClear(t.AsSpan());
                }

                if (infoArray != null)
                {
                    _ = hmac.TransformBlock(infoArray, 0, infoArray.Length, null, 0);
                }

                counter[0] = (byte)i;
                _ = hmac.TransformFinalBlock(counter, 0, 1);
                t = hmac.Hash ?? throw new InvalidOperationException("HMAC computation failed");

                // Copy T(i) to output
                int copyLength = Math.Min(hashLength, length - ((i - 1) * hashLength));
                t.AsSpan(0, copyLength).CopyTo(output.Slice((i - 1) * hashLength, copyLength));
            }
        }
        catch
        {
            SecureMemoryOperations.SecureClear(output);
            throw;
        }
        finally
        {
            // Span clearing avoids allocations and forced collections on legacy targets.
            // The legacy fallback remains best-effort; modern targets use ZeroMemory.
            SecureMemoryOperations.SecureClear(prkArray.AsSpan());
            SecureMemoryOperations.SecureClear(infoArray.AsSpan());
            SecureMemoryOperations.SecureClear(t.AsSpan());
        }
    }

#if NET8_0_OR_GREATER
    private static bool IsSupportedStaticHmac(HashAlgorithmName hashAlgorithm) =>
        hashAlgorithm == HashAlgorithmName.SHA256 ||
        hashAlgorithm == HashAlgorithmName.SHA384 ||
        hashAlgorithm == HashAlgorithmName.SHA512;

    private static void TryComputeHmacStatic(
        HashAlgorithmName hashAlgorithm,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> data,
        Span<byte> destination)
    {
        if (hashAlgorithm == HashAlgorithmName.SHA256)
        {
            HMACSHA256.HashData(key, data, destination);
        }
        else if (hashAlgorithm == HashAlgorithmName.SHA384)
        {
            HMACSHA384.HashData(key, data, destination);
        }
        else if (hashAlgorithm == HashAlgorithmName.SHA512)
        {
            HMACSHA512.HashData(key, data, destination);
        }
    }
#endif

    /// <summary>
    /// Validates HKDF parameters
    /// </summary>
    public static void ValidateParameters(ReadOnlySpan<byte> ikm, int length, HashAlgorithmName hashAlgorithm)
    {
        if (ikm.IsEmpty)
        {
            throw new ArgumentException("Input key material cannot be empty", nameof(ikm));
        }
        if (length <= 0)
        {
            throw new ArgumentException("Length must be positive", nameof(length));
        }

        int hashLength = HashAlgorithmHelper.GetHashLength(hashAlgorithm);
        if (length > 255 * hashLength)
        {
            throw new ArgumentException($"Length too large for {hashAlgorithm} (max: {255 * hashLength})", nameof(length));
        }
    }

    /// <summary>
    /// Gets the maximum output length for a given hash algorithm
    /// </summary>
    public static int GetMAX_OUTPUT_LENGTH(HashAlgorithmName hashAlgorithm)
    {
        return 255 * HashAlgorithmHelper.GetHashLength(hashAlgorithm);
    }

    /// <summary>
    /// Checks if a hash algorithm is supported
    /// </summary>
    public static bool IsHashAlgorithmSupported(HashAlgorithmName hashAlgorithm)
    {
        return hashAlgorithm == HashAlgorithmName.SHA1 ||
               hashAlgorithm == HashAlgorithmName.SHA256 ||
               hashAlgorithm == HashAlgorithmName.SHA384 ||
               hashAlgorithm == HashAlgorithmName.SHA512;
    }

    /// <summary>
    /// Gets recommended parameters for common use cases
    /// </summary>
    /// <param name="useCase">The use case to get parameters for.</param>
    /// <remarks>
    /// <para>
    /// The <see cref="HkdfUseCase.LegacyCompatibility"/> use case returns SHA-1 parameters
    /// but will throw <see cref="SecurityPolicyException"/> at <see cref="SecurityLevel.Standard"/>
    /// or higher. Use <see cref="SecurityPolicy.LegacyScope"/> to temporarily allow SHA-1
    /// when legacy compatibility is required.
    /// </para>
    /// </remarks>
    public HkdfParameters GetRecommendedParameters(HkdfUseCase useCase)
    {
        var parameters = useCase switch
        {
            HkdfUseCase.GeneralPurpose => new HkdfParameters
            {
                HashAlgorithm = HashAlgorithmName.SHA256,
                RecommendedSaltLength = 32,
                Description = "General-purpose key derivation with SHA-256"
            },
            HkdfUseCase.HighSecurity => new HkdfParameters
            {
                HashAlgorithm = HashAlgorithmName.SHA512,
                RecommendedSaltLength = 64,
                Description = "High-security applications with SHA-512"
            },
            HkdfUseCase.LegacyCompatibility => new HkdfParameters
            {
                HashAlgorithm = HashAlgorithmName.SHA1,
                RecommendedSaltLength = 20,
                Description = "Legacy compatibility (SHA-1 not recommended for new applications)"
            },
            HkdfUseCase.TlsKeyDerivation => new HkdfParameters
            {
                HashAlgorithm = HashAlgorithmName.SHA256,
                RecommendedSaltLength = 32,
                Description = "TLS 1.3 key derivation with SHA-256"
            },
            _ => throw new ArgumentException($"Unknown use case: {useCase}", nameof(useCase))
        };

        // Validate the hash algorithm against security policy
        // This will throw SecurityPolicyException for SHA-1 at Standard+ level
        policy.ValidateHash(parameters.HashAlgorithm.Name ?? "Unknown");

        return parameters;
    }
}

/// <summary>
/// HKDF use cases for parameter recommendations
/// </summary>
public enum HkdfUseCase
{
    /// <summary>General-purpose key derivation</summary>
    GeneralPurpose,
    /// <summary>High-security applications</summary>
    HighSecurity,
    /// <summary>Legacy compatibility requirements</summary>
    LegacyCompatibility,
    /// <summary>TLS key derivation</summary>
    TlsKeyDerivation
}

/// <summary>
/// HKDF parameters for different use cases
/// </summary>
public class HkdfParameters
{
    /// <summary>Recommended hash algorithm</summary>
    public HashAlgorithmName HashAlgorithm { get; set; }

    /// <summary>Recommended salt length</summary>
    public int RecommendedSaltLength { get; set; }

    /// <summary>Description of the parameters</summary>
    public string Description { get; set; } = string.Empty;
}
