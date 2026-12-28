using HeroCrypt.Primitives.Blake2s;
using HeroCrypt.Primitives.Blake3;

namespace HeroCrypt;

/// <inheritdoc/>
public static partial class HeroCryptBuilder
{
    /// <summary>
    /// Creates a BLAKE2s hash builder (RFC 7693).
    /// </summary>
    /// <remarks>
    /// BLAKE2s is a 32-bit optimized cryptographic hash function supporting variable output lengths
    /// from 1 to 32 bytes, optional keys up to 32 bytes for MAC functionality, and 8-byte salt
    /// and personalization parameters.
    /// </remarks>
    /// <returns>A BLAKE2s builder instance.</returns>
    public static Blake2sBuilder Blake2s() => Blake2sBuilder.Create();

    /// <summary>
    /// Creates a BLAKE3 hash, MAC, and key derivation builder.
    /// </summary>
    /// <remarks>
    /// BLAKE3 is a modern high-performance Merkle-tree hash function supporting standard hashing,
    /// 32-byte keyed MAC mode, context-based key derivation mode, and arbitrary-length extendable
    /// output (XOF).
    /// </remarks>
    /// <returns>A BLAKE3 builder instance.</returns>
    public static Blake3Builder Blake3() => Blake3Builder.Create();
}
