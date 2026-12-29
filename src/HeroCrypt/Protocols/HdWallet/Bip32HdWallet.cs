using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.Ripemd160;
using HeroCrypt.Primitives.Secp256k1;
using HeroCrypt.Security;

namespace HeroCrypt.Protocols.HdWallet;

#if !NETSTANDARD2_0

/// <summary>
/// BIP32 Hierarchical Deterministic Wallet implementation.
/// Supports BIP-0032 master generation, private-parent derivation (<c>CKDpriv</c>),
/// public-parent normal child derivation (<c>CKDpub</c>), and Base58Check <c>xprv</c>/<c>xpub</c>/<c>tprv</c>/<c>tpub</c>
/// serialization and parsing.
/// </summary>
/// <remarks>
/// <para><b>Key Features:</b></para>
/// <list type="bullet">
///   <item>Master key generation from seed (HMAC-SHA512)</item>
///   <item>Private-parent child key derivation (normal and hardened, <c>CKDpriv</c>)</item>
///   <item>Public-parent normal child key derivation (<c>CKDpub</c>, rejecting hardened indices)</item>
///   <item>Base58Check (Double-SHA256) <c>xprv</c>/<c>xpub</c> (mainnet) and <c>tprv</c>/<c>tpub</c> (testnet) import/export</item>
///   <item>HASH160 parent fingerprints</item>
///   <item>Support for key paths (e.g., m/44'/0'/0'/0/0)</item>
/// </list>
/// <para><b>Standard:</b> BIP-0032 (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)</para>
/// <para>Key derivation uses the portable secp256k1 core on Windows, Linux and macOS.</para>
/// <para>Fingerprints are identifiers, not authentication. Compliance policy rejects
/// this construction. No managed-runtime constant-time or complete zeroization guarantee
/// is made; callers must protect and clear returned key material.</para>
/// </remarks>
public sealed class Bip32HdWallet
{
    private readonly SecurityPolicyOptions policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="Bip32HdWallet"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy. If null, uses <see cref="SecurityPolicy.CurrentPolicy"/>.</param>
    public Bip32HdWallet(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy ?? SecurityPolicy.CurrentPolicy;
    }

    /// <summary>
    /// Network version prefix selection for BIP32 Base58Check extended keys.
    /// </summary>
    public enum ExtendedKeyNetwork
    {
        /// <summary>Bitcoin mainnet (<c>xprv</c> / <c>xpub</c>).</summary>
        Mainnet = 0,

        /// <summary>Bitcoin testnet (<c>tprv</c> / <c>tpub</c>).</summary>
        Testnet = 1
    }

    /// <summary>
    /// Hardened key offset (2^31). Use this to create hardened child indices.
    /// </summary>
    public const uint HardenedOffset = 0x80000000;

    private const int MinSeedLength = 16; // 128 bits
    private const int MaxSeedLength = 64; // 512 bits
    private const int SerializedPayloadLength = 78;
    private const int ChecksumLength = 4;
    private const int SerializedTotalLength = SerializedPayloadLength + ChecksumLength; // 82 bytes

    private const uint MainnetPrivateVersion = 0x0488ADE4u; // xprv
    private const uint MainnetPublicVersion = 0x0488B21Eu;  // xpub
    private const uint TestnetPrivateVersion = 0x04358394u; // tprv
    private const uint TestnetPublicVersion = 0x043587CFu;  // tpub

    private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private static readonly sbyte[] Base58DecodeMap = CreateBase58DecodeMap();

    /// <summary>
    /// Master key generation constant for Bitcoin.
    /// </summary>
    private const string BitcoinSeed = "Bitcoin seed";

    /// <summary>
    /// Represents an extended key (public or private) with chain code.
    /// </summary>
    /// <remarks>Copies constructor inputs. Exposed arrays remain mutable and must not
    /// be modified concurrently with wallet operations. Clearing this object erases
    /// its owned buffers, not the constructor's input buffers.</remarks>
    public class ExtendedKey : IDisposable
    {
        /// <summary>
        /// Owned key data (32 bytes for private, 33 bytes for compressed public).
        /// The array is mutable; operations revalidate it before use.
        /// </summary>
        public byte[] Key { get; }

        /// <summary>
        /// Owned chain code (32 bytes). Treat it as sensitive key material.
        /// </summary>
        public byte[] ChainCode { get; }

        /// <summary>
        /// Depth in the key tree (0 for master).
        /// </summary>
        public byte Depth { get; }

        /// <summary>
        /// Parent key fingerprint (4 bytes).
        /// </summary>
        public byte[] ParentFingerprint { get; }

        /// <summary>
        /// Child index.
        /// </summary>
        public uint ChildIndex { get; }

        /// <summary>
        /// Whether this is a private key.
        /// </summary>
        public bool IsPrivate => Key.Length == 32;

        /// <summary>
        /// Initializes a new instance of the <see cref="ExtendedKey"/> class.
        /// </summary>
        /// <param name="key">The key bytes (32 bytes for private, 33 bytes for public).</param>
        /// <param name="chainCode">The chain code (32 bytes).</param>
        /// <param name="depth">The depth level in the key hierarchy.</param>
        /// <param name="parentFingerprint">The parent key fingerprint (4 bytes).</param>
        /// <param name="childIndex">The child key index.</param>
        public ExtendedKey(byte[] key, byte[] chainCode, byte depth = 0,
            byte[]? parentFingerprint = null, uint childIndex = 0)
        {
            ArgumentHelper.ThrowIfNull(key);
            ArgumentHelper.ThrowIfNull(chainCode);
            ValidateKeyMaterial(key);
            if (chainCode.Length != 32)
            {
                throw new ArgumentException("Chain code must be 32 bytes", nameof(chainCode));
            }

            var fingerprint = parentFingerprint ?? new byte[4];
            ValidateMetadata(depth, fingerprint, childIndex);

            // Own copies so clearing this key cannot erase the caller's buffers.
            Key = key.ToArray();
            ChainCode = chainCode.ToArray();
            Depth = depth;
            ParentFingerprint = fingerprint.ToArray();
            ChildIndex = childIndex;
        }

        /// <summary>
        /// Clears sensitive key material.
        /// </summary>
        public void Clear()
        {
            if (IsPrivate)
            {
                SecureMemoryOperations.SecureClear(Key);
            }
            SecureMemoryOperations.SecureClear(ChainCode);
        }

        /// <summary>
        /// Releases resources and securely clears sensitive key material and chain code.
        /// </summary>
        /// <param name="disposing">True when called from <see cref="Dispose()"/>.</param>
        protected virtual void Dispose(bool disposing)
        {
            if (disposing)
            {
                Clear();
            }
        }

        /// <summary>
        /// Releases resources and securely clears sensitive key material and chain code.
        /// </summary>
        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>
    /// Generates a master extended key from a seed.
    /// </summary>
    /// <param name="seed">Seed bytes (16-64 bytes, 64 recommended).</param>
    /// <param name="keyType">HMAC domain (default: "Bitcoin seed"). Other values produce
    /// a custom derivation, not standard BIP32 master keys.</param>
    /// <returns>Master extended private key.</returns>
    public ExtendedKey GenerateMasterKey(ReadOnlySpan<byte> seed, string keyType = BitcoinSeed)
    {
        if (seed.Length is < MinSeedLength or > MaxSeedLength)
        {
            throw new ArgumentException($"Seed must be between {MinSeedLength} and {MaxSeedLength} bytes", nameof(seed));
        }

        policy.ValidateSignature("SECP256K1");
        policy.ValidateHash("SHA512");

        // Compute I = HMAC-SHA512(Key = keyType, Data = seed)
        var hmacKey = Encoding.UTF8.GetBytes(keyType);
        Span<byte> hmacResult = stackalloc byte[64];
        byte[]? masterKey = null;
        byte[]? chainCode = null;

        try
        {
            using (var hmac = new HMACSHA512(hmacKey))
            {
                hmac.TryComputeHash(seed, hmacResult, out _);
            }

            // Split into master private key (IL) and chain code (IR)
            masterKey = hmacResult.Slice(0, 32).ToArray();
            chainCode = hmacResult.Slice(32, 32).ToArray();

            // BIP32 spec: In case parse256(IL) is 0 or parse256(IL) >= n, the master key is invalid
            if (IsZero(masterKey) || IsGreaterThanOrEqualToN(masterKey))
            {
                throw new InvalidOperationException(
                    "Invalid master key: IL is zero or >= n. " +
                    "This is extremely rare (probability < 1 in 2^127). Try a different seed.");
            }

            return new ExtendedKey(masterKey, chainCode, depth: 0);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hmacResult);
            SecureMemoryOperations.SecureClear(hmacKey);
            if (masterKey != null) SecureMemoryOperations.SecureClear(masterKey);
            if (chainCode != null) SecureMemoryOperations.SecureClear(chainCode);
        }
    }

    /// <summary>
    /// Derives the corresponding extended public key (neutering) from an extended key.
    /// </summary>
    /// <param name="key">An extended private or public key.</param>
    /// <returns>The corresponding extended public key (33-byte compressed SEC1 point).</returns>
    public ExtendedKey Neuter(ExtendedKey key)
    {
        ArgumentHelper.ThrowIfNull(key);
        ValidateKeyMaterial(key.Key);
        ValidateMetadata(key.Depth, key.ParentFingerprint, key.ChildIndex);
        policy.ValidateSignature("SECP256K1");

        var publicKey = key.IsPrivate ? DerivePublicKeyFromPrivate(key.Key) : key.Key;
        return new ExtendedKey(publicKey, key.ChainCode, key.Depth, key.ParentFingerprint, key.ChildIndex);
    }

    /// <summary>
    /// Derives a child key from a parent key using BIP32 <c>CKDpriv</c> (private parent)
    /// or <c>CKDpub</c> (public parent, non-hardened indices only).
    /// </summary>
    /// <param name="parent">Parent extended key (private or public).</param>
    /// <param name="index">Child index (use values >= <see cref="HardenedOffset"/> for hardened derivation from a private parent).</param>
    /// <returns>Derived child key (private if <paramref name="parent"/> is private, public if <paramref name="parent"/> is public).</returns>
    /// <exception cref="NotSupportedException">Hardened derivation (<paramref name="index"/> &gt;= <see cref="HardenedOffset"/>) was requested from a public parent.</exception>
    /// <exception cref="InvalidOperationException">Depth would exceed 255 or the derived scalar/point is invalid. Retry with the next index.</exception>
    public ExtendedKey DeriveChild(ExtendedKey parent, uint index)
    {
        ArgumentHelper.ThrowIfNull(parent);
        ValidateKeyMaterial(parent.Key);
        ValidateMetadata(parent.Depth, parent.ParentFingerprint, parent.ChildIndex);
        policy.ValidateSignature("SECP256K1");
        policy.ValidateHash("SHA512");
        policy.ValidateHash("SHA256");
        policy.ValidateHash("RIPEMD160");

        if (!parent.IsPrivate && index >= HardenedOffset)
        {
            throw new NotSupportedException("BIP32 hardened child derivation is not supported from a public parent key.");
        }

        if (parent.Depth == byte.MaxValue)
        {
            throw new InvalidOperationException("BIP32 child depth cannot exceed 255.");
        }

        Span<byte> data = stackalloc byte[37];
        Span<byte> hmacResult = stackalloc byte[64];
        byte[]? childKey = null;
        byte[]? childChainCode = null;
        byte[]? ilBytes = null;
        try
        {
            if (parent.IsPrivate)
            {
                if (index >= HardenedOffset)
                {
                    data[0] = 0;
                    parent.Key.CopyTo(data.Slice(1, 32));
                }
                else
                {
                    DerivePublicKeyFromPrivate(parent.Key).CopyTo(data);
                }
            }
            else
            {
                // CKDpub: data = serP(K_par) || ser32(i)
                parent.Key.CopyTo(data.Slice(0, 33));
            }

            BinaryPrimitives.WriteUInt32BigEndian(data.Slice(33, 4), index);

            using (var hmac = new HMACSHA512(parent.ChainCode))
            {
                hmac.TryComputeHash(data, hmacResult, out _);
            }

            var left = hmacResult.Slice(0, 32);
            if (IsGreaterThanOrEqualToN(left))
            {
                throw new InvalidOperationException($"Invalid child key at index {index}: IL >= n. Try the next index.");
            }

            childChainCode = hmacResult.Slice(32, 32).ToArray();

            if (parent.IsPrivate)
            {
                childKey = new byte[32];
                AddModN(left, parent.Key, childKey);
                if (IsZero(childKey))
                {
                    throw new InvalidOperationException($"Invalid child key at index {index}: derived key is zero. Try the next index.");
                }
            }
            else
            {
                // CKDpub: K_i = point(parse256(I_L)) + K_par
                var parentPoint = Secp256k1Math.Decode(parent.Key);
                Secp256k1Math.Point childPoint;
                if (IsZero(left))
                {
                    childPoint = parentPoint;
                }
                else
                {
                    ilBytes = left.ToArray();
                    var ilPub = DerivePublicKeyFromPrivate(ilBytes);
                    var ilPoint = Secp256k1Math.Decode(ilPub);
                    childPoint = Secp256k1Math.ToAffine(Secp256k1Math.Add(ilPoint, parentPoint));
                }

                if (childPoint.IsInfinity)
                {
                    throw new InvalidOperationException(
                        $"Invalid child public key at index {index}: derived point is at infinity. Try the next index.");
                }

                childKey = Secp256k1Math.Encode(childPoint, compressed: true);
            }

            return new ExtendedKey(childKey, childChainCode, (byte)(parent.Depth + 1),
                CalculateFingerprint(parent), index);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hmacResult);
            SecureMemoryOperations.SecureClear(data);
            if (ilBytes != null) SecureMemoryOperations.SecureClear(ilBytes);
            if (childKey != null && parent.IsPrivate) SecureMemoryOperations.SecureClear(childKey);
            if (childChainCode != null) SecureMemoryOperations.SecureClear(childChainCode);
        }
    }

    /// <summary>
    /// Derives a key using a derivation path (e.g., "m/44'/0'/0'/0/0" for private parents or "0/1" for public parents).
    /// </summary>
    /// <param name="masterKey">Parent or master extended key.</param>
    /// <param name="path">Derivation path.</param>
    /// <returns>Derived key.</returns>
    public ExtendedKey DerivePath(ExtendedKey masterKey, string path)
    {
        ArgumentHelper.ThrowIfNull(masterKey);
        ValidateKeyMaterial(masterKey.Key);
        ValidateMetadata(masterKey.Depth, masterKey.ParentFingerprint, masterKey.ChildIndex);
        policy.ValidateSignature("SECP256K1");
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Path cannot be empty", nameof(path));
        }

        var indices = ParsePath(path);
        if (indices.Length > byte.MaxValue - masterKey.Depth)
        {
            throw new ArgumentException("BIP32 path would exceed depth 255", nameof(path));
        }
        var currentKey = masterKey;

        try
        {
            foreach (var index in indices)
            {
                var nextKey = DeriveChild(currentKey, index);
                if (currentKey != masterKey)
                {
                    currentKey.Clear();
                }
                currentKey = nextKey;
            }
            return currentKey;
        }
        catch
        {
            // Own intermediate keys, but never erase the caller's root.
            if (currentKey != masterKey) currentKey.Clear();
            throw;
        }
    }

    /// <summary>
    /// Serializes an extended key to BIP32 Base58Check format (<c>xprv</c>/<c>xpub</c> for mainnet, <c>tprv</c>/<c>tpub</c> for testnet).
    /// </summary>
    /// <param name="key">The extended private or public key to serialize.</param>
    /// <param name="network">Target network version prefix (default: <see cref="ExtendedKeyNetwork.Mainnet"/>).</param>
    /// <returns>The Base58Check-encoded extended key string.</returns>
    public string SerializeExtendedKey(ExtendedKey key, ExtendedKeyNetwork network = ExtendedKeyNetwork.Mainnet)
    {
        ArgumentHelper.ThrowIfNull(key);
        ValidateKeyMaterial(key.Key);
        ValidateMetadata(key.Depth, key.ParentFingerprint, key.ChildIndex);
        policy.ValidateSignature("SECP256K1");
        policy.ValidateHash("SHA256");

        var version = GetVersionBytes(network, key.IsPrivate);

        Span<byte> payload = stackalloc byte[SerializedTotalLength];
        Span<byte> checksum = stackalloc byte[32];
        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(payload.Slice(0, 4), version);
            payload[4] = key.Depth;
            key.ParentFingerprint.CopyTo(payload.Slice(5, 4));
            BinaryPrimitives.WriteUInt32BigEndian(payload.Slice(9, 4), key.ChildIndex);
            key.ChainCode.CopyTo(payload.Slice(13, 32));

            if (key.IsPrivate)
            {
                payload[45] = 0x00;
                key.Key.CopyTo(payload.Slice(46, 32));
            }
            else
            {
                key.Key.CopyTo(payload.Slice(45, 33));
            }

            ComputeDoubleSha256(payload.Slice(0, SerializedPayloadLength), checksum);
            checksum.Slice(0, ChecksumLength).CopyTo(payload.Slice(SerializedPayloadLength, ChecksumLength));

            return Base58Encode(payload);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(payload);
            SecureMemoryOperations.SecureClear(checksum);
        }
    }

    /// <summary>
    /// Serializes an extended key as a public Base58Check key (<c>xpub</c> or <c>tpub</c>),
    /// automatically neutering a private key if necessary.
    /// </summary>
    /// <param name="key">The extended private or public key.</param>
    /// <param name="network">Target network version prefix (default: <see cref="ExtendedKeyNetwork.Mainnet"/>).</param>
    /// <returns>The Base58Check-encoded public extended key (<c>xpub</c> or <c>tpub</c>).</returns>
    public string SerializePublicKey(ExtendedKey key, ExtendedKeyNetwork network = ExtendedKeyNetwork.Mainnet)
    {
        ArgumentHelper.ThrowIfNull(key);
        if (!key.IsPrivate)
        {
            return SerializeExtendedKey(key, network);
        }

        using var neutered = Neuter(key);
        return SerializeExtendedKey(neutered, network);
    }

    /// <summary>
    /// Serializes an extended private key as a Base58Check string (<c>xprv</c> or <c>tprv</c>).
    /// </summary>
    /// <param name="key">The extended private key.</param>
    /// <param name="network">Target network version prefix (default: <see cref="ExtendedKeyNetwork.Mainnet"/>).</param>
    /// <returns>The Base58Check-encoded private extended key (<c>xprv</c> or <c>tprv</c>).</returns>
    /// <exception cref="InvalidOperationException">Thrown when <paramref name="key"/> is a public key.</exception>
    public string SerializePrivateKey(ExtendedKey key, ExtendedKeyNetwork network = ExtendedKeyNetwork.Mainnet)
    {
        ArgumentHelper.ThrowIfNull(key);
        if (!key.IsPrivate)
        {
            throw new InvalidOperationException("Cannot serialize an extended public key as a private extended key.");
        }

        return SerializeExtendedKey(key, network);
    }

    /// <summary>
    /// Parses and validates a BIP32 Base58Check extended key (<c>xprv</c>, <c>xpub</c>, <c>tprv</c>, or <c>tpub</c>).
    /// </summary>
    /// <param name="serializedKey">The Base58Check-encoded extended key string.</param>
    /// <returns>The decoded <see cref="ExtendedKey"/>.</returns>
    /// <exception cref="FormatException">Thrown when the Base58 encoding, checksum, version, metadata, or key material is invalid.</exception>
    public ExtendedKey ParseExtendedKey(string serializedKey) => ParseExtendedKey(serializedKey, out _);

    /// <summary>
    /// Parses and validates a BIP32 Base58Check extended key (<c>xprv</c>, <c>xpub</c>, <c>tprv</c>, or <c>tpub</c>),
    /// also returning its detected network.
    /// </summary>
    /// <param name="serializedKey">The Base58Check-encoded extended key string.</param>
    /// <param name="network">Receives the detected network (<see cref="ExtendedKeyNetwork.Mainnet"/> or <see cref="ExtendedKeyNetwork.Testnet"/>).</param>
    /// <returns>The decoded <see cref="ExtendedKey"/>.</returns>
    /// <exception cref="FormatException">Thrown when the Base58 encoding, checksum, version, metadata, or key material is invalid.</exception>
    public ExtendedKey ParseExtendedKey(string serializedKey, out ExtendedKeyNetwork network)
    {
        ArgumentHelper.ThrowIfNull(serializedKey);
        if (string.IsNullOrWhiteSpace(serializedKey))
        {
            throw new FormatException("Serialized BIP32 extended key cannot be empty or whitespace.");
        }

        policy.ValidateSignature("SECP256K1");
        policy.ValidateHash("SHA256");

        Span<byte> decoded = stackalloc byte[SerializedTotalLength];
        Span<byte> computedChecksum = stackalloc byte[32];
        byte[]? keyBytes = null;
        byte[]? chainCode = null;
        try
        {
            if (!TryBase58DecodeExact(serializedKey, decoded))
            {
                throw new FormatException("Invalid BIP32 Base58Check encoding or length.");
            }

            ComputeDoubleSha256(decoded.Slice(0, SerializedPayloadLength), computedChecksum);
            if (!SecureMemoryOperations.ConstantTimeEquals(
                    decoded.Slice(SerializedPayloadLength, ChecksumLength),
                    computedChecksum.Slice(0, ChecksumLength)))
            {
                throw new FormatException("Invalid BIP32 Base58Check checksum.");
            }

            var version = BinaryPrimitives.ReadUInt32BigEndian(decoded.Slice(0, 4));
            bool isPrivate;
            switch (version)
            {
                case MainnetPrivateVersion:
                    network = ExtendedKeyNetwork.Mainnet;
                    isPrivate = true;
                    break;
                case MainnetPublicVersion:
                    network = ExtendedKeyNetwork.Mainnet;
                    isPrivate = false;
                    break;
                case TestnetPrivateVersion:
                    network = ExtendedKeyNetwork.Testnet;
                    isPrivate = true;
                    break;
                case TestnetPublicVersion:
                    network = ExtendedKeyNetwork.Testnet;
                    isPrivate = false;
                    break;
                default:
                    throw new FormatException($"Unknown BIP32 extended key version: 0x{version:X8}.");
            }

            var depth = decoded[4];
            var parentFingerprint = decoded.Slice(5, 4).ToArray();
            var childIndex = BinaryPrimitives.ReadUInt32BigEndian(decoded.Slice(9, 4));
            chainCode = decoded.Slice(13, 32).ToArray();

            if (isPrivate)
            {
                if (decoded[45] != 0x00)
                {
                    throw new FormatException("Invalid BIP32 private extended key prefix byte (expected 0x00).");
                }

                keyBytes = decoded.Slice(46, 32).ToArray();
            }
            else
            {
                if (decoded[45] is not 0x02 and not 0x03)
                {
                    throw new FormatException("Invalid BIP32 public extended key prefix byte (expected 0x02 or 0x03).");
                }

                keyBytes = decoded.Slice(45, 33).ToArray();
            }

            try
            {
                return new ExtendedKey(keyBytes, chainCode, depth, parentFingerprint, childIndex);
            }
            catch (ArgumentException ex)
            {
                throw new FormatException($"Invalid BIP32 extended key payload: {ex.Message}", ex);
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(decoded);
            SecureMemoryOperations.SecureClear(computedChecksum);
            if (keyBytes != null) SecureMemoryOperations.SecureClear(keyBytes);
            if (chainCode != null) SecureMemoryOperations.SecureClear(chainCode);
        }
    }

    /// <summary>
    /// Parses a BIP32 derivation path into indices.
    /// </summary>
    /// <remarks>Numeric components range from 0 to 2147483647. Hardened components
    /// require an apostrophe, h or H suffix. Whitespace and signed numbers are rejected.
    /// Paths may be relative or begin with m/ or M/.</remarks>
    /// <param name="path">Path string (e.g., "m/44'/0'/0'/0/0").</param>
    /// <returns>Array of child indices.</returns>
    public uint[] ParsePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Path cannot be empty", nameof(path));
        }

        // Remove "m/" or "M/" prefix if present
        if (path.StartsWith("m/", StringComparison.OrdinalIgnoreCase))
        {
            path = path.Substring(2);
        }
        else if (path.Equals("m", StringComparison.OrdinalIgnoreCase))
        {
            return [];
        }

        var parts = path.Split('/');
        var indices = new uint[parts.Length];

        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            var isHardened = part.EndsWith('\'') || part.EndsWith('h') || part.EndsWith('H');

            if (isHardened)
            {
                part = part.Substring(0, part.Length - 1);
            }

            if (!uint.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var index)
                || index >= HardenedOffset)
            {
                throw new ArgumentException($"Invalid path component: {parts[i]}", nameof(path));
            }

            if (isHardened)
            {
                index += HardenedOffset;
            }

            indices[i] = index;
        }

        return indices;
    }

    /// <summary>
    /// Formats an index as a path component.
    /// </summary>
    /// <param name="index">The child key index.</param>
    /// <returns>The formatted path component string.</returns>
    public string FormatIndex(uint index)
    {
        if (index >= HardenedOffset)
        {
            return $"{index - HardenedOffset}'";
        }
        return index.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Formats a path from indices.
    /// </summary>
    /// <param name="indices">Array of child indices.</param>
    /// <returns>The formatted derivation path (e.g., <c>"m/44'/0/1"</c>).</returns>
    public string FormatPath(uint[] indices)
    {
        ArgumentHelper.ThrowIfNull(indices);
        if (indices.Length == 0)
        {
            return "m";
        }

        var parts = new string[indices.Length];
        for (var i = 0; i < indices.Length; i++)
        {
            parts[i] = FormatIndex(indices[i]);
        }

        return "m/" + string.Join("/", parts);
    }

    /// <summary>
    /// Validates a derivation path.
    /// </summary>
    /// <param name="path">The derivation path string to validate.</param>
    /// <returns><see langword="true"/> if the path is valid; otherwise, <see langword="false"/>.</returns>
    public bool IsValidPath(string path)
    {
        try
        {
            ParsePath(path);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Derives a public key from a private key using secp256k1 elliptic curve operations.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private byte[] DerivePublicKeyFromPrivate(byte[] privateKey) =>
        new Secp256k1Core(policy).DerivePublicKey(privateKey, compressed: true);

    private static uint GetVersionBytes(ExtendedKeyNetwork network, bool isPrivate) => network switch
    {
        ExtendedKeyNetwork.Mainnet => isPrivate ? MainnetPrivateVersion : MainnetPublicVersion,
        ExtendedKeyNetwork.Testnet => isPrivate ? TestnetPrivateVersion : TestnetPublicVersion,
        _ => throw new ArgumentOutOfRangeException(nameof(network), network, "Unsupported BIP32 network.")
    };

    private static void ComputeDoubleSha256(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        Span<byte> first = stackalloc byte[32];
        try
        {
#if NET8_0_OR_GREATER
            SHA256.TryHashData(data, first, out _);
            SHA256.TryHashData(first, destination, out _);
#else
            using var sha = SHA256.Create();
            sha.TryComputeHash(data, first, out _);
            sha.TryComputeHash(first, destination, out _);
#endif
        }
        finally
        {
            SecureMemoryOperations.SecureClear(first);
        }
    }

    private static string Base58Encode(ReadOnlySpan<byte> data)
    {
        var leadingZeros = 0;
        while (leadingZeros < data.Length && data[leadingZeros] == 0)
        {
            leadingZeros++;
        }

        // ceil(data.Length * log(256) / log(58)) + 1; for 82 bytes max is 113.
        var maxDigits = ((data.Length - leadingZeros) * 138 / 100) + 1;
        Span<byte> digits = stackalloc byte[maxDigits];
        Span<char> chars = stackalloc char[leadingZeros + maxDigits];
        try
        {
            var length = 0;
            for (var i = leadingZeros; i < data.Length; i++)
            {
                int carry = data[i];
                var j = 0;
                for (var k = maxDigits - 1; (carry != 0 || j < length) && k >= 0; k--, j++)
                {
                    carry += 256 * digits[k];
                    digits[k] = (byte)(carry % 58);
                    carry /= 58;
                }

                length = j;
            }

            var digitStart = maxDigits - length;
            while (digitStart < maxDigits && digits[digitStart] == 0)
            {
                digitStart++;
            }

            var outIdx = 0;
            for (var i = 0; i < leadingZeros; i++)
            {
                chars[outIdx++] = '1';
            }

            for (var i = digitStart; i < maxDigits; i++)
            {
                chars[outIdx++] = Base58Alphabet[digits[i]];
            }

            return new string(chars.Slice(0, outIdx));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(digits);
            chars.Clear();
        }
    }

    private static bool TryBase58DecodeExact(string encoded, Span<byte> destination)
    {
        if (encoded.Length == 0 || encoded.Length > 128)
        {
            return false;
        }

        var leadingOnes = 0;
        while (leadingOnes < encoded.Length && encoded[leadingOnes] == '1')
        {
            leadingOnes++;
        }

        if (leadingOnes > destination.Length)
        {
            return false;
        }

        var maxBytes = ((encoded.Length - leadingOnes) * 733 / 1000) + 1;
        Span<byte> b256 = stackalloc byte[maxBytes];
        try
        {
            var length = 0;
            for (var i = leadingOnes; i < encoded.Length; i++)
            {
                var ch = encoded[i];
                if (ch >= 128)
                {
                    return false;
                }

                int carry = Base58DecodeMap[ch];
                if (carry < 0)
                {
                    return false;
                }

                var j = 0;
                for (var k = maxBytes - 1; (carry != 0 || j < length) && k >= 0; k--, j++)
                {
                    carry += 58 * b256[k];
                    b256[k] = (byte)(carry & 0xFF);
                    carry >>= 8;
                }

                if (carry != 0)
                {
                    return false;
                }

                length = j;
            }

            var start = maxBytes - length;
            while (start < maxBytes && b256[start] == 0)
            {
                start++;
            }

            var payloadBytes = maxBytes - start;
            if (leadingOnes + payloadBytes != destination.Length)
            {
                return false;
            }

            destination.Slice(0, leadingOnes).Clear();
            b256.Slice(start, payloadBytes).CopyTo(destination.Slice(leadingOnes, payloadBytes));
            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(b256);
        }
    }

    private static sbyte[] CreateBase58DecodeMap()
    {
        var map = new sbyte[128];
        for (var i = 0; i < map.Length; i++)
        {
            map[i] = -1;
        }

        for (var i = 0; i < Base58Alphabet.Length; i++)
        {
            map[Base58Alphabet[i]] = (sbyte)i;
        }

        return map;
    }

    /// <summary>
    /// Adds two 32-byte values modulo n (secp256k1 group order).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AddModN(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> result)
    {
        // secp256k1 group order (n): FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        Span<byte> n =
        [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
            0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
            0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
        ];

        // Perform addition: result = (a + b) mod n
        uint carry = 0;
        for (var i = 31; i >= 0; i--)
        {
            var sum = (uint)a[i] + b[i] + carry;
            result[i] = (byte)(sum & 0xFF);
            carry = sum >> 8;
        }

        // If carry or result >= n, subtract n
        var needsReduction = carry > 0;
        if (!needsReduction)
        {
            // Check if result >= n (compare big-endian)
            var comparison = 0; // 0 = equal, 1 = result > n, -1 = result < n
            for (var i = 0; i < 32 && comparison == 0; i++)
            {
                if (result[i] > n[i])
                {
                    comparison = 1;
                }
                else if (result[i] < n[i])
                {
                    comparison = -1;
                }
            }
            // Reduce if result >= n (comparison >= 0)
            needsReduction = comparison >= 0;
        }

        if (needsReduction)
        {
            // Subtract n
            var borrow = 0;
            for (var i = 31; i >= 0; i--)
            {
                var diff = result[i] - n[i] - borrow;
                result[i] = (byte)(diff & 0xFF);
                borrow = (diff < 0) ? 1 : 0;
            }
        }
    }

    /// <summary>
    /// Calculates the fingerprint of a key (first 4 bytes of HASH160).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private byte[] CalculateFingerprint(ExtendedKey key)
    {
        // HASH160 = RIPEMD160(SHA256(public_key))
        var publicKey = key.IsPrivate ? DerivePublicKeyFromPrivate(key.Key) : key.Key;

        var sha256 = SHA256.HashData(publicKey);
        var hash160 = Ripemd160Core.Hash(sha256);
        return hash160.AsSpan(0, 4).ToArray();
    }

    private static void ValidateKeyMaterial(byte[] key)
    {
        if (key.Length == 32)
        {
            if (IsZero(key) || IsGreaterThanOrEqualToN(key))
            {
                throw new ArgumentException("Private key must be in the range 1..n-1", nameof(key));
            }
            return;
        }
        if (key.Length != 33 || key[0] is not 0x02 and not 0x03)
        {
            throw new ArgumentException("Key must be a 32-byte private scalar or a 33-byte compressed public point", nameof(key));
        }
        try
        {
            // Point decoding validates the curve equation without performing a wallet operation.
            _ = new Secp256k1Core().DecompressPublicKey(key);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException("Invalid secp256k1 public point", nameof(key), exception);
        }
    }

    private static void ValidateMetadata(byte depth, byte[] parentFingerprint, uint childIndex)
    {
        if (parentFingerprint.Length != 4)
        {
            throw new ArgumentException("Parent fingerprint must be 4 bytes", nameof(parentFingerprint));
        }
        if (depth == 0 && (childIndex != 0 || !IsZero(parentFingerprint)))
        {
            throw new ArgumentException("Master keys must have a zero parent fingerprint and child index");
        }
    }

    /// <summary>
    /// Checks if a byte span is all zeros.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsZero(ReadOnlySpan<byte> value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] != 0)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// Checks if a 32-byte value is >= secp256k1 group order n.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsGreaterThanOrEqualToN(ReadOnlySpan<byte> value)
    {
        // secp256k1 group order (n): FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        ReadOnlySpan<byte> n =
        [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
            0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
            0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
        ];

        // Compare big-endian (most significant byte first)
        for (var i = 0; i < 32; i++)
        {
            if (value[i] > n[i])
            {
                return true;
            }
            if (value[i] < n[i])
            {
                return false;
            }
        }
        // Equal
        return true;
    }
}
#endif
