using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Protocols.HdWallet;

#if !NETSTANDARD2_0

/// <summary>
/// Result of HD wallet generation or derivation.
/// </summary>
public sealed class HdWalletResult
{
    /// <summary>
    /// The canonical English mnemonic phrase used, or null when a seed or extended key was supplied.
    /// </summary>
    public string? Mnemonic { get; }

    /// <summary>
    /// Owned seed bytes (empty when derived from an imported extended key). Callers must clear this buffer when finished.
    /// </summary>
    public byte[] Seed { get; }

    /// <summary>
    /// The derived extended key.
    /// </summary>
    public Bip32HdWallet.ExtendedKey Key { get; }

    /// <summary>
    /// The derivation path used.
    /// </summary>
    public string? Path { get; }

    /// <summary>
    /// The network associated with this wallet result.
    /// </summary>
    public Bip32HdWallet.ExtendedKeyNetwork Network { get; }

    internal HdWalletResult(
        string? mnemonic,
        byte[] seed,
        Bip32HdWallet.ExtendedKey key,
        string? path,
        Bip32HdWallet.ExtendedKeyNetwork network = Bip32HdWallet.ExtendedKeyNetwork.Mainnet)
    {
        Mnemonic = mnemonic;
        Seed = seed;
        Key = key;
        Path = path;
        Network = network;
    }

    /// <summary>
    /// Serializes <see cref="Key"/> to Base58Check format (<c>xprv</c>/<c>xpub</c> or <c>tprv</c>/<c>tpub</c>).
    /// </summary>
    /// <param name="network">Optional network override; uses <see cref="Network"/> when null.</param>
    /// <returns>The Base58Check extended key string.</returns>
    public string ToExtendedKey(Bip32HdWallet.ExtendedKeyNetwork? network = null) =>
        new Bip32HdWallet().SerializeExtendedKey(Key, network ?? Network);

    /// <summary>
    /// Serializes the public half of <see cref="Key"/> to Base58Check format (<c>xpub</c> or <c>tpub</c>).
    /// </summary>
    /// <param name="network">Optional network override; uses <see cref="Network"/> when null.</param>
    /// <returns>The Base58Check extended public key string.</returns>
    public string ToPublicExtendedKey(Bip32HdWallet.ExtendedKeyNetwork? network = null) =>
        new Bip32HdWallet().SerializePublicKey(Key, network ?? Network);
}

/// <summary>
/// Fluent builder for BIP32/BIP39 HD wallet operations.
/// The last seed, mnemonic, or extended key source selected replaces the previous source.
/// </summary>
public sealed class HdWalletBuilder
{
    private string? mnemonic;
    private int wordCount = 24;
    private string passphrase = "";
    private string? derivationPath;
    private byte[]? seed;
    private string? serializedExtendedKey;
    private Bip32HdWallet.ExtendedKeyNetwork network = Bip32HdWallet.ExtendedKeyNetwork.Mainnet;
    private bool networkExplicitlySet;

    /// <summary>
    /// Generates a new random mnemonic with the specified word count.
    /// </summary>
    /// <param name="wordCount">Number of words (12, 15, 18, 21, or 24). Default is 24.</param>
    /// <returns>This builder for chaining.</returns>
    public HdWalletBuilder GenerateMnemonic(int wordCount = 24)
    {
        this.wordCount = wordCount;
        mnemonic = null; // Will be generated during terminal operation
        seed = null;
        serializedExtendedKey = null;
        return this;
    }

    /// <summary>
    /// Uses an existing English mnemonic phrase. Derive checks its checksum and
    /// canonicalizes supported case and spacing before seed conversion.
    /// </summary>
    /// <param name="mnemonic">The mnemonic phrase.</param>
    /// <returns>This builder for chaining.</returns>
    public HdWalletBuilder FromMnemonic(string mnemonic)
    {
        ArgumentHelper.ThrowIfNull(mnemonic);
        if (string.IsNullOrWhiteSpace(mnemonic))
        {
            throw new ArgumentException("Mnemonic cannot be null or whitespace.", nameof(mnemonic));
        }
        this.mnemonic = mnemonic;
        seed = null;
        serializedExtendedKey = null;
        return this;
    }

    /// <summary>
    /// Uses an existing seed directly (skips mnemonic).
    /// </summary>
    /// <param name="seed">The seed bytes.</param>
    /// <returns>This builder for chaining.</returns>
    public HdWalletBuilder FromSeed(byte[] seed)
    {
        ArgumentHelper.ThrowIfNull(seed);
        this.seed = seed;
        mnemonic = null;
        serializedExtendedKey = null;
        return this;
    }

    /// <summary>
    /// Imports an existing BIP32 Base58Check extended key (<c>xprv</c>, <c>xpub</c>, <c>tprv</c>, or <c>tpub</c>)
    /// as the root key for derivation.
    /// </summary>
    /// <param name="extendedKey">The Base58Check-encoded extended key string.</param>
    /// <returns>This builder for chaining.</returns>
    public HdWalletBuilder FromExtendedKey(string extendedKey)
    {
        ArgumentHelper.ThrowIfNull(extendedKey);
        if (string.IsNullOrWhiteSpace(extendedKey))
        {
            throw new ArgumentException("Extended key cannot be null or whitespace.", nameof(extendedKey));
        }
        serializedExtendedKey = extendedKey;
        mnemonic = null;
        seed = null;
        return this;
    }

    /// <summary>
    /// Sets the target BIP32 network prefix (<see cref="Bip32HdWallet.ExtendedKeyNetwork.Mainnet"/> or
    /// <see cref="Bip32HdWallet.ExtendedKeyNetwork.Testnet"/>).
    /// </summary>
    /// <param name="network">The BIP32 network.</param>
    /// <returns>This builder for chaining.</returns>
    public HdWalletBuilder WithNetwork(Bip32HdWallet.ExtendedKeyNetwork network)
    {
        this.network = network;
        networkExplicitlySet = true;
        return this;
    }

    /// <summary>
    /// Sets the optional passphrase for seed derivation.
    /// </summary>
    /// <param name="passphrase">The passphrase.</param>
    /// <returns>This builder for chaining.</returns>
    public HdWalletBuilder WithPassphrase(string passphrase)
    {
        this.passphrase = passphrase ?? "";
        return this;
    }

    /// <summary>
    /// Sets the derivation path.
    /// </summary>
    /// <param name="path">BIP32 derivation path (e.g., "m/44'/0'/0'/0/0" or "0/1").</param>
    /// <returns>This builder for chaining.</returns>
    public HdWalletBuilder WithPath(string path)
    {
        ArgumentHelper.ThrowIfNull(path);
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Derivation path cannot be null or whitespace.", nameof(path));
        }
        derivationPath = path;
        return this;
    }

    /// <summary>
    /// Generates or imports the wallet and derives the key at the specified path.
    /// </summary>
    /// <returns>The HD wallet result containing mnemonic, seed, and derived key.</returns>
    public HdWalletResult Derive()
    {
        byte[]? derivedSeed = null;
        Bip32HdWallet.ExtendedKey? rootKey = null;
        Bip32HdWallet.ExtendedKey? finalKey = null;
        var succeeded = false;
        string? resultMnemonic = mnemonic;
        var resolvedNetwork = network;

        try
        {
            var bip32 = new Bip32HdWallet();
            if (serializedExtendedKey != null)
            {
                rootKey = bip32.ParseExtendedKey(serializedExtendedKey, out var detectedNetwork);
                if (!networkExplicitlySet)
                {
                    resolvedNetwork = detectedNetwork;
                }

                derivedSeed = [];
                resultMnemonic = null;
            }
            else if (seed != null)
            {
                // Result ownership is independent of the caller's seed buffer.
                derivedSeed = seed.ToArray();
                resultMnemonic = null;
                rootKey = bip32.GenerateMasterKey(derivedSeed);
            }
            else
            {
                var bip39 = new Bip39Mnemonic();
                resultMnemonic ??= bip39.GenerateRandomMnemonic(wordCount);
                var entropy = bip39.MnemonicToEntropy(resultMnemonic);
                try
                {
                    resultMnemonic = bip39.GenerateMnemonic(entropy);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(entropy);
                }
                derivedSeed = bip39.MnemonicToSeed(resultMnemonic, passphrase);
                rootKey = bip32.GenerateMasterKey(derivedSeed);
            }

            finalKey = string.IsNullOrEmpty(derivationPath)
                ? rootKey
                : bip32.DerivePath(rootKey, derivationPath);

            var result = new HdWalletResult(resultMnemonic, derivedSeed, finalKey, derivationPath, resolvedNetwork);
            succeeded = true;
            return result;
        }
        finally
        {
            if (rootKey != null && (!succeeded || rootKey != finalKey)) rootKey.Clear();
            if (!succeeded)
            {
                if (finalKey != null && finalKey != rootKey) finalKey.Clear();
                if (derivedSeed != null) SecureMemoryOperations.SecureClear(derivedSeed);
            }
        }
    }

    /// <summary>
    /// Generates only the master key without path derivation.
    /// </summary>
    /// <returns>The HD wallet result with master key.</returns>
    public HdWalletResult GenerateMasterKey()
    {
        derivationPath = null;
        return Derive();
    }
}

#endif
