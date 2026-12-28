namespace HeroCrypt.Security;

/// <summary>
/// Immutable security policy that can be passed to builders and primitives for validation.
/// </summary>
/// <remarks>
/// <para>
/// Use this record to configure security policy for cryptographic operations.
/// Pass instances to builders via <c>WithSecurityPolicy()</c> or pass to primitives directly.
/// </para>
/// <para>
/// As a record, you can use the <c>with</c> syntax to create variations:
/// </para>
/// <code>
/// // Start from default and override specific options
/// var options = SecurityPolicyOptions.Default with { AllowDeterministicNonSiv = true };
///
/// // Use in builder
/// var result = HeroCryptBuilder.Encrypt()
///     .WithAesGcm()
///     .WithKey(key)
///     .WithSecurityPolicy(opt => opt with { AllowDeterministicNonSiv = true })
///     .WithDeterministicMode()
///     .Encrypt(data);
/// </code>
/// </remarks>
/// <param name="Level">The security enforcement level.</param>
/// <param name="AllowDeterministicNonSiv">
/// Whether to allow deterministic mode with non-SIV algorithms.
/// This is extremely dangerous and should only be used for testing.
/// </param>
public sealed record SecurityPolicyOptions(
    SecurityLevel Level = SecurityLevel.Standard,
    bool AllowDeterministicNonSiv = false)
{
    private static readonly HashSet<string> BrokenSymmetricAlgorithms = new(StringComparer.Ordinal)
    {
        "DES", "RC4"
    };

    private static readonly HashSet<string> DeprecatedSymmetricAlgorithms = new(StringComparer.Ordinal)
    {
        "3DES", "TRIPLEDES", "DES-EDE", "BLOWFISH", "CAST5", "IDEA"
    };

    private static readonly HashSet<string> StrictBlockedSymmetricAlgorithms = new(StringComparer.Ordinal)
    {
        // Non-AEAD block cipher modes
        "AES-ECB", "AESECB", "ECB",
        "AES-CBC", "AESCBC", "CBC",
        "AES-CFB", "AESCFB", "CFB",
        "AES-CTR", "AESCTR", "CTR",
        // Unauthenticated / legacy stream ciphers
        "CHACHA20",
        "HC-128", "HC128",
        "HC-256", "HC256",
        "RABBIT",
        "XSALSA20",
        // Sub-256-bit symmetric keys
        "AES-128", "AES128",
        "AES-192", "AES192",
        "CAMELLIA-128", "CAMELLIA-192",
        // Legacy Encrypt-then-MAC composite mode
        "AES-CBC-HMAC-SHA256", "AESCBCHMACSHA256", "A256CBC-HS256",
        // Lightweight 128-bit-only AEAD (below 256-bit Strict minimum)
        "ASCON", "ASCON-128", "ASCON128", "ASCON-128A", "ASCON128A",
        // Legacy RSA padding
        "RSAPKCS1V15", "RSA-PKCS1V15", "RSA-PKCS1-V1.5", "RSA-PKCS1"
    };

    private static readonly HashSet<string> NonFipsSymmetricAlgorithms = new(StringComparer.Ordinal)
    {
        "CHACHA20", "CHACHA20-POLY1305", "CHACHA20POLY1305",
        "XCHACHA20-POLY1305", "XCHACHA20POLY1305",
        "AES-OCB", "AESOCB",
        "AES-SIV", "AESSIV",
        "AES-GCM-SIV", "AESGCMSIV",
        "AES-EAX", "AESEAX",
        "AES-CBC-HMAC-SHA256", "AESCBCHMACSHA256", "A256CBC-HS256",
        "ASCON", "ASCON-128", "ASCON128", "ASCON-128A", "ASCON128A",
        "TWOFISH", "CAMELLIA", "CAMELLIA-128", "CAMELLIA-192", "CAMELLIA-256",
        "HC-128", "HC128",
        "HC-256", "HC256",
        "RABBIT",
        "XSALSA20",
        "RSAPKCS1V15", "RSA-PKCS1V15", "RSA-PKCS1-V1.5", "RSA-PKCS1"
    };

    private static readonly HashSet<string> StrictBlockedHashAlgorithms = new(StringComparer.Ordinal)
    {
        "RIPEMD-160", "RIPEMD160",
        "SHA-224", "SHA224"
    };

    private static readonly HashSet<string> NonFipsHashAlgorithms = new(StringComparer.Ordinal)
    {
        "BLAKE2B", "BLAKE2S", "BLAKE3",
        "RIPEMD-160", "RIPEMD160"
    };

    private static readonly HashSet<string> StandardBlockedKdfAlgorithms = new(StringComparer.Ordinal)
    {
        "PBKDF2-SHA1", "HKDF-SHA1"
    };

    private static readonly HashSet<string> StrictBlockedKdfAlgorithms = new(StringComparer.Ordinal)
    {
        "BCRYPT", "ARGON2D"
    };

    private static readonly HashSet<string> NonFipsKdfAlgorithms = new(StringComparer.Ordinal)
    {
        "ARGON2", "ARGON2ID", "ARGON2I", "ARGON2D",
        "SCRYPT", "BCRYPT",
        "BALLOON", "BALLOON-SHA256", "BALLOON-SHA512"
    };

    private static readonly HashSet<string> StandardBlockedSignatureAlgorithms = new(StringComparer.Ordinal)
    {
        "HMACSHA1", "HMAC-SHA1"
    };

    private static readonly HashSet<string> StrictBlockedSignatureAlgorithms = new(StringComparer.Ordinal)
    {
        "RSAPKCS1V15", "RSA-PKCS1V15", "RSA-PKCS1-V1.5", "RSA-PKCS1",
        "RSASHA256", "RSASHA384", "RSASHA512",
        "RSA-SHA256", "RSA-SHA384", "RSA-SHA512"
    };

    private static readonly HashSet<string> NonFipsSignatureAlgorithms = new(StringComparer.Ordinal)
    {
        "ED25519", "ED448", "XEDDSA",
        "SECP256K1",
        "RSAPKCS1V15", "RSA-PKCS1V15", "RSA-PKCS1-V1.5", "RSA-PKCS1"
    };

    private static readonly HashSet<string> NonFipsKeyAgreementAlgorithms = new(StringComparer.Ordinal)
    {
        "X25519", "X448", "CURVE25519"
    };

    /// <summary>
    /// Gets whether deterministic mode with non-SIV algorithms is effectively permitted.
    /// Always <c>false</c> at <see cref="SecurityLevel.Strict"/> and <see cref="SecurityLevel.Compliance"/>.
    /// </summary>
    internal bool IsDeterministicNonSivAllowed => AllowDeterministicNonSiv && Level < SecurityLevel.Strict;

    /// <summary>
    /// Gets resource limits for OpenPGP Argon2 S2K. These apply at every security level.
    /// </summary>
    public S2KResourceLimits S2KLimits
    {
        get;
        init => field = value ?? throw new ArgumentNullException(nameof(value));
    } = S2KResourceLimits.Default;

    /// <summary>
    /// Gets the default security policy options (Standard level, no dangerous features).
    /// </summary>
    public static SecurityPolicyOptions Default { get; } = new();

    /// <summary>
    /// Gets security policy options suitable for testing (allows all dangerous features).
    /// </summary>
    /// <remarks>
    /// <b>Warning:</b> Never use this in production code. It disables security checks.
    /// </remarks>
    public static SecurityPolicyOptions Testing { get; } = new(SecurityLevel.None, AllowDeterministicNonSiv: true);

    /// <summary>
    /// Gets strict security policy options.
    /// </summary>
    public static SecurityPolicyOptions Strict { get; } = new(SecurityLevel.Strict);

    /// <summary>
    /// Gets compliance (FIPS) security policy options.
    /// </summary>
    public static SecurityPolicyOptions Compliance { get; } = new(SecurityLevel.Compliance);

    /// <summary>
    /// Gets whether this policy allows legacy/deprecated algorithms.
    /// </summary>
    public bool AllowsLegacy => Level == SecurityLevel.None;

    /// <summary>
    /// Gets whether this policy is in compliance mode.
    /// </summary>
    public bool IsComplianceMode => Level == SecurityLevel.Compliance;

    /// <summary>
    /// Validates an algorithm against this security policy.
    /// </summary>
    /// <param name="algorithm">The algorithm name.</param>
    /// <param name="category">The algorithm category.</param>
    /// <exception cref="SecurityPolicyException">If the algorithm violates this policy.</exception>
    public void Validate(string algorithm, AlgorithmCategory category)
    {
        if (Level == SecurityLevel.None)
        {
            return; // No restrictions
        }

        var normalizedAlgorithm = algorithm.ToUpperInvariant();
        var (isAllowed, alternative, reason) = CheckAlgorithm(normalizedAlgorithm, category);

        if (!isAllowed)
        {
            throw new SecurityPolicyException(algorithm, alternative, reason, Level);
        }

        // Emit audit warnings for deprecated algorithms even when allowed
        CryptoAudit.CheckAlgorithm(normalizedAlgorithm);
    }

    /// <summary>
    /// Validates a symmetric cipher algorithm.
    /// </summary>
    public void ValidateSymmetric(string algorithm) => Validate(algorithm, AlgorithmCategory.Symmetric);

    /// <summary>
    /// Validates a hash algorithm.
    /// </summary>
    public void ValidateHash(string algorithm) => Validate(algorithm, AlgorithmCategory.Hash);

    /// <summary>
    /// Validates a key derivation function.
    /// </summary>
    public void ValidateKdf(string algorithm) => Validate(algorithm, AlgorithmCategory.KeyDerivation);

    /// <summary>
    /// Validates a signature algorithm.
    /// </summary>
    public void ValidateSignature(string algorithm) => Validate(algorithm, AlgorithmCategory.Signature);

    /// <summary>
    /// Validates a key agreement algorithm.
    /// </summary>
    public void ValidateKeyAgreement(string algorithm) => Validate(algorithm, AlgorithmCategory.KeyAgreement);

    /// <summary>
    /// Validates that a key size satisfies the minimum requirement of this security policy.
    /// </summary>
    /// <param name="algorithm">The algorithm name (e.g., "AES-GCM", "RSA").</param>
    /// <param name="keySizeBits">The effective security key size in bits.</param>
    /// <exception cref="SecurityPolicyException">If the key size is below the policy minimum.</exception>
    public void ValidateKeySize(string algorithm, int keySizeBits)
    {
        if (Level == SecurityLevel.None)
        {
            return;
        }

        var normalizedAlgorithm = algorithm.ToUpperInvariant();
        if (normalizedAlgorithm.StartsWith("RSA", StringComparison.Ordinal))
        {
            var minRsaBits = Level == SecurityLevel.Strict ? 3072 : 2048;
            if (keySizeBits < minRsaBits)
            {
                throw new SecurityPolicyException(
                    $"{algorithm}-{keySizeBits}",
                    $"RSA-{minRsaBits}",
                    $"RSA key size {keySizeBits} bits is below the minimum {minRsaBits} bits required by {Level} policy",
                    Level);
            }
            return;
        }

        if (Level == SecurityLevel.Strict && keySizeBits < 256)
        {
            throw new SecurityPolicyException(
                $"{algorithm}-{keySizeBits}",
                $"{algorithm}-256",
                $"Symmetric key size {keySizeBits} bits is below the minimum 256 bits required by Strict policy",
                Level);
        }
    }

    /// <summary>
    /// Validates an OpenPGP symmetric algorithm by ID.
    /// </summary>
    public void ValidateOpenPgpSymmetric(byte algorithmId)
    {
        var (name, _) = GetOpenPgpSymmetricInfo(algorithmId);
        ValidateSymmetric(name);
    }

    /// <summary>
    /// Validates an OpenPGP hash algorithm by ID.
    /// </summary>
    public void ValidateOpenPgpHash(byte algorithmId)
    {
        var name = GetOpenPgpHashName(algorithmId);
        ValidateHash(name);
    }

    private (bool IsAllowed, string Alternative, string Reason) CheckAlgorithm(
        string algorithm, AlgorithmCategory category)
    {
        return category switch
        {
            AlgorithmCategory.Symmetric => CheckSymmetricAlgorithm(algorithm),
            AlgorithmCategory.Hash => CheckHashAlgorithm(algorithm),
            AlgorithmCategory.KeyDerivation => CheckKdfAlgorithm(algorithm),
            AlgorithmCategory.Signature => CheckSignatureAlgorithm(algorithm),
            AlgorithmCategory.KeyAgreement => CheckKeyAgreementAlgorithm(algorithm),
            _ => (true, string.Empty, string.Empty)
        };
    }

    private (bool IsAllowed, string Alternative, string Reason) CheckSymmetricAlgorithm(string algorithm)
    {
        // Always blocked (broken)
        if (BrokenSymmetricAlgorithms.Contains(algorithm))
        {
            return (false, "AES-256", $"{algorithm} is cryptographically broken");
        }

        // Blocked at Standard+ (deprecated 64-bit block ciphers)
        if (Level >= SecurityLevel.Standard && DeprecatedSymmetricAlgorithms.Contains(algorithm))
        {
            return (false, "AES-256", $"{algorithm} has 64-bit block size (vulnerable to birthday attacks)");
        }

        // Blocked at Strict only (require AEAD and >=256-bit symmetric keys; FIPS Compliance handles its own list)
        if (Level == SecurityLevel.Strict && StrictBlockedSymmetricAlgorithms.Contains(algorithm))
        {
            return (false, "AES-256-GCM", $"{algorithm} is not permitted under Strict policy (requires AEAD and >=256-bit keys)");
        }

        // Blocked at FIPS Compliance (non-FIPS approved)
        if (Level == SecurityLevel.Compliance && NonFipsSymmetricAlgorithms.Contains(algorithm))
        {
            return (false, "AES-GCM", $"{algorithm} is not FIPS-approved");
        }

        return (true, string.Empty, string.Empty);
    }

    private (bool IsAllowed, string Alternative, string Reason) CheckHashAlgorithm(string algorithm)
    {
        // Always blocked (broken)
        if (algorithm == "MD5")
        {
            return (false, "SHA-256", "MD5 has trivial collision attacks");
        }

        // Blocked at Standard+ (deprecated)
        if (Level >= SecurityLevel.Standard && algorithm is "SHA1" or "SHA-1")
        {
            return (false, "SHA-256", "SHA-1 has practical collision attacks (SHAttered)");
        }

        // Blocked at Strict (weaker or legacy hash lengths/algorithms)
        if (Level == SecurityLevel.Strict && StrictBlockedHashAlgorithms.Contains(algorithm))
        {
            return (false, "SHA-256", $"{algorithm} is not permitted under Strict policy");
        }

        // Blocked at FIPS Compliance (non-FIPS approved)
        if (Level == SecurityLevel.Compliance && NonFipsHashAlgorithms.Contains(algorithm))
        {
            return (false, "SHA-256", $"{algorithm} is not FIPS-approved");
        }

        return (true, string.Empty, string.Empty);
    }

    private (bool IsAllowed, string Alternative, string Reason) CheckKdfAlgorithm(string algorithm)
    {
        // Blocked at Standard+ (uses SHA-1)
        if (Level >= SecurityLevel.Standard && StandardBlockedKdfAlgorithms.Contains(algorithm))
        {
            return (false, "PBKDF2-SHA256", $"{algorithm} uses deprecated SHA-1");
        }

        // Blocked at Strict
        if (Level == SecurityLevel.Strict && StrictBlockedKdfAlgorithms.Contains(algorithm))
        {
            return (false, "ARGON2ID", $"{algorithm} is not permitted under Strict policy");
        }

        // Blocked at FIPS Compliance (non-FIPS approved)
        if (Level == SecurityLevel.Compliance && NonFipsKdfAlgorithms.Contains(algorithm))
        {
            return (false, "PBKDF2-SHA256 (600,000+ iterations)", $"{algorithm} is not FIPS-approved");
        }

        return (true, string.Empty, string.Empty);
    }

    private (bool IsAllowed, string Alternative, string Reason) CheckSignatureAlgorithm(string algorithm)
    {
        // Blocked at Standard+ (uses SHA-1)
        if (Level >= SecurityLevel.Standard && StandardBlockedSignatureAlgorithms.Contains(algorithm))
        {
            return (false, "HMAC-SHA256", $"{algorithm} uses deprecated SHA-1");
        }

        // Blocked at Strict (avoid PKCS#1 v1.5 in favor of PSS)
        if (Level == SecurityLevel.Strict && StrictBlockedSignatureAlgorithms.Contains(algorithm))
        {
            return (false, "RSA-PSS or ECDSA-P256", $"{algorithm} is not permitted under Strict policy");
        }

        // Blocked at FIPS Compliance (non-FIPS approved)
        if (Level == SecurityLevel.Compliance)
        {
            if (algorithm == "POLY1305")
            {
                return (false, "HMAC-SHA256 or AES-CMAC", "POLY1305 is not FIPS-approved");
            }

            if (NonFipsSignatureAlgorithms.Contains(algorithm))
            {
                return (false, "ECDSA-P256 or RSA-PSS", $"{algorithm} is not FIPS-approved");
            }
        }

        return (true, string.Empty, string.Empty);
    }

    private (bool IsAllowed, string Alternative, string Reason) CheckKeyAgreementAlgorithm(string algorithm)
    {
        // Blocked at FIPS Compliance (non-FIPS approved)
        if (Level == SecurityLevel.Compliance && NonFipsKeyAgreementAlgorithms.Contains(algorithm))
        {
            return (false, "ECDH-P256 or ECDH-P384", $"{algorithm} is not FIPS-approved");
        }

        return (true, string.Empty, string.Empty);
    }

    private static (string Name, bool IsFipsApproved) GetOpenPgpSymmetricInfo(byte algorithmId)
    {
        return algorithmId switch
        {
            0 => ("Plaintext", false),
            1 => ("IDEA", false),
            2 => ("3DES", false),
            3 => ("CAST5", false),
            4 => ("Blowfish", false),
            7 => ("AES-128", true),
            8 => ("AES-192", true),
            9 => ("AES-256", true),
            10 => ("Twofish", false),
            11 => ("Camellia-128", false),
            12 => ("Camellia-192", false),
            13 => ("Camellia-256", false),
            _ => ($"Unknown-{algorithmId}", false)
        };
    }

    private static string GetOpenPgpHashName(byte algorithmId)
    {
        return algorithmId switch
        {
            1 => "MD5",
            2 => "SHA-1",
            3 => "RIPEMD-160",
            8 => "SHA-256",
            9 => "SHA-384",
            10 => "SHA-512",
            11 => "SHA-224",
            12 => "SHA3-256",
            14 => "SHA3-512",
            _ => $"Unknown-{algorithmId}"
        };
    }
}
