using System.Buffers;
using System.Globalization;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using HeroCrypt.Polyfills;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Security;

namespace HeroCrypt.Protocols.SecretSharing;

/// <summary>
/// A participant's secret key share for FROST(Ed25519, SHA-512) (RFC 9591 §6.1).
/// </summary>
public sealed class FrostKeyShare : IDisposable
{
    private bool disposed;

    /// <summary>
    /// Gets the 1-based participant identifier (<c>1..MaxParticipants</c>).
    /// </summary>
    public int Identifier { get; }

    /// <summary>
    /// Gets the 32-byte little-endian secret scalar share (<c>f(Identifier) mod L</c>).
    /// </summary>
    public byte[] SecretShare { get; }

    /// <summary>
    /// Gets the 32-byte Ed25519 public verification share (<c>[SecretShare]B</c>).
    /// </summary>
    public byte[] VerificationShare { get; }

    /// <summary>
    /// Gets the 32-byte Ed25519 group public key.
    /// </summary>
    public byte[] GroupPublicKey { get; }

    /// <summary>
    /// Gets the minimum number of signers required to produce a signature (<c>MIN_PARTICIPANTS</c>).
    /// </summary>
    public int Threshold { get; }

    /// <summary>
    /// Gets the total number of participants (<c>MAX_PARTICIPANTS</c>).
    /// </summary>
    public int MaxParticipants { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="FrostKeyShare"/> class.
    /// </summary>
    /// <param name="identifier">1-based participant identifier.</param>
    /// <param name="secretShare">32-byte little-endian secret scalar share.</param>
    /// <param name="verificationShare">32-byte compressed Ed25519 verification share.</param>
    /// <param name="groupPublicKey">32-byte compressed Ed25519 group public key.</param>
    /// <param name="threshold">Minimum signers required.</param>
    /// <param name="maxParticipants">Total participants.</param>
    public FrostKeyShare(
        int identifier,
        byte[] secretShare,
        byte[] verificationShare,
        byte[] groupPublicKey,
        int threshold,
        int maxParticipants)
    {
        ArgumentHelper.ThrowIfNull(secretShare);
        ArgumentHelper.ThrowIfNull(verificationShare);
        ArgumentHelper.ThrowIfNull(groupPublicKey);

        if (threshold < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(threshold), threshold, "Threshold must be at least 2.");
        }

        if (maxParticipants < threshold)
        {
            throw new ArgumentOutOfRangeException(nameof(maxParticipants), maxParticipants, "MaxParticipants must be at least Threshold.");
        }

        if (identifier < 1 || identifier > maxParticipants)
        {
            throw new ArgumentOutOfRangeException(nameof(identifier), identifier, $"Identifier must be between 1 and {maxParticipants}.");
        }

        if (secretShare.Length != FrostEd25519.ScalarSize)
        {
            throw new ArgumentException($"Secret share must be {FrostEd25519.ScalarSize} bytes.", nameof(secretShare));
        }

        if (verificationShare.Length != FrostEd25519.ElementSize)
        {
            throw new ArgumentException($"Verification share must be {FrostEd25519.ElementSize} bytes.", nameof(verificationShare));
        }

        if (groupPublicKey.Length != FrostEd25519.ElementSize)
        {
            throw new ArgumentException($"Group public key must be {FrostEd25519.ElementSize} bytes.", nameof(groupPublicKey));
        }

        Identifier = identifier;
        SecretShare = secretShare.ToArray();
        VerificationShare = verificationShare.ToArray();
        GroupPublicKey = groupPublicKey.ToArray();
        Threshold = threshold;
        MaxParticipants = maxParticipants;
    }

    /// <summary>
    /// Creates a public <see cref="FrostVerificationShare"/> from this key share.
    /// </summary>
    /// <returns>The participant's public verification share.</returns>
    public FrostVerificationShare ToVerificationShare() => new(Identifier, VerificationShare);

    /// <summary>
    /// Securely zeroes the secret scalar share in memory.
    /// </summary>
    public void Clear()
    {
        SecureMemoryOperations.SecureClear(SecretShare);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            Clear();
            disposed = true;
        }
    }

    internal void ThrowIfDisposed()
    {
        ArgumentHelper.ThrowIfDisposed(disposed, this);
    }
}

/// <summary>
/// A participant's public verification share (<c>Y_i = [sk_i]B</c>) for FROST(Ed25519, SHA-512).
/// </summary>
public sealed class FrostVerificationShare
{
    /// <summary>
    /// Gets the 1-based participant identifier.
    /// </summary>
    public int Identifier { get; }

    /// <summary>
    /// Gets the 32-byte compressed Ed25519 verification share point.
    /// </summary>
    public byte[] PublicKey { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="FrostVerificationShare"/> class.
    /// </summary>
    /// <param name="identifier">1-based participant identifier.</param>
    /// <param name="publicKey">32-byte compressed Ed25519 point.</param>
    public FrostVerificationShare(int identifier, byte[] publicKey)
    {
        ArgumentHelper.ThrowIfNull(publicKey);
        if (identifier < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(identifier), identifier, "Participant identifier must be positive.");
        }

        if (publicKey.Length != FrostEd25519.ElementSize)
        {
            throw new ArgumentException($"Verification share public key must be {FrostEd25519.ElementSize} bytes.", nameof(publicKey));
        }

        Identifier = identifier;
        PublicKey = publicKey.ToArray();
    }
}

/// <summary>
/// Output of FROST(Ed25519, SHA-512) trusted-dealer key generation (RFC 9591 Appendix C).
/// </summary>
public sealed class FrostKeyPackage : IDisposable
{
    private bool disposed;

    /// <summary>
    /// Gets the 32-byte Ed25519 group public key.
    /// </summary>
    public byte[] GroupPublicKey { get; }

    /// <summary>
    /// Gets the secret key shares for all participants (indexed <c>0..MaxParticipants-1</c> for IDs <c>1..MaxParticipants</c>).
    /// </summary>
    public FrostKeyShare[] KeyShares { get; }

    /// <summary>
    /// Gets the public verification shares for all participants.
    /// </summary>
    public FrostVerificationShare[] VerificationShares { get; }

    /// <summary>
    /// Gets the Feldman VSS polynomial commitments (<c>C_0..C_{t-1}</c>), where <c>C_0 == GroupPublicKey</c>.
    /// </summary>
    public byte[][] VssCommitments { get; }

    /// <summary>
    /// Gets the minimum number of signers required (<c>MIN_PARTICIPANTS</c>).
    /// </summary>
    public int Threshold { get; }

    /// <summary>
    /// Gets the total number of participants (<c>MAX_PARTICIPANTS</c>).
    /// </summary>
    public int MaxParticipants { get; }

    internal FrostKeyPackage(
        byte[] groupPublicKey,
        FrostKeyShare[] keyShares,
        FrostVerificationShare[] verificationShares,
        byte[][] vssCommitments,
        int threshold,
        int maxParticipants)
    {
        GroupPublicKey = groupPublicKey;
        KeyShares = keyShares;
        VerificationShares = verificationShares;
        VssCommitments = vssCommitments;
        Threshold = threshold;
        MaxParticipants = maxParticipants;
    }

    /// <summary>
    /// Securely zeroes all participant secret key shares.
    /// </summary>
    public void Clear()
    {
        foreach (var share in KeyShares)
        {
            share.Clear();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            foreach (var share in KeyShares)
            {
                share.Dispose();
            }

            disposed = true;
        }
    }
}

/// <summary>
/// Single-use secret signing nonces (<c>d_i, e_i</c>) produced in FROST Round 1 (RFC 9591 §5.1).
/// </summary>
/// <remarks>
/// Nonce reuse in Schnorr threshold signatures causes complete private key recovery.
/// This type enforces atomic single-use consumption and immediately zeroizes both nonces upon
/// use in Round 2 or upon <see cref="Dispose"/>.
/// </remarks>
public sealed class FrostSigningNonces : IDisposable
{
    private readonly byte[] hidingNonce;
    private readonly byte[] bindingNonce;
    private readonly byte[] hidingCommitment;
    private readonly byte[] bindingCommitment;
    private int consumed;

    /// <summary>
    /// Gets the 1-based participant identifier that owns these nonces.
    /// </summary>
    public int Identifier { get; }

    /// <summary>
    /// Gets a value indicating whether these nonces have already been consumed or disposed.
    /// </summary>
    public bool IsConsumed => Volatile.Read(ref consumed) != 0;

    internal FrostSigningNonces(
        int identifier,
        byte[] hidingNonce,
        byte[] bindingNonce,
        byte[] hidingCommitment,
        byte[] bindingCommitment)
    {
        Identifier = identifier;
        this.hidingNonce = hidingNonce;
        this.bindingNonce = bindingNonce;
        this.hidingCommitment = hidingCommitment;
        this.bindingCommitment = bindingCommitment;
    }

    internal ReadOnlySpan<byte> HidingCommitmentBytes => hidingCommitment;

    internal ReadOnlySpan<byte> BindingCommitmentBytes => bindingCommitment;

    internal void Consume(Span<byte> hidingDestination, Span<byte> bindingDestination)
    {
        if (Interlocked.Exchange(ref consumed, 1) != 0)
        {
            throw new InvalidOperationException(
                "FROST signing nonces are single-use and have already been consumed or disposed.");
        }

        try
        {
            hidingNonce.CopyTo(hidingDestination);
            bindingNonce.CopyTo(bindingDestination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hidingNonce);
            SecureMemoryOperations.SecureClear(bindingNonce);
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        Interlocked.Exchange(ref consumed, 1);
        SecureMemoryOperations.SecureClear(hidingNonce);
        SecureMemoryOperations.SecureClear(bindingNonce);
    }
}

/// <summary>
/// Public Round 1 signing commitment (<c>D_i, E_i</c>) published by a FROST participant (RFC 9591 §5.1).
/// </summary>
public sealed class FrostSigningCommitment
{
    /// <summary>
    /// Gets the 1-based participant identifier.
    /// </summary>
    public int Identifier { get; }

    /// <summary>
    /// Gets the 32-byte compressed Ed25519 hiding nonce commitment (<c>D_i = [d_i]B</c>).
    /// </summary>
    public byte[] HidingCommitment { get; }

    /// <summary>
    /// Gets the 32-byte compressed Ed25519 binding nonce commitment (<c>E_i = [e_i]B</c>).
    /// </summary>
    public byte[] BindingCommitment { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="FrostSigningCommitment"/> class.
    /// </summary>
    /// <param name="identifier">1-based participant identifier.</param>
    /// <param name="hidingCommitment">32-byte compressed Ed25519 hiding commitment.</param>
    /// <param name="bindingCommitment">32-byte compressed Ed25519 binding commitment.</param>
    public FrostSigningCommitment(int identifier, byte[] hidingCommitment, byte[] bindingCommitment)
    {
        ArgumentHelper.ThrowIfNull(hidingCommitment);
        ArgumentHelper.ThrowIfNull(bindingCommitment);

        if (identifier < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(identifier), identifier, "Participant identifier must be positive.");
        }

        if (hidingCommitment.Length != FrostEd25519.ElementSize)
        {
            throw new ArgumentException($"Hiding commitment must be {FrostEd25519.ElementSize} bytes.", nameof(hidingCommitment));
        }

        if (bindingCommitment.Length != FrostEd25519.ElementSize)
        {
            throw new ArgumentException($"Binding commitment must be {FrostEd25519.ElementSize} bytes.", nameof(bindingCommitment));
        }

        Identifier = identifier;
        HidingCommitment = hidingCommitment.ToArray();
        BindingCommitment = bindingCommitment.ToArray();
    }
}

/// <summary>
/// Round 2 signature share (<c>z_i</c>) produced by a FROST participant (RFC 9591 §5.2).
/// </summary>
public sealed class FrostSignatureShare
{
    /// <summary>
    /// Gets the 1-based participant identifier.
    /// </summary>
    public int Identifier { get; }

    /// <summary>
    /// Gets the 32-byte little-endian signature share scalar (<c>z_i mod L</c>).
    /// </summary>
    public byte[] Share { get; }

    /// <summary>
    /// Initializes a new instance of the <see cref="FrostSignatureShare"/> class.
    /// </summary>
    /// <param name="identifier">1-based participant identifier.</param>
    /// <param name="share">32-byte little-endian signature share scalar.</param>
    public FrostSignatureShare(int identifier, byte[] share)
    {
        ArgumentHelper.ThrowIfNull(share);

        if (identifier < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(identifier), identifier, "Participant identifier must be positive.");
        }

        if (share.Length != FrostEd25519.ScalarSize)
        {
            throw new ArgumentException($"Signature share must be {FrostEd25519.ScalarSize} bytes.", nameof(share));
        }

        Identifier = identifier;
        Share = share.ToArray();
    }
}

/// <summary>
/// Standards-compliant <b>FROST(Ed25519, SHA-512)</b> two-round t-of-n threshold signature implementation
/// per <b>RFC 9591 §6.1</b>.
/// </summary>
/// <remarks>
/// <para>
/// Produces standard 64-byte <b>RFC 8032 Ed25519</b> signatures verifiable by <see cref="Crypto.VerifyEd25519"/>
/// and any RFC 8032 Ed25519 verifier without revealing the signing threshold or participating signers.
/// </para>
/// <para>
/// Implements trusted-dealer Shamir/Feldman VSS key generation (RFC 9591 Appendix C), Round 1 hedged nonce
/// commitment with atomic single-use enforcement (§5.1), Round 2 binding factor and signature share generation
/// (§5.2), per-share verification (§5.3), and signature aggregation (§5.3).
/// </para>
/// </remarks>
public static class FrostEd25519
{
    /// <summary>
    /// RFC 9591 §6.1 ciphersuite context string (<c>"FROST-ED25519-SHA512-v1"</c>).
    /// </summary>
    public const string ContextString = "FROST-ED25519-SHA512-v1";

    /// <summary>
    /// Size of a serialized edwards25519 group element in bytes (32).
    /// </summary>
    public const int ElementSize = 32;

    /// <summary>
    /// Size of a serialized edwards25519 scalar in bytes (32).
    /// </summary>
    public const int ScalarSize = 32;

    /// <summary>
    /// Size of an aggregated RFC 8032 Ed25519 signature in bytes (64).
    /// </summary>
    public const int SignatureSize = 64;

    private static ReadOnlySpan<byte> ContextBytes => "FROST-ED25519-SHA512-v1"u8;
    private static ReadOnlySpan<byte> RhoLabel => "rho"u8;
    private static ReadOnlySpan<byte> NonceLabel => "nonce"u8;
    private static ReadOnlySpan<byte> MsgLabel => "msg"u8;
    private static ReadOnlySpan<byte> ComLabel => "com"u8;

    // Ed25519 prime subgroup order L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
    private static readonly byte[] OrderBytes =
    [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58,
        0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    ];

    private static readonly BigInteger GroupOrder = BigInteger.Parse(
        "01000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED",
        NumberStyles.HexNumber,
        CultureInfo.InvariantCulture);

    private static readonly byte[] IdentityEncoding =
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    ];

    /// <summary>
    /// Generates a t-of-n FROST(Ed25519, SHA-512) key package using trusted-dealer Shamir secret sharing
    /// and Feldman verifiable secret sharing (RFC 9591 Appendix C).
    /// </summary>
    /// <param name="maxParticipants">Total number of participants (<c>n</c>, at least <paramref name="threshold"/>).</param>
    /// <param name="threshold">Minimum number of signers required (<c>t</c>, at least 2).</param>
    /// <param name="policy">Optional security policy; uses <see cref="SecurityPolicy.CurrentPolicy"/> when null.</param>
    /// <returns>A disposable <see cref="FrostKeyPackage"/> containing participant key shares and public group info.</returns>
    public static FrostKeyPackage GenerateKeys(
        int maxParticipants,
        int threshold,
        SecurityPolicyOptions? policy = null)
    {
        ValidatePolicy(policy);
        ValidateKeygenParameters(maxParticipants, threshold);

        var coeffs = new byte[threshold][];
        try
        {
            for (var i = 0; i < threshold; i++)
            {
                coeffs[i] = new byte[ScalarSize];
                GenerateRandomNonZeroScalar(coeffs[i]);
            }

            return BuildKeyPackageFromPolynomial(coeffs, maxParticipants);
        }
        finally
        {
            for (var i = 0; i < coeffs.Length; i++)
            {
                if (coeffs[i] is not null)
                {
                    SecureMemoryOperations.SecureClear(coeffs[i]);
                }
            }
        }
    }

    /// <summary>
    /// Verifies a participant's key share against the Feldman VSS polynomial commitments (RFC 9591 Appendix C.2).
    /// </summary>
    /// <param name="keyShare">The participant's key share.</param>
    /// <param name="vssCommitments">The <c>t</c> Feldman VSS commitments (<c>C_0..C_{t-1}</c>).</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns><see langword="true"/> if the share satisfies the VSS polynomial equation; otherwise, <see langword="false"/>.</returns>
    public static bool VerifyKeyShare(
        FrostKeyShare keyShare,
        IReadOnlyList<byte[]> vssCommitments,
        SecurityPolicyOptions? policy = null)
    {
        ArgumentHelper.ThrowIfNull(keyShare);
        ArgumentHelper.ThrowIfNull(vssCommitments);
        keyShare.ThrowIfDisposed();
        ValidatePolicy(policy);

        if (vssCommitments.Count != keyShare.Threshold)
        {
            return false;
        }

        if (!IsNonZeroScalar(keyShare.SecretShare))
        {
            return false;
        }

        if (!TryDeserializeElement(keyShare.GroupPublicKey, out var groupPk) ||
            !TryDeserializeElement(vssCommitments[0], out var c0))
        {
            return false;
        }

        Span<byte> lhsEnc = stackalloc byte[ElementSize];
        Span<byte> rhsEnc = stackalloc byte[ElementSize];
        Span<byte> idScalar = stackalloc byte[ScalarSize];
        Span<byte> power = stackalloc byte[ScalarSize];
        Span<byte> nextPower = stackalloc byte[ScalarSize];
        Point4 expectedPoint = IdentityPoint;
        Point4 actualPoint = default;
        Point4 term = default;
        Point4 coeffPoint = default;

        try
        {
            if (!PointsEqual(in groupPk, in c0))
            {
                return false;
            }

            ScalarBaseMult(out actualPoint, keyShare.SecretShare);
            if (!TrySerializeElement(in actualPoint, lhsEnc))
            {
                return false;
            }

            if (!SecureMemoryOperations.ConstantTimeEquals(lhsEnc, keyShare.VerificationShare))
            {
                return false;
            }

            ScalarFromInt(keyShare.Identifier, idScalar);
            power.Clear();
            power[0] = 1;

            for (var j = 0; j < vssCommitments.Count; j++)
            {
                if (vssCommitments[j] is null || !TryDeserializeElement(vssCommitments[j], out coeffPoint))
                {
                    return false;
                }

                ScalarMult(out term, in coeffPoint, power);
                PointAdd(ref expectedPoint, in term);

                if (j + 1 < vssCommitments.Count)
                {
                    ScalarMul(power, idScalar, nextPower);
                    nextPower.CopyTo(power);
                }
            }

            if (!TrySerializeElement(in expectedPoint, rhsEnc))
            {
                return false;
            }

            return SecureMemoryOperations.ConstantTimeEquals(lhsEnc, rhsEnc);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(lhsEnc);
            SecureMemoryOperations.SecureClear(rhsEnc);
            SecureMemoryOperations.SecureClear(idScalar);
            SecureMemoryOperations.SecureClear(power);
            SecureMemoryOperations.SecureClear(nextPower);
            expectedPoint.Clear();
            actualPoint.Clear();
            term.Clear();
            coeffPoint.Clear();
            groupPk.Clear();
            c0.Clear();
        }
    }

    /// <summary>
    /// Executes FROST Round 1 (RFC 9591 §5.1): generates hedged hiding and binding nonces (<c>d_i, e_i</c>)
    /// and their public commitments (<c>D_i, E_i</c>).
    /// </summary>
    /// <param name="keyShare">The signing participant's key share.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The single-use secret nonces and public commitments.</returns>
    public static (FrostSigningNonces Nonces, FrostSigningCommitment Commitment) Commit(
        FrostKeyShare keyShare,
        SecurityPolicyOptions? policy = null)
    {
        ArgumentHelper.ThrowIfNull(keyShare);
        keyShare.ThrowIfDisposed();
        ValidatePolicy(policy);

        if (!IsNonZeroScalar(keyShare.SecretShare))
        {
            throw new ArgumentException("Key share contains an invalid secret scalar.", nameof(keyShare));
        }

        Span<byte> hidingRand = stackalloc byte[32];
        Span<byte> bindingRand = stackalloc byte[32];
        try
        {
            while (true)
            {
                SecureRandomNumberGenerator.Fill(hidingRand);
                SecureRandomNumberGenerator.Fill(bindingRand);

                var result = TryCommitWithRandomness(keyShare, hidingRand, bindingRand);
                if (result.HasValue)
                {
                    return result.Value;
                }
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hidingRand);
            SecureMemoryOperations.SecureClear(bindingRand);
        }
    }

    /// <summary>
    /// Executes FROST Round 2 (RFC 9591 §5.2): consumes the single-use Round 1 nonces and produces
    /// the participant's signature share <c>z_i</c>.
    /// </summary>
    /// <param name="keyShare">The participant's secret key share.</param>
    /// <param name="nonces">The participant's single-use Round 1 nonces (consumed and zeroized).</param>
    /// <param name="commitments">All participating signers' Round 1 commitments (at least <c>Threshold</c>).</param>
    /// <param name="message">The message bytes to sign.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>The participant's Round 2 signature share.</returns>
    public static FrostSignatureShare SignShare(
        FrostKeyShare keyShare,
        FrostSigningNonces nonces,
        IReadOnlyList<FrostSigningCommitment> commitments,
        ReadOnlySpan<byte> message,
        SecurityPolicyOptions? policy = null)
    {
        ArgumentHelper.ThrowIfNull(keyShare);
        ArgumentHelper.ThrowIfNull(nonces);
        ArgumentHelper.ThrowIfNull(commitments);
        keyShare.ThrowIfDisposed();
        ValidatePolicy(policy);

        if (nonces.Identifier != keyShare.Identifier)
        {
            throw new ArgumentException(
                $"Nonces belong to participant {nonces.Identifier}, expected {keyShare.Identifier}.",
                nameof(nonces));
        }

        if (nonces.IsConsumed)
        {
            throw new InvalidOperationException(
                "FROST signing nonces are single-use and have already been consumed or disposed.");
        }

        if (!IsNonZeroScalar(keyShare.SecretShare))
        {
            throw new ArgumentException("Key share contains an invalid secret scalar.", nameof(keyShare));
        }

        if (!TryDeserializeElement(keyShare.GroupPublicKey, out var groupPkPoint))
        {
            throw new ArgumentException("Invalid Ed25519 group public key.", nameof(keyShare));
        }

        try
        {
            if (commitments.Count < keyShare.Threshold)
            {
                throw new ArgumentException(
                    $"At least {keyShare.Threshold} signing commitments are required, but only {commitments.Count} were provided.",
                    nameof(commitments));
            }

            if (commitments.Count > keyShare.MaxParticipants)
            {
                throw new ArgumentException(
                    $"Number of commitments ({commitments.Count}) exceeds MaxParticipants ({keyShare.MaxParticipants}).",
                    nameof(commitments));
            }

            var sortedCommitments = ValidateAndSortCommitments(commitments, keyShare.MaxParticipants, out var decodedCommitments);
            var myIndex = FindParticipantIndex(sortedCommitments, keyShare.Identifier);
            if (myIndex < 0)
            {
                throw new ArgumentException(
                    $"Participant {keyShare.Identifier} is not present in the commitment list.",
                    nameof(commitments));
            }

            // RFC 9591 §5.2: each participant MUST ensure its own Round 1 commitments match commitment_list.
            if (!SecureMemoryOperations.ConstantTimeEquals(
                    sortedCommitments[myIndex].HidingCommitment,
                    nonces.HidingCommitmentBytes) ||
                !SecureMemoryOperations.ConstantTimeEquals(
                    sortedCommitments[myIndex].BindingCommitment,
                    nonces.BindingCommitmentBytes))
            {
                throw new ArgumentException(
                    $"Commitment list entry for participant {keyShare.Identifier} does not match the provided Round 1 nonces.",
                    nameof(commitments));
            }

            Span<byte> hidingNonce = stackalloc byte[ScalarSize];
            Span<byte> bindingNonce = stackalloc byte[ScalarSize];
            Span<byte> groupCommitmentEnc = stackalloc byte[ElementSize];
            Span<byte> challenge = stackalloc byte[ScalarSize];
            Span<byte> lambda = stackalloc byte[ScalarSize];
            Span<byte> term1 = stackalloc byte[ScalarSize];
            Span<byte> term2 = stackalloc byte[ScalarSize];
            Span<byte> term3 = stackalloc byte[ScalarSize];
            Span<byte> sum12 = stackalloc byte[ScalarSize];
            var sigShareBytes = new byte[ScalarSize];

            var bindingFactors = ComputeBindingFactorsCore(keyShare.GroupPublicKey, sortedCommitments, message);
            Point4 groupCommitment = default;
            try
            {
                groupCommitment = ComputeGroupCommitmentCore(decodedCommitments, bindingFactors);
                if (!TrySerializeElement(in groupCommitment, groupCommitmentEnc))
                {
                    throw new CryptographicException("FROST group commitment is the identity element.");
                }

                ComputeChallengeCore(groupCommitmentEnc, keyShare.GroupPublicKey, message, challenge);
                ComputeLagrangeCoefficient(sortedCommitments, keyShare.Identifier, lambda);

                // Atomically consume and zeroize single-use nonces.
                nonces.Consume(hidingNonce, bindingNonce);

                // z_i = d_i + (e_i * rho_i) + (lambda_i * sk_i * c) mod L
                ScalarMul(bindingNonce, bindingFactors[myIndex], term1);
                ScalarAdd(hidingNonce, term1, sum12);

                ScalarMul(lambda, keyShare.SecretShare, term2);
                ScalarMul(term2, challenge, term3);

                ScalarAdd(sum12, term3, sigShareBytes);
                return new FrostSignatureShare(keyShare.Identifier, sigShareBytes);
            }
            finally
            {
                SecureMemoryOperations.SecureClear(hidingNonce);
                SecureMemoryOperations.SecureClear(bindingNonce);
                SecureMemoryOperations.SecureClear(groupCommitmentEnc);
                SecureMemoryOperations.SecureClear(challenge);
                SecureMemoryOperations.SecureClear(lambda);
                SecureMemoryOperations.SecureClear(term1);
                SecureMemoryOperations.SecureClear(term2);
                SecureMemoryOperations.SecureClear(term3);
                SecureMemoryOperations.SecureClear(sum12);
                groupCommitment.Clear();
                ClearPoints(decodedCommitments);
                ClearArrays(bindingFactors);
            }
        }
        finally
        {
            groupPkPoint.Clear();
        }
    }

    /// <summary>
    /// Verifies a single participant's Round 2 signature share against their public verification share
    /// (RFC 9591 §5.3 <c>verify_signature_share</c>).
    /// </summary>
    /// <param name="verificationShare">The participant's public verification share (<c>Y_i</c>).</param>
    /// <param name="commitment">The participant's Round 1 commitment (<c>D_i, E_i</c>).</param>
    /// <param name="signatureShare">The participant's Round 2 signature share (<c>z_i</c>).</param>
    /// <param name="commitments">All participating signers' Round 1 commitments.</param>
    /// <param name="groupPublicKey">The 32-byte Ed25519 group public key.</param>
    /// <param name="message">The message that was signed.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns><see langword="true"/> if the signature share is valid; otherwise, <see langword="false"/>.</returns>
    public static bool VerifySignatureShare(
        FrostVerificationShare verificationShare,
        FrostSigningCommitment commitment,
        FrostSignatureShare signatureShare,
        IReadOnlyList<FrostSigningCommitment> commitments,
        ReadOnlySpan<byte> groupPublicKey,
        ReadOnlySpan<byte> message,
        SecurityPolicyOptions? policy = null)
    {
        ArgumentHelper.ThrowIfNull(verificationShare);
        ArgumentHelper.ThrowIfNull(commitment);
        ArgumentHelper.ThrowIfNull(signatureShare);
        ArgumentHelper.ThrowIfNull(commitments);
        ValidatePolicy(policy);

        if (verificationShare.Identifier != signatureShare.Identifier ||
            commitment.Identifier != signatureShare.Identifier)
        {
            return false;
        }

        if (!IsCanonicalScalar(signatureShare.Share) ||
            !TryDeserializeElement(groupPublicKey, out var groupPk) ||
            !TryDeserializeElement(verificationShare.PublicKey, out var pkI))
        {
            return false;
        }

        try
        {
            if (commitments.Count < 1)
            {
                return false;
            }

            FrostSigningCommitment[] sortedCommitments;
            DecodedCommitment[] decodedCommitments;
            try
            {
                sortedCommitments = ValidateAndSortCommitments(commitments, int.MaxValue, out decodedCommitments);
            }
            catch (ArgumentException)
            {
                return false;
            }

            var bindingFactors = ComputeBindingFactorsCore(groupPublicKey, sortedCommitments, message);
            Point4 groupCommitment = default;
            Span<byte> groupCommitmentEnc = stackalloc byte[ElementSize];
            Span<byte> challenge = stackalloc byte[ScalarSize];
            try
            {
                var idx = FindParticipantIndex(sortedCommitments, signatureShare.Identifier);
                if (idx < 0 ||
                    !SecureMemoryOperations.ConstantTimeEquals(sortedCommitments[idx].HidingCommitment, commitment.HidingCommitment) ||
                    !SecureMemoryOperations.ConstantTimeEquals(sortedCommitments[idx].BindingCommitment, commitment.BindingCommitment))
                {
                    return false;
                }

                groupCommitment = ComputeGroupCommitmentCore(decodedCommitments, bindingFactors);
                if (!TrySerializeElement(in groupCommitment, groupCommitmentEnc))
                {
                    return false;
                }

                ComputeChallengeCore(groupCommitmentEnc, groupPublicKey, message, challenge);
                return VerifySignatureShareCore(
                    in pkI,
                    in decodedCommitments[idx],
                    signatureShare.Share,
                    bindingFactors[idx],
                    challenge,
                    sortedCommitments,
                    signatureShare.Identifier);
            }
            finally
            {
                groupCommitment.Clear();
                ClearPoints(decodedCommitments);
                ClearArrays(bindingFactors);
            }
        }
        finally
        {
            groupPk.Clear();
            pkI.Clear();
        }
    }

    /// <summary>
    /// Verifies every participant's signature share against their verification share and aggregates
    /// them into a standard 64-byte RFC 8032 Ed25519 signature (RFC 9591 §5.3).
    /// </summary>
    /// <param name="commitments">Round 1 commitments from all participating signers.</param>
    /// <param name="signatureShares">Round 2 signature shares from the same participating signers.</param>
    /// <param name="groupPublicKey">The 32-byte Ed25519 group public key.</param>
    /// <param name="verificationShares">Public verification shares (<c>Y_i</c>) for at least all participating signers.</param>
    /// <param name="message">The signed message bytes.</param>
    /// <param name="minSigners">Minimum number of signers required (default 2).</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns>A 64-byte RFC 8032 Ed25519 signature (<c>R || z</c>).</returns>
    /// <exception cref="CryptographicException">Thrown when any signature share or the aggregated signature is invalid.</exception>
    public static byte[] Aggregate(
        IReadOnlyList<FrostSigningCommitment> commitments,
        IReadOnlyList<FrostSignatureShare> signatureShares,
        ReadOnlySpan<byte> groupPublicKey,
        IReadOnlyList<FrostVerificationShare> verificationShares,
        ReadOnlySpan<byte> message,
        int minSigners = 2,
        SecurityPolicyOptions? policy = null)
    {
        ArgumentHelper.ThrowIfNull(commitments);
        ArgumentHelper.ThrowIfNull(signatureShares);
        ArgumentHelper.ThrowIfNull(verificationShares);
        ValidatePolicy(policy);

        if (minSigners < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(minSigners), minSigners, "Minimum signers must be at least 2.");
        }

        if (commitments.Count < minSigners)
        {
            throw new ArgumentException(
                $"At least {minSigners} signing commitments are required, but only {commitments.Count} were provided.",
                nameof(commitments));
        }

        if (signatureShares.Count != commitments.Count)
        {
            throw new ArgumentException(
                $"Signature share count ({signatureShares.Count}) must match commitment count ({commitments.Count}).",
                nameof(signatureShares));
        }

        if (!TryDeserializeElement(groupPublicKey, out var groupPkPoint))
        {
            throw new ArgumentException("Invalid Ed25519 group public key.", nameof(groupPublicKey));
        }

        try
        {
            var sortedCommitments = ValidateAndSortCommitments(commitments, int.MaxValue, out var decodedCommitments);

            // Map verification shares by participant ID (rejecting duplicates).
            var verificationMap = new Dictionary<int, FrostVerificationShare>(verificationShares.Count);
            foreach (var vs in verificationShares)
            {
                if (vs is null)
                {
                    throw new ArgumentException("Verification share list contains a null entry.", nameof(verificationShares));
                }

                if (verificationMap.ContainsKey(vs.Identifier))
                {
                    throw new ArgumentException(
                        $"Duplicate verification share for participant {vs.Identifier}.",
                        nameof(verificationShares));
                }

                verificationMap.Add(vs.Identifier, vs);
            }

            // Map signature shares by participant ID (rejecting duplicates and non-canonical scalars).
            var shareMap = new Dictionary<int, FrostSignatureShare>(signatureShares.Count);
            foreach (var ss in signatureShares)
            {
                if (ss is null)
                {
                    throw new ArgumentException("Signature share list contains a null entry.", nameof(signatureShares));
                }

                if (!IsCanonicalScalar(ss.Share))
                {
                    throw new CryptographicException(
                        $"Participant {ss.Identifier} produced a non-canonical signature share.");
                }

                if (shareMap.ContainsKey(ss.Identifier))
                {
                    throw new ArgumentException(
                        $"Duplicate signature share for participant {ss.Identifier}.",
                        nameof(signatureShares));
                }

                shareMap.Add(ss.Identifier, ss);
            }

            // Ensure exact 1-to-1 participant correspondence with commitments.
            foreach (var comm in sortedCommitments)
            {
                if (!shareMap.ContainsKey(comm.Identifier))
                {
                    throw new ArgumentException(
                        $"Missing signature share for committed participant {comm.Identifier}.",
                        nameof(signatureShares));
                }

                if (!verificationMap.ContainsKey(comm.Identifier))
                {
                    throw new ArgumentException(
                        $"Missing verification share for participant {comm.Identifier}.",
                        nameof(verificationShares));
                }
            }

            var bindingFactors = ComputeBindingFactorsCore(groupPublicKey, sortedCommitments, message);
            Point4 groupCommitment = default;
            Span<byte> groupCommitmentEnc = stackalloc byte[ElementSize];
            Span<byte> challenge = stackalloc byte[ScalarSize];
            Span<byte> zTotal = stackalloc byte[ScalarSize];
            Span<byte> zNext = stackalloc byte[ScalarSize];
            try
            {
                groupCommitment = ComputeGroupCommitmentCore(decodedCommitments, bindingFactors);
                if (!TrySerializeElement(in groupCommitment, groupCommitmentEnc))
                {
                    throw new CryptographicException("FROST group commitment is the identity element.");
                }

                ComputeChallengeCore(groupCommitmentEnc, groupPublicKey, message, challenge);
                zTotal.Clear();

                for (var i = 0; i < sortedCommitments.Length; i++)
                {
                    var id = sortedCommitments[i].Identifier;
                    var share = shareMap[id];
                    var verShare = verificationMap[id];

                    if (!TryDeserializeElement(verShare.PublicKey, out var pkI))
                    {
                        throw new CryptographicException(
                            $"Invalid verification share point for participant {id}.");
                    }

                    try
                    {
                        if (!VerifySignatureShareCore(
                                in pkI,
                                in decodedCommitments[i],
                                share.Share,
                                bindingFactors[i],
                                challenge,
                                sortedCommitments,
                                id))
                        {
                            throw new CryptographicException(
                                $"FROST signature share verification failed for participant {id}.");
                        }
                    }
                    finally
                    {
                        pkI.Clear();
                    }

                    ScalarAdd(zTotal, share.Share, zNext);
                    zNext.CopyTo(zTotal);
                }

                var signature = new byte[SignatureSize];
                groupCommitmentEnc.CopyTo(signature.AsSpan(0, ElementSize));
                zTotal.CopyTo(signature.AsSpan(ElementSize, ScalarSize));

                // Final RFC 8032 Ed25519 verification before releasing the signature.
                if (!Verify(message, signature, groupPublicKey, policy))
                {
                    throw new CryptographicException("Aggregated FROST signature failed RFC 8032 Ed25519 verification.");
                }

                return signature;
            }
            finally
            {
                SecureMemoryOperations.SecureClear(groupCommitmentEnc);
                SecureMemoryOperations.SecureClear(challenge);
                SecureMemoryOperations.SecureClear(zTotal);
                SecureMemoryOperations.SecureClear(zNext);
                groupCommitment.Clear();
                ClearPoints(decodedCommitments);
                ClearArrays(bindingFactors);
            }
        }
        finally
        {
            groupPkPoint.Clear();
        }
    }

    /// <summary>
    /// Verifies a 64-byte FROST(Ed25519, SHA-512) signature using standard RFC 8032 Ed25519 verification.
    /// </summary>
    /// <param name="message">The signed message bytes.</param>
    /// <param name="signature">The 64-byte Ed25519 signature.</param>
    /// <param name="groupPublicKey">The 32-byte Ed25519 group public key.</param>
    /// <param name="policy">Optional security policy.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public static bool Verify(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> groupPublicKey,
        SecurityPolicyOptions? policy = null)
    {
        ValidatePolicy(policy);

        if (signature.Length != SignatureSize || groupPublicKey.Length != ElementSize)
        {
            return false;
        }

        if (!TryDeserializeElement(groupPublicKey, out var pkPoint))
        {
            return false;
        }

        pkPoint.Clear();
        return new Ed25519Core(policy).Verify(message, signature, groupPublicKey);
    }

    /// <summary>
    /// Derives public verification shares from Feldman VSS commitments (RFC 9591 Appendix C.2).
    /// </summary>
    /// <param name="vssCommitments">The Feldman VSS polynomial commitments (<c>C_0..C_{t-1}</c>).</param>
    /// <param name="maxParticipants">Total number of participants (<c>1..maxParticipants</c>).</param>
    /// <returns>The derived public verification shares for participants <c>1..maxParticipants</c>.</returns>
    internal static FrostVerificationShare[] DeriveVerificationShares(
        IReadOnlyList<byte[]> vssCommitments,
        int maxParticipants)
    {
        var coeffPoints = new Point4[vssCommitments.Count];
        Span<byte> idScalar = stackalloc byte[ScalarSize];
        Span<byte> power = stackalloc byte[ScalarSize];
        Span<byte> nextPower = stackalloc byte[ScalarSize];

        try
        {
            for (var j = 0; j < vssCommitments.Count; j++)
            {
                if (vssCommitments[j] is null || !TryDeserializeElement(vssCommitments[j], out coeffPoints[j]))
                {
                    throw new ArgumentException($"Invalid VSS commitment at index {j}.", nameof(vssCommitments));
                }
            }

            var shares = new FrostVerificationShare[maxParticipants];
            for (var id = 1; id <= maxParticipants; id++)
            {
                Point4 acc = IdentityPoint;
                Point4 term = default;
                try
                {
                    ScalarFromInt(id, idScalar);
                    power.Clear();
                    power[0] = 1;

                    for (var j = 0; j < coeffPoints.Length; j++)
                    {
                        ScalarMult(out term, in coeffPoints[j], power);
                        PointAdd(ref acc, in term);

                        if (j + 1 < coeffPoints.Length)
                        {
                            ScalarMul(power, idScalar, nextPower);
                            nextPower.CopyTo(power);
                        }
                    }

                    var pkBytes = new byte[ElementSize];
                    if (!TrySerializeElement(in acc, pkBytes))
                    {
                        throw new CryptographicException($"Derived verification share for participant {id} is the identity element.");
                    }

                    shares[id - 1] = new FrostVerificationShare(id, pkBytes);
                }
                finally
                {
                    acc.Clear();
                    term.Clear();
                }
            }

            return shares;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(idScalar);
            SecureMemoryOperations.SecureClear(power);
            SecureMemoryOperations.SecureClear(nextPower);
            for (var i = 0; i < coeffPoints.Length; i++)
            {
                coeffPoints[i].Clear();
            }
        }
    }

    /// <summary>
    /// Internal deterministic key generation helper for RFC 9591 Appendix E.1 test vector verification.
    /// </summary>
    internal static FrostKeyPackage GenerateKeysDeterministic(
        ReadOnlySpan<byte> groupSecretKey,
        byte[][] higherCoefficients,
        int maxParticipants,
        SecurityPolicyOptions? policy = null)
    {
        ValidatePolicy(policy);
        var threshold = higherCoefficients.Length + 1;
        ValidateKeygenParameters(maxParticipants, threshold);

        if (!IsNonZeroScalar(groupSecretKey))
        {
            throw new ArgumentException("Group secret key must be a valid non-zero canonical scalar.", nameof(groupSecretKey));
        }

        var coeffs = new byte[threshold][];
        try
        {
            coeffs[0] = groupSecretKey.ToArray();
            for (var i = 0; i < higherCoefficients.Length; i++)
            {
                if (!IsCanonicalScalar(higherCoefficients[i]))
                {
                    throw new ArgumentException($"Coefficient {i + 1} is not a canonical scalar.", nameof(higherCoefficients));
                }

                coeffs[i + 1] = higherCoefficients[i].ToArray();
            }

            return BuildKeyPackageFromPolynomial(coeffs, maxParticipants);
        }
        finally
        {
            for (var i = 0; i < coeffs.Length; i++)
            {
                if (coeffs[i] is not null)
                {
                    SecureMemoryOperations.SecureClear(coeffs[i]);
                }
            }
        }
    }

    /// <summary>
    /// Internal deterministic Round 1 commitment helper for RFC 9591 Appendix E.1 test vector verification.
    /// </summary>
    internal static (FrostSigningNonces Nonces, FrostSigningCommitment Commitment, byte[] HidingNonce, byte[] BindingNonce)
        CommitDeterministic(
            FrostKeyShare keyShare,
            ReadOnlySpan<byte> hidingRandomness,
            ReadOnlySpan<byte> bindingRandomness,
            SecurityPolicyOptions? policy = null)
    {
        ArgumentHelper.ThrowIfNull(keyShare);
        keyShare.ThrowIfDisposed();
        ValidatePolicy(policy);

        if (hidingRandomness.Length != 32 || bindingRandomness.Length != 32)
        {
            throw new ArgumentException("Deterministic nonce randomness must be exactly 32 bytes.");
        }

        Span<byte> hidingNonce = stackalloc byte[ScalarSize];
        Span<byte> bindingNonce = stackalloc byte[ScalarSize];
        try
        {
            ComputeH3(hidingRandomness, keyShare.SecretShare, hidingNonce);
            ComputeH3(bindingRandomness, keyShare.SecretShare, bindingNonce);

            var result = TryCommitWithRandomness(keyShare, hidingRandomness, bindingRandomness)
                ?? throw new CryptographicException("Deterministic randomness produced a zero nonce.");

            return (result.Nonces, result.Commitment, hidingNonce.ToArray(), bindingNonce.ToArray());
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hidingNonce);
            SecureMemoryOperations.SecureClear(bindingNonce);
        }
    }

    /// <summary>
    /// Internal binding factor helper for RFC 9591 Appendix E.1 intermediate vector verification.
    /// </summary>
    internal static byte[][] ComputeBindingFactorsForTest(
        ReadOnlySpan<byte> groupPublicKey,
        IReadOnlyList<FrostSigningCommitment> commitments,
        ReadOnlySpan<byte> message)
    {
        var sorted = ValidateAndSortCommitments(commitments, int.MaxValue, out var decoded);
        try
        {
            return ComputeBindingFactorsCore(groupPublicKey, sorted, message);
        }
        finally
        {
            ClearPoints(decoded);
        }
    }

    private static FrostKeyPackage BuildKeyPackageFromPolynomial(byte[][] coeffs, int maxParticipants)
    {
        var threshold = coeffs.Length;
        var vssCommitments = new byte[threshold][];
        var keyShares = new FrostKeyShare[maxParticipants];
        var verificationShares = new FrostVerificationShare[maxParticipants];

        Span<byte> x = stackalloc byte[ScalarSize];
        Span<byte> y = stackalloc byte[ScalarSize];
        Span<byte> temp = stackalloc byte[ScalarSize];
        Point4 point = default;

        try
        {
            for (var k = 0; k < threshold; k++)
            {
                ScalarBaseMult(out point, coeffs[k]);
                var commBytes = new byte[ElementSize];
                if (!TrySerializeElement(in point, commBytes))
                {
                    throw new CryptographicException("VSS polynomial commitment is the identity element.");
                }

                vssCommitments[k] = commBytes;
            }

            var groupPublicKey = vssCommitments[0].ToArray();

            for (var id = 1; id <= maxParticipants; id++)
            {
                ScalarFromInt(id, x);

                // Horner evaluation: f(x) = (((a_{t-1} * x + a_{t-2}) * x) + ... + a_0) mod L
                coeffs[threshold - 1].CopyTo(y);
                for (var k = threshold - 2; k >= 0; k--)
                {
                    ScalarMul(y, x, temp);
                    ScalarAdd(temp, coeffs[k], y);
                }

                ScalarBaseMult(out point, y);
                var pkI = new byte[ElementSize];
                if (!TrySerializeElement(in point, pkI))
                {
                    throw new CryptographicException($"Participant {id} verification share is the identity element.");
                }

                var shareCopy = y.ToArray();
                try
                {
                    keyShares[id - 1] = new FrostKeyShare(id, shareCopy, pkI, groupPublicKey, threshold, maxParticipants);
                    verificationShares[id - 1] = new FrostVerificationShare(id, pkI);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(shareCopy);
                }
            }

            return new FrostKeyPackage(
                groupPublicKey,
                keyShares,
                verificationShares,
                vssCommitments,
                threshold,
                maxParticipants);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(x);
            SecureMemoryOperations.SecureClear(y);
            SecureMemoryOperations.SecureClear(temp);
            point.Clear();
        }
    }

    private static (FrostSigningNonces Nonces, FrostSigningCommitment Commitment)? TryCommitWithRandomness(
        FrostKeyShare keyShare,
        ReadOnlySpan<byte> hidingRand,
        ReadOnlySpan<byte> bindingRand)
    {
        var hidingNonce = new byte[ScalarSize];
        var bindingNonce = new byte[ScalarSize];
        var hidingComm = new byte[ElementSize];
        var bindingComm = new byte[ElementSize];
        Point4 hidingPoint = default;
        Point4 bindingPoint = default;
        var succeeded = false;

        try
        {
            ComputeH3(hidingRand, keyShare.SecretShare, hidingNonce);
            ComputeH3(bindingRand, keyShare.SecretShare, bindingNonce);

            if (!IsNonZeroScalar(hidingNonce) || !IsNonZeroScalar(bindingNonce))
            {
                return null;
            }

            ScalarBaseMult(out hidingPoint, hidingNonce);
            ScalarBaseMult(out bindingPoint, bindingNonce);

            if (!TrySerializeElement(in hidingPoint, hidingComm) ||
                !TrySerializeElement(in bindingPoint, bindingComm))
            {
                return null;
            }

            var nonces = new FrostSigningNonces(
                keyShare.Identifier,
                hidingNonce,
                bindingNonce,
                hidingComm,
                bindingComm);
            var commitment = new FrostSigningCommitment(keyShare.Identifier, hidingComm, bindingComm);
            succeeded = true;
            return (nonces, commitment);
        }
        finally
        {
            hidingPoint.Clear();
            bindingPoint.Clear();
            if (!succeeded)
            {
                SecureMemoryOperations.SecureClear(hidingNonce);
                SecureMemoryOperations.SecureClear(bindingNonce);
            }
        }
    }

    private static void ValidatePolicy(SecurityPolicyOptions? policy)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        effectivePolicy.ValidateSignature("ED25519");
        effectivePolicy.ValidateHash("SHA512");
    }

    private static void ValidateKeygenParameters(int maxParticipants, int threshold)
    {
        if (threshold < 2)
        {
            throw new ArgumentOutOfRangeException(nameof(threshold), threshold, "Threshold must be at least 2.");
        }

        if (maxParticipants < threshold)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxParticipants),
                maxParticipants,
                $"MaxParticipants ({maxParticipants}) must be at least Threshold ({threshold}).");
        }
    }

    private struct DecodedCommitment
    {
        internal int Identifier;
        internal Point4 Hiding;
        internal Point4 Binding;

        internal void Clear()
        {
            Hiding.Clear();
            Binding.Clear();
        }
    }

    private static FrostSigningCommitment[] ValidateAndSortCommitments(
        IReadOnlyList<FrostSigningCommitment> commitments,
        int maxParticipants,
        out DecodedCommitment[] decoded)
    {
        var sorted = new FrostSigningCommitment[commitments.Count];
        for (var i = 0; i < commitments.Count; i++)
        {
            var c = commitments[i] ?? throw new ArgumentException("Commitment list contains a null entry.", nameof(commitments));
            if (c.Identifier < 1 || c.Identifier > maxParticipants)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(commitments),
                    c.Identifier,
                    $"Participant identifier {c.Identifier} is outside valid range [1, {maxParticipants}].");
            }

            sorted[i] = c;
        }

        Array.Sort(sorted, static (a, b) => a.Identifier.CompareTo(b.Identifier));

        decoded = new DecodedCommitment[sorted.Length];
        try
        {
            for (var i = 0; i < sorted.Length; i++)
            {
                if (i > 0 && sorted[i].Identifier == sorted[i - 1].Identifier)
                {
                    throw new ArgumentException(
                        $"Duplicate participant identifier {sorted[i].Identifier} in commitment list.",
                        nameof(commitments));
                }

                if (!TryDeserializeElement(sorted[i].HidingCommitment, out var d) ||
                    !TryDeserializeElement(sorted[i].BindingCommitment, out var e))
                {
                    throw new ArgumentException(
                        $"Invalid Ed25519 commitment point for participant {sorted[i].Identifier}.",
                        nameof(commitments));
                }

                decoded[i] = new DecodedCommitment
                {
                    Identifier = sorted[i].Identifier,
                    Hiding = d,
                    Binding = e
                };
            }

            return sorted;
        }
        catch
        {
            ClearPoints(decoded);
            throw;
        }
    }

    private static int FindParticipantIndex(FrostSigningCommitment[] sortedCommitments, int identifier)
    {
        for (var i = 0; i < sortedCommitments.Length; i++)
        {
            if (sortedCommitments[i].Identifier == identifier)
            {
                return i;
            }
        }

        return -1;
    }

    private static byte[][] ComputeBindingFactorsCore(
        ReadOnlySpan<byte> groupPublicKey,
        FrostSigningCommitment[] sortedCommitments,
        ReadOnlySpan<byte> message)
    {
        // rho_input_prefix = group_public_key || H4(msg) || H5(encode_group_commitment_list(commitments))
        Span<byte> rhoInput = stackalloc byte[ElementSize + 64 + 64 + ScalarSize];
        var encodedListLength = sortedCommitments.Length * (ScalarSize + ElementSize + ElementSize);
        var encodedListBuffer = ArrayPool<byte>.Shared.Rent(encodedListLength);

        try
        {
            var offset = 0;
            for (var i = 0; i < sortedCommitments.Length; i++)
            {
                ScalarFromInt(sortedCommitments[i].Identifier, encodedListBuffer.AsSpan(offset, ScalarSize));
                offset += ScalarSize;
                sortedCommitments[i].HidingCommitment.CopyTo(encodedListBuffer.AsSpan(offset, ElementSize));
                offset += ElementSize;
                sortedCommitments[i].BindingCommitment.CopyTo(encodedListBuffer.AsSpan(offset, ElementSize));
                offset += ElementSize;
            }

            groupPublicKey.CopyTo(rhoInput.Slice(0, ElementSize));
            ComputeH4(message, rhoInput.Slice(ElementSize, 64));
            ComputeH5(encodedListBuffer.AsSpan(0, encodedListLength), rhoInput.Slice(ElementSize + 64, 64));

            var factors = new byte[sortedCommitments.Length][];
            for (var i = 0; i < sortedCommitments.Length; i++)
            {
                ScalarFromInt(sortedCommitments[i].Identifier, rhoInput.Slice(ElementSize + 128, ScalarSize));
                factors[i] = new byte[ScalarSize];
                ComputeH1(rhoInput, factors[i]);
            }

            return factors;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rhoInput);
            SecureMemoryOperations.SecureClear(encodedListBuffer.AsSpan(0, encodedListLength));
            ArrayPool<byte>.Shared.Return(encodedListBuffer);
        }
    }

    private static Point4 ComputeGroupCommitmentCore(DecodedCommitment[] decodedCommitments, byte[][] bindingFactors)
    {
        Point4 acc = IdentityPoint;
        Point4 scaledBinding = default;
        try
        {
            for (var i = 0; i < decodedCommitments.Length; i++)
            {
                ScalarMult(out scaledBinding, in decodedCommitments[i].Binding, bindingFactors[i]);
                PointAdd(ref acc, in decodedCommitments[i].Hiding);
                PointAdd(ref acc, in scaledBinding);
            }

            return acc;
        }
        finally
        {
            scaledBinding.Clear();
        }
    }

    private static void ComputeChallengeCore(
        ReadOnlySpan<byte> groupCommitmentEnc,
        ReadOnlySpan<byte> groupPublicKey,
        ReadOnlySpan<byte> message,
        Span<byte> challengeDestination)
    {
        Span<byte> hash = stackalloc byte[64];
        try
        {
            Sha512Three(groupCommitmentEnc, groupPublicKey, message, hash);
            ReduceHashToScalar(hash, challengeDestination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hash);
        }
    }

    private static void ComputeLagrangeCoefficient(
        FrostSigningCommitment[] sortedCommitments,
        int targetId,
        Span<byte> destination)
    {
        var xi = new BigInteger(targetId);
        var num = BigInteger.One;
        var den = BigInteger.One;

        for (var i = 0; i < sortedCommitments.Length; i++)
        {
            var xjId = sortedCommitments[i].Identifier;
            if (xjId == targetId)
            {
                continue;
            }

            var xj = new BigInteger(xjId);
            num = (num * xj) % GroupOrder;
            var diff = (xj - xi) % GroupOrder;
            if (diff.Sign < 0)
            {
                diff += GroupOrder;
            }

            den = (den * diff) % GroupOrder;
        }

        if (den.IsZero)
        {
            throw new ArgumentException("Duplicate participant identifiers detected during Lagrange interpolation.");
        }

        var invDen = BigInteger.ModPow(den, GroupOrder - 2, GroupOrder);
        var lambda = (num * invDen) % GroupOrder;
        WriteBigIntegerLittleEndian(lambda, destination);
    }

    private static bool VerifySignatureShareCore(
        in Point4 pkI,
        in DecodedCommitment commitment,
        ReadOnlySpan<byte> sigShare,
        ReadOnlySpan<byte> bindingFactor,
        ReadOnlySpan<byte> challenge,
        FrostSigningCommitment[] sortedCommitments,
        int identifier)
    {
        Span<byte> lambda = stackalloc byte[ScalarSize];
        Span<byte> cLambda = stackalloc byte[ScalarSize];
        Point4 lhs = default;
        Point4 rhs = commitment.Hiding;
        Point4 scaledBinding = default;
        Point4 scaledPk = default;

        try
        {
            ComputeLagrangeCoefficient(sortedCommitments, identifier, lambda);
            ScalarMul(challenge, lambda, cLambda);

            // lhs = [z_i]B
            ScalarBaseMult(out lhs, sigShare);

            // rhs = D_i + [rho_i]E_i + [c * lambda_i]Y_i
            ScalarMult(out scaledBinding, in commitment.Binding, bindingFactor);
            PointAdd(ref rhs, in scaledBinding);
            ScalarMult(out scaledPk, in pkI, cLambda);
            PointAdd(ref rhs, in scaledPk);

            return PointsEqual(in lhs, in rhs);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(lambda);
            SecureMemoryOperations.SecureClear(cLambda);
            lhs.Clear();
            rhs.Clear();
            scaledBinding.Clear();
            scaledPk.Clear();
        }
    }

    private static void ComputeH1(ReadOnlySpan<byte> input, Span<byte> scalarDestination)
    {
        Span<byte> hash = stackalloc byte[64];
        try
        {
            Sha512Three(ContextBytes, RhoLabel, input, hash);
            ReduceHashToScalar(hash, scalarDestination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hash);
        }
    }

    private static void ComputeH3(ReadOnlySpan<byte> randomness, ReadOnlySpan<byte> secretEnc, Span<byte> scalarDestination)
    {
        Span<byte> hash = stackalloc byte[64];
        try
        {
            Sha512Four(ContextBytes, NonceLabel, randomness, secretEnc, hash);
            ReduceHashToScalar(hash, scalarDestination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(hash);
        }
    }

    private static void ComputeH4(ReadOnlySpan<byte> message, Span<byte> hashDestination)
    {
        Sha512Three(ContextBytes, MsgLabel, message, hashDestination);
    }

    private static void ComputeH5(ReadOnlySpan<byte> encodedCommitments, Span<byte> hashDestination)
    {
        Sha512Three(ContextBytes, ComLabel, encodedCommitments, hashDestination);
    }

    private static void Sha512Three(
        ReadOnlySpan<byte> part1,
        ReadOnlySpan<byte> part2,
        ReadOnlySpan<byte> part3,
        Span<byte> destination)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        AppendSpan(hasher, part1);
        AppendSpan(hasher, part2);
        AppendSpan(hasher, part3);
        FinishHash(hasher, destination);
    }

    private static void Sha512Four(
        ReadOnlySpan<byte> part1,
        ReadOnlySpan<byte> part2,
        ReadOnlySpan<byte> part3,
        ReadOnlySpan<byte> part4,
        Span<byte> destination)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        AppendSpan(hasher, part1);
        AppendSpan(hasher, part2);
        AppendSpan(hasher, part3);
        AppendSpan(hasher, part4);
        FinishHash(hasher, destination);
    }

    private static void AppendSpan(IncrementalHash hasher, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

#if NETSTANDARD2_0
        var rented = ArrayPool<byte>.Shared.Rent(data.Length);
        try
        {
            data.CopyTo(rented);
            hasher.AppendData(rented, 0, data.Length);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(rented.AsSpan(0, data.Length));
            ArrayPool<byte>.Shared.Return(rented);
        }
#else
        hasher.AppendData(data);
#endif
    }

    private static void FinishHash(IncrementalHash hasher, Span<byte> destination)
    {
#if NETSTANDARD2_0
        var result = hasher.GetHashAndReset();
        try
        {
            result.CopyTo(destination);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(result);
        }
#else
        hasher.TryGetHashAndReset(destination, out _);
#endif
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Scalar arithmetic modulo L
    // ─────────────────────────────────────────────────────────────────────────

    private static void GenerateRandomNonZeroScalar(Span<byte> destination)
    {
        Span<byte> wide = stackalloc byte[64];
        try
        {
            do
            {
                SecureRandomNumberGenerator.Fill(wide);
                ReduceHashToScalar(wide, destination);
            }
            while (!IsNonZeroScalar(destination));
        }
        finally
        {
            SecureMemoryOperations.SecureClear(wide);
        }
    }

    private static void ScalarFromInt(int value, Span<byte> destination)
    {
        destination.Clear();
        BinaryHelpers.WriteUInt32LittleEndian(destination, (uint)value);
    }

    private static bool IsCanonicalScalar(ReadOnlySpan<byte> scalar)
    {
        if (scalar.Length != ScalarSize)
        {
            return false;
        }

        for (var i = 31; i >= 0; i--)
        {
            if (scalar[i] < OrderBytes[i])
            {
                return true;
            }

            if (scalar[i] > OrderBytes[i])
            {
                return false;
            }
        }

        return false;
    }

    private static bool IsNonZeroScalar(ReadOnlySpan<byte> scalar)
    {
        if (!IsCanonicalScalar(scalar))
        {
            return false;
        }

        var acc = 0;
        for (var i = 0; i < ScalarSize; i++)
        {
            acc |= scalar[i];
        }

        return acc != 0;
    }

    private static void ReduceHashToScalar(ReadOnlySpan<byte> hash64, Span<byte> scalar32)
    {
        Span<long> x = stackalloc long[64];
        try
        {
            for (var i = 0; i < 64; i++)
            {
                x[i] = hash64[i];
            }

            ModL(scalar32, x);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(x);
        }
    }

    private static void ScalarAdd(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> destination)
    {
        Span<long> x = stackalloc long[64];
        try
        {
            for (var i = 0; i < 32; i++)
            {
                x[i] = (long)a[i] + b[i];
            }

            ModL(destination, x);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(x);
        }
    }

    private static void ScalarMul(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> destination)
    {
        Span<long> x = stackalloc long[64];
        try
        {
            for (var i = 0; i < 32; i++)
            {
                long ai = a[i];
                for (var j = 0; j < 32; j++)
                {
                    x[i + j] += ai * b[j];
                }
            }

            ModL(destination, x);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(x);
        }
    }

    private static void ModL(Span<byte> r, Span<long> x)
    {
        for (var i = 63; i >= 32; i--)
        {
            long carry = 0;
            for (var j = i - 32; j < i - 12; j++)
            {
                x[j] += carry - (16 * x[i] * OrderBytes[j - (i - 32)]);
                carry = (x[j] + 128) >> 8;
                x[j] -= carry << 8;
            }

            x[i - 12] += carry;
            x[i] = 0;
        }

        long carry2 = 0;
        for (var j = 0; j < 32; j++)
        {
            x[j] += carry2 - ((x[31] >> 4) * OrderBytes[j]);
            carry2 = x[j] >> 8;
            x[j] &= 255;
        }

        for (var j = 0; j < 32; j++)
        {
            x[j] -= carry2 * OrderBytes[j];
        }

        for (var i = 0; i < 32; i++)
        {
            x[i + 1] += x[i] >> 8;
            r[i] = (byte)(x[i] & 255);
        }
    }

    private static void WriteBigIntegerLittleEndian(BigInteger value, Span<byte> destination)
    {
        destination.Clear();
        var bytes = value.ToByteArray();
        try
        {
            var copyLen = Math.Min(bytes.Length, ScalarSize);
            for (var i = 0; i < copyLen; i++)
            {
                destination[i] = bytes[i];
            }
        }
        finally
        {
            SecureMemoryOperations.SecureClear(bytes);
        }
    }

    private static void ClearPoints(DecodedCommitment[] commitments)
    {
        for (var i = 0; i < commitments.Length; i++)
        {
            commitments[i].Clear();
        }
    }

    private static void ClearArrays(byte[][] arrays)
    {
        for (var i = 0; i < arrays.Length; i++)
        {
            if (arrays[i] is not null)
            {
                SecureMemoryOperations.SecureClear(arrays[i]);
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Edwards25519 curve arithmetic (extended twisted Edwards coordinates)
    // ─────────────────────────────────────────────────────────────────────────

    [StructLayout(LayoutKind.Sequential)]
    private struct Gf16
    {
        internal long V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15;

        internal Gf16(
            long v0, long v1, long v2, long v3,
            long v4, long v5, long v6, long v7,
            long v8, long v9, long v10, long v11,
            long v12, long v13, long v14, long v15)
        {
            V0 = v0; V1 = v1; V2 = v2; V3 = v3;
            V4 = v4; V5 = v5; V6 = v6; V7 = v7;
            V8 = v8; V9 = v9; V10 = v10; V11 = v11;
            V12 = v12; V13 = v13; V14 = v14; V15 = v15;
        }

#if !NET8_0_OR_GREATER
        internal readonly void CopyTo(Span<long> destination)
        {
            destination[0] = V0; destination[1] = V1; destination[2] = V2; destination[3] = V3;
            destination[4] = V4; destination[5] = V5; destination[6] = V6; destination[7] = V7;
            destination[8] = V8; destination[9] = V9; destination[10] = V10; destination[11] = V11;
            destination[12] = V12; destination[13] = V13; destination[14] = V14; destination[15] = V15;
        }
#endif

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            Volatile.Write(ref V0, 0);
            Volatile.Write(ref V1, 0);
            Volatile.Write(ref V2, 0);
            Volatile.Write(ref V3, 0);
            Volatile.Write(ref V4, 0);
            Volatile.Write(ref V5, 0);
            Volatile.Write(ref V6, 0);
            Volatile.Write(ref V7, 0);
            Volatile.Write(ref V8, 0);
            Volatile.Write(ref V9, 0);
            Volatile.Write(ref V10, 0);
            Volatile.Write(ref V11, 0);
            Volatile.Write(ref V12, 0);
            Volatile.Write(ref V13, 0);
            Volatile.Write(ref V14, 0);
            Volatile.Write(ref V15, 0);
            Thread.MemoryBarrier();
        }
    }

    private struct Point4
    {
        internal Gf16 X;
        internal Gf16 Y;
        internal Gf16 Z;
        internal Gf16 T;

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        internal void Clear()
        {
            X.Clear();
            Y.Clear();
            Z.Clear();
            T.Clear();
        }
    }

    private static readonly Gf16 Gf0 = new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    private static readonly Gf16 Gf1 = new(1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    private static readonly Gf16 GfD = new(
        0x78a3, 0x1359, 0x4dca, 0x75eb,
        0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7,
        0xfe73, 0x2b6f, 0x6cee, 0x5203);
    private static readonly Gf16 GfD2 = new(
        0xf159, 0x26b2, 0x9b94, 0xebd6,
        0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e,
        0xfce7, 0x56df, 0xd9dc, 0x2406);
    private static readonly Gf16 GfX = new(
        0xd51a, 0x8f25, 0x2d60, 0xc956,
        0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
        0x53fe, 0xcd6e, 0x36d3, 0x2169);
    private static readonly Gf16 GfY = new(
        0x6658, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666);
    private static readonly Gf16 GfI = new(
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee,
        0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
        0xdf0b, 0x4fc1, 0x2480, 0x2b83);

    private static Point4 IdentityPoint => new()
    {
        X = Gf0,
        Y = Gf1,
        Z = Gf1,
        T = Gf0
    };

    private static bool TrySerializeElement(in Point4 point, Span<byte> destination)
    {
        PackPoint(destination, in point);
        return !SecureMemoryOperations.ConstantTimeEquals(destination, IdentityEncoding);
    }

    private static bool TryDeserializeElement(ReadOnlySpan<byte> encoded, out Point4 point)
    {
        point = default;
        if (encoded.Length != ElementSize || !IsCanonicalFieldY(encoded))
        {
            return false;
        }

        // RFC 9591 §6.1: reject identity element.
        if (SecureMemoryOperations.ConstantTimeEquals(encoded, IdentityEncoding))
        {
            return false;
        }

        if (!UnpackPositive(out point, encoded))
        {
            point.Clear();
            return false;
        }

        // RFC 9591 §6.1: verify prime-order subgroup membership ([L]P == Identity).
        Span<byte> checkEnc = stackalloc byte[ElementSize];
        Point4 checkPoint = default;
        try
        {
            ScalarMult(out checkPoint, in point, OrderBytes);
            PackPoint(checkEnc, in checkPoint);
            if (!SecureMemoryOperations.ConstantTimeEquals(checkEnc, IdentityEncoding))
            {
                point.Clear();
                return false;
            }

            return true;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(checkEnc);
            checkPoint.Clear();
        }
    }

    private static bool PointsEqual(in Point4 a, in Point4 b)
    {
        Span<byte> aEnc = stackalloc byte[ElementSize];
        Span<byte> bEnc = stackalloc byte[ElementSize];
        try
        {
            PackPoint(aEnc, in a);
            PackPoint(bEnc, in b);
            return SecureMemoryOperations.ConstantTimeEquals(aEnc, bEnc);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(aEnc);
            SecureMemoryOperations.SecureClear(bEnc);
        }
    }

    private static bool IsCanonicalFieldY(ReadOnlySpan<byte> encoded)
    {
        for (var i = 31; i >= 0; i--)
        {
            var b = i == 31 ? encoded[i] & 0x7F : encoded[i];
            var p = i == 31 ? 0x7F : i == 0 ? 0xED : 0xFF;
            if (b < p)
            {
                return true;
            }

            if (b > p)
            {
                return false;
            }
        }

        return false;
    }

    private static bool UnpackPositive(out Point4 r, ReadOnlySpan<byte> p)
    {
        r = default;
        Gf16 t = default;
        Gf16 chk = default;
        Gf16 num = default;
        Gf16 den = default;
        Gf16 den2 = default;
        Gf16 den4 = default;
        Gf16 den6 = default;
        Span<byte> xBytes = stackalloc byte[32];

        try
        {
            r.Z = Gf1;
            Unpack25519(out r.Y, p);
            S(ref num, in r.Y);
            M(ref den, in num, in GfD);
            Z(ref num, in num, in r.Z);
            A(ref den, in r.Z, in den);

            S(ref den2, in den);
            S(ref den4, in den2);
            M(ref den6, in den4, in den2);
            M(ref t, in den6, in num);
            M(ref t, in t, in den);

            Pow2523(ref t, in t);
            M(ref t, in t, in num);
            M(ref t, in t, in den);
            M(ref t, in t, in den);
            M(ref r.X, in t, in den);

            S(ref chk, in r.X);
            M(ref chk, in chk, in den);
            if (!FieldEquals(in chk, in num))
            {
                M(ref r.X, in r.X, in GfI);
            }

            S(ref chk, in r.X);
            M(ref chk, in chk, in den);
            if (!FieldEquals(in chk, in num))
            {
                return false;
            }

            // RFC 8032 §5.1.3: reject non-canonical sign-bit=1 when x == 0.
            Pack25519(xBytes, in r.X);
            var signBit = (p[31] >> 7) & 1;
            if (signBit != 0 && IsAllZero32(xBytes))
            {
                return false;
            }

            if ((xBytes[0] & 1) != signBit)
            {
                Z(ref r.X, in Gf0, in r.X);
            }

            M(ref r.T, in r.X, in r.Y);
            return true;
        }
        finally
        {
            t.Clear();
            chk.Clear();
            num.Clear();
            den.Clear();
            den2.Clear();
            den4.Clear();
            den6.Clear();
            SecureMemoryOperations.SecureClear(xBytes);
        }
    }

    private static bool IsAllZero32(ReadOnlySpan<byte> bytes)
    {
        var acc = 0;
        for (var i = 0; i < 32; i++)
        {
            acc |= bytes[i];
        }

        return acc == 0;
    }

    private static void ScalarBaseMult(out Point4 p, ReadOnlySpan<byte> s)
    {
        Point4 basePoint = default;
        try
        {
            basePoint.X = GfX;
            basePoint.Y = GfY;
            basePoint.Z = Gf1;
            M(ref basePoint.T, in GfX, in GfY);

            ScalarMult(out p, in basePoint, s);
        }
        finally
        {
            basePoint.Clear();
        }
    }

    private static void ScalarMult(out Point4 p, in Point4 point, ReadOnlySpan<byte> s)
    {
        p = IdentityPoint;
        Point4 q = point;
        try
        {
            for (var i = 255; i >= 0; i--)
            {
                var b = (s[i / 8] >> (i & 7)) & 1;
                Cswap(ref p, ref q, b);
                PointAdd(ref q, in p);
                PointAdd(ref p, in p);
                Cswap(ref p, ref q, b);
            }
        }
        finally
        {
            q.Clear();
        }
    }

    private static void PointAdd(ref Point4 p, in Point4 q)
    {
        Gf16 a = default;
        Gf16 b = default;
        Gf16 c = default;
        Gf16 d = default;
        Gf16 e = default;
        Gf16 f = default;
        Gf16 g = default;
        Gf16 h = default;
        Gf16 t = default;
        try
        {
            Z(ref a, in p.Y, in p.X);
            Z(ref t, in q.Y, in q.X);
            M(ref a, in a, in t);
            A(ref b, in p.X, in p.Y);
            A(ref t, in q.X, in q.Y);
            M(ref b, in b, in t);
            M(ref c, in p.T, in q.T);
            M(ref c, in c, in GfD2);
            M(ref d, in p.Z, in q.Z);
            A(ref d, in d, in d);
            Z(ref e, in b, in a);
            Z(ref f, in d, in c);
            A(ref g, in d, in c);
            A(ref h, in b, in a);

            M(ref p.X, in e, in f);
            M(ref p.Y, in h, in g);
            M(ref p.Z, in g, in f);
            M(ref p.T, in e, in h);
        }
        finally
        {
            a.Clear();
            b.Clear();
            c.Clear();
            d.Clear();
            e.Clear();
            f.Clear();
            g.Clear();
            h.Clear();
            t.Clear();
        }
    }

    private static void PackPoint(Span<byte> r, in Point4 p)
    {
        Gf16 tx = default;
        Gf16 ty = default;
        Gf16 zi = default;
        try
        {
            Inv25519(ref zi, in p.Z);
            M(ref tx, in p.X, in zi);
            M(ref ty, in p.Y, in zi);

            Pack25519(r, in ty);
            r[31] ^= (byte)(Par25519(in tx) << 7);
        }
        finally
        {
            tx.Clear();
            ty.Clear();
            zi.Clear();
        }
    }

    private static int Par25519(in Gf16 a)
    {
        Span<byte> d = stackalloc byte[32];
        try
        {
            Pack25519(d, in a);
            return d[0] & 1;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(d);
        }
    }

    private static bool FieldEquals(in Gf16 a, in Gf16 b)
    {
        Span<byte> c = stackalloc byte[32];
        Span<byte> d = stackalloc byte[32];
        try
        {
            Pack25519(c, in a);
            Pack25519(d, in b);
            return SecureMemoryOperations.ConstantTimeEquals(c, d);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(c);
            SecureMemoryOperations.SecureClear(d);
        }
    }

    private static void Cswap(ref Point4 p, ref Point4 q, int b)
    {
        Sel25519(ref p.X, ref q.X, b);
        Sel25519(ref p.Y, ref q.Y, b);
        Sel25519(ref p.Z, ref q.Z, b);
        Sel25519(ref p.T, ref q.T, b);
    }

    private static void Car25519(ref Gf16 o)
    {
        long c;
        o.V0 += 1L << 16; c = o.V0 >> 16; o.V1 += c - 1; o.V0 -= c << 16;
        o.V1 += 1L << 16; c = o.V1 >> 16; o.V2 += c - 1; o.V1 -= c << 16;
        o.V2 += 1L << 16; c = o.V2 >> 16; o.V3 += c - 1; o.V2 -= c << 16;
        o.V3 += 1L << 16; c = o.V3 >> 16; o.V4 += c - 1; o.V3 -= c << 16;
        o.V4 += 1L << 16; c = o.V4 >> 16; o.V5 += c - 1; o.V4 -= c << 16;
        o.V5 += 1L << 16; c = o.V5 >> 16; o.V6 += c - 1; o.V5 -= c << 16;
        o.V6 += 1L << 16; c = o.V6 >> 16; o.V7 += c - 1; o.V6 -= c << 16;
        o.V7 += 1L << 16; c = o.V7 >> 16; o.V8 += c - 1; o.V7 -= c << 16;
        o.V8 += 1L << 16; c = o.V8 >> 16; o.V9 += c - 1; o.V8 -= c << 16;
        o.V9 += 1L << 16; c = o.V9 >> 16; o.V10 += c - 1; o.V9 -= c << 16;
        o.V10 += 1L << 16; c = o.V10 >> 16; o.V11 += c - 1; o.V10 -= c << 16;
        o.V11 += 1L << 16; c = o.V11 >> 16; o.V12 += c - 1; o.V11 -= c << 16;
        o.V12 += 1L << 16; c = o.V12 >> 16; o.V13 += c - 1; o.V12 -= c << 16;
        o.V13 += 1L << 16; c = o.V13 >> 16; o.V14 += c - 1; o.V13 -= c << 16;
        o.V14 += 1L << 16; c = o.V14 >> 16; o.V15 += c - 1; o.V14 -= c << 16;
        o.V15 += 1L << 16; c = o.V15 >> 16; o.V0 += 38 * (c - 1); o.V15 -= c << 16;
    }

    private static void Sel25519(ref Gf16 p, ref Gf16 q, int b)
    {
        long c = ~(b - 1);
        long t;
        t = c & (p.V0 ^ q.V0); p.V0 ^= t; q.V0 ^= t;
        t = c & (p.V1 ^ q.V1); p.V1 ^= t; q.V1 ^= t;
        t = c & (p.V2 ^ q.V2); p.V2 ^= t; q.V2 ^= t;
        t = c & (p.V3 ^ q.V3); p.V3 ^= t; q.V3 ^= t;
        t = c & (p.V4 ^ q.V4); p.V4 ^= t; q.V4 ^= t;
        t = c & (p.V5 ^ q.V5); p.V5 ^= t; q.V5 ^= t;
        t = c & (p.V6 ^ q.V6); p.V6 ^= t; q.V6 ^= t;
        t = c & (p.V7 ^ q.V7); p.V7 ^= t; q.V7 ^= t;
        t = c & (p.V8 ^ q.V8); p.V8 ^= t; q.V8 ^= t;
        t = c & (p.V9 ^ q.V9); p.V9 ^= t; q.V9 ^= t;
        t = c & (p.V10 ^ q.V10); p.V10 ^= t; q.V10 ^= t;
        t = c & (p.V11 ^ q.V11); p.V11 ^= t; q.V11 ^= t;
        t = c & (p.V12 ^ q.V12); p.V12 ^= t; q.V12 ^= t;
        t = c & (p.V13 ^ q.V13); p.V13 ^= t; q.V13 ^= t;
        t = c & (p.V14 ^ q.V14); p.V14 ^= t; q.V14 ^= t;
        t = c & (p.V15 ^ q.V15); p.V15 ^= t; q.V15 ^= t;
    }

    private static void Pack25519(Span<byte> o, in Gf16 n)
    {
        Gf16 t = n;
        Gf16 m = default;
        try
        {
            Car25519(ref t);
            Car25519(ref t);
            Car25519(ref t);

            for (var j = 0; j < 2; j++)
            {
                m.V0 = t.V0 - 0xFFED;
                m.V1 = t.V1 - 0xFFFF - ((m.V0 >> 16) & 1); m.V0 &= 0xFFFF;
                m.V2 = t.V2 - 0xFFFF - ((m.V1 >> 16) & 1); m.V1 &= 0xFFFF;
                m.V3 = t.V3 - 0xFFFF - ((m.V2 >> 16) & 1); m.V2 &= 0xFFFF;
                m.V4 = t.V4 - 0xFFFF - ((m.V3 >> 16) & 1); m.V3 &= 0xFFFF;
                m.V5 = t.V5 - 0xFFFF - ((m.V4 >> 16) & 1); m.V4 &= 0xFFFF;
                m.V6 = t.V6 - 0xFFFF - ((m.V5 >> 16) & 1); m.V5 &= 0xFFFF;
                m.V7 = t.V7 - 0xFFFF - ((m.V6 >> 16) & 1); m.V6 &= 0xFFFF;
                m.V8 = t.V8 - 0xFFFF - ((m.V7 >> 16) & 1); m.V7 &= 0xFFFF;
                m.V9 = t.V9 - 0xFFFF - ((m.V8 >> 16) & 1); m.V8 &= 0xFFFF;
                m.V10 = t.V10 - 0xFFFF - ((m.V9 >> 16) & 1); m.V9 &= 0xFFFF;
                m.V11 = t.V11 - 0xFFFF - ((m.V10 >> 16) & 1); m.V10 &= 0xFFFF;
                m.V12 = t.V12 - 0xFFFF - ((m.V11 >> 16) & 1); m.V11 &= 0xFFFF;
                m.V13 = t.V13 - 0xFFFF - ((m.V12 >> 16) & 1); m.V12 &= 0xFFFF;
                m.V14 = t.V14 - 0xFFFF - ((m.V13 >> 16) & 1); m.V13 &= 0xFFFF;
                m.V15 = t.V15 - 0x7FFF - ((m.V14 >> 16) & 1);
                var b = (int)((m.V15 >> 16) & 1);
                m.V14 &= 0xFFFF;
                Sel25519(ref t, ref m, 1 - b);
            }

            o[0] = (byte)(t.V0 & 0xFF); o[1] = (byte)(t.V0 >> 8);
            o[2] = (byte)(t.V1 & 0xFF); o[3] = (byte)(t.V1 >> 8);
            o[4] = (byte)(t.V2 & 0xFF); o[5] = (byte)(t.V2 >> 8);
            o[6] = (byte)(t.V3 & 0xFF); o[7] = (byte)(t.V3 >> 8);
            o[8] = (byte)(t.V4 & 0xFF); o[9] = (byte)(t.V4 >> 8);
            o[10] = (byte)(t.V5 & 0xFF); o[11] = (byte)(t.V5 >> 8);
            o[12] = (byte)(t.V6 & 0xFF); o[13] = (byte)(t.V6 >> 8);
            o[14] = (byte)(t.V7 & 0xFF); o[15] = (byte)(t.V7 >> 8);
            o[16] = (byte)(t.V8 & 0xFF); o[17] = (byte)(t.V8 >> 8);
            o[18] = (byte)(t.V9 & 0xFF); o[19] = (byte)(t.V9 >> 8);
            o[20] = (byte)(t.V10 & 0xFF); o[21] = (byte)(t.V10 >> 8);
            o[22] = (byte)(t.V11 & 0xFF); o[23] = (byte)(t.V11 >> 8);
            o[24] = (byte)(t.V12 & 0xFF); o[25] = (byte)(t.V12 >> 8);
            o[26] = (byte)(t.V13 & 0xFF); o[27] = (byte)(t.V13 >> 8);
            o[28] = (byte)(t.V14 & 0xFF); o[29] = (byte)(t.V14 >> 8);
            o[30] = (byte)(t.V15 & 0xFF); o[31] = (byte)(t.V15 >> 8);
        }
        finally
        {
            m.Clear();
            t.Clear();
        }
    }

    private static void Unpack25519(out Gf16 o, ReadOnlySpan<byte> n)
    {
        o = new Gf16(
            (n[0] & 0xFF) + ((long)(n[1] & 0xFF) << 8),
            (n[2] & 0xFF) + ((long)(n[3] & 0xFF) << 8),
            (n[4] & 0xFF) + ((long)(n[5] & 0xFF) << 8),
            (n[6] & 0xFF) + ((long)(n[7] & 0xFF) << 8),
            (n[8] & 0xFF) + ((long)(n[9] & 0xFF) << 8),
            (n[10] & 0xFF) + ((long)(n[11] & 0xFF) << 8),
            (n[12] & 0xFF) + ((long)(n[13] & 0xFF) << 8),
            (n[14] & 0xFF) + ((long)(n[15] & 0xFF) << 8),
            (n[16] & 0xFF) + ((long)(n[17] & 0xFF) << 8),
            (n[18] & 0xFF) + ((long)(n[19] & 0xFF) << 8),
            (n[20] & 0xFF) + ((long)(n[21] & 0xFF) << 8),
            (n[22] & 0xFF) + ((long)(n[23] & 0xFF) << 8),
            (n[24] & 0xFF) + ((long)(n[25] & 0xFF) << 8),
            (n[26] & 0xFF) + ((long)(n[27] & 0xFF) << 8),
            (n[28] & 0xFF) + ((long)(n[29] & 0xFF) << 8),
            ((n[30] & 0xFF) + ((long)(n[31] & 0xFF) << 8)) & 0x7FFF);
    }

    private static void A(ref Gf16 o, in Gf16 a, in Gf16 b)
    {
        o.V0 = a.V0 + b.V0; o.V1 = a.V1 + b.V1; o.V2 = a.V2 + b.V2; o.V3 = a.V3 + b.V3;
        o.V4 = a.V4 + b.V4; o.V5 = a.V5 + b.V5; o.V6 = a.V6 + b.V6; o.V7 = a.V7 + b.V7;
        o.V8 = a.V8 + b.V8; o.V9 = a.V9 + b.V9; o.V10 = a.V10 + b.V10; o.V11 = a.V11 + b.V11;
        o.V12 = a.V12 + b.V12; o.V13 = a.V13 + b.V13; o.V14 = a.V14 + b.V14; o.V15 = a.V15 + b.V15;
    }

    private static void Z(ref Gf16 o, in Gf16 a, in Gf16 b)
    {
        o.V0 = a.V0 - b.V0; o.V1 = a.V1 - b.V1; o.V2 = a.V2 - b.V2; o.V3 = a.V3 - b.V3;
        o.V4 = a.V4 - b.V4; o.V5 = a.V5 - b.V5; o.V6 = a.V6 - b.V6; o.V7 = a.V7 - b.V7;
        o.V8 = a.V8 - b.V8; o.V9 = a.V9 - b.V9; o.V10 = a.V10 - b.V10; o.V11 = a.V11 - b.V11;
        o.V12 = a.V12 - b.V12; o.V13 = a.V13 - b.V13; o.V14 = a.V14 - b.V14; o.V15 = a.V15 - b.V15;
    }

    private static void M(ref Gf16 o, in Gf16 a, in Gf16 b)
    {
        Span<long> t = stackalloc long[31];
#if NET8_0_OR_GREATER
        var sa = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.AsRef(in a.V0), 16);
        var sb = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.AsRef(in b.V0), 16);
        try
        {
            for (var i = 0; i < 16; i++)
            {
                var ai = sa[i];
                for (var j = 0; j < 16; j++)
                {
                    t[i + j] += ai * sb[j];
                }
            }

            for (var i = 0; i < 15; i++)
            {
                t[i] += 38 * t[i + 16];
            }

            o = new Gf16(
                t[0], t[1], t[2], t[3],
                t[4], t[5], t[6], t[7],
                t[8], t[9], t[10], t[11],
                t[12], t[13], t[14], t[15]);

            Car25519(ref o);
            Car25519(ref o);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(t);
        }
#else
        Span<long> sa = stackalloc long[16];
        Span<long> sb = stackalloc long[16];
        try
        {
            a.CopyTo(sa);
            b.CopyTo(sb);
            for (var i = 0; i < 16; i++)
            {
                var ai = sa[i];
                for (var j = 0; j < 16; j++)
                {
                    t[i + j] += ai * sb[j];
                }
            }

            for (var i = 0; i < 15; i++)
            {
                t[i] += 38 * t[i + 16];
            }

            o = new Gf16(
                t[0], t[1], t[2], t[3],
                t[4], t[5], t[6], t[7],
                t[8], t[9], t[10], t[11],
                t[12], t[13], t[14], t[15]);

            Car25519(ref o);
            Car25519(ref o);
        }
        finally
        {
            SecureMemoryOperations.SecureClear(t);
            SecureMemoryOperations.SecureClear(sa);
            SecureMemoryOperations.SecureClear(sb);
        }
#endif
    }

    private static void S(ref Gf16 o, in Gf16 a) => M(ref o, in a, in a);

    private static void Inv25519(ref Gf16 o, in Gf16 i)
    {
        Gf16 c = i;
        try
        {
            for (var a = 253; a >= 0; a--)
            {
                S(ref c, in c);
                if (a is not 2 and not 4)
                {
                    M(ref c, in c, in i);
                }
            }

            o = c;
        }
        finally
        {
            c.Clear();
        }
    }

    private static void Pow2523(ref Gf16 o, in Gf16 i)
    {
        Gf16 c = i;
        try
        {
            for (var a = 250; a >= 0; a--)
            {
                S(ref c, in c);
                if (a != 1)
                {
                    M(ref c, in c, in i);
                }
            }

            o = c;
        }
        finally
        {
            c.Clear();
        }
    }
}
