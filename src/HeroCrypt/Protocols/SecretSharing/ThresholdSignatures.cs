using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Protocols.SecretSharing;

#if !NETSTANDARD2_0

/// <summary>
/// Threshold signature protocol implementation supporting <b>FROST(Ed25519, SHA-512)</b> (RFC 9591 §6.1).
/// </summary>
/// <remarks>
/// <para>
/// <see cref="SignatureScheme.EdDSA"/> executes the two-round RFC 9591 FROST(Ed25519, SHA-512)
/// protocol producing standard 64-byte RFC 8032 Ed25519 signatures verifiable by <see cref="Crypto.VerifyEd25519"/>.
/// Other schemes (<see cref="SignatureScheme.Schnorr"/>, <see cref="SignatureScheme.ECDSA"/>,
/// <see cref="SignatureScheme.BLS"/>) are not yet implemented and throw <see cref="NotSupportedException"/>.
/// </para>
/// </remarks>
public sealed class ThresholdSignatures
{
    private readonly SecurityPolicyOptions? policy;

    /// <summary>
    /// Initializes a new instance of the <see cref="ThresholdSignatures"/> class.
    /// </summary>
    /// <param name="policy">Optional security policy; uses <see cref="SecurityPolicy.CurrentPolicy"/> when null.</param>
    public ThresholdSignatures(SecurityPolicyOptions? policy = null)
    {
        this.policy = policy;
    }

    /// <summary>
    /// Signature scheme for threshold signatures.
    /// </summary>
    public enum SignatureScheme
    {
        /// <summary>Generic Schnorr threshold signatures (not yet implemented).</summary>
        Schnorr = 1,

        /// <summary>ECDSA threshold signatures (not yet implemented).</summary>
        ECDSA = 2,

        /// <summary>EdDSA threshold signatures using RFC 9591 FROST(Ed25519, SHA-512).</summary>
        EdDSA = 3,

        /// <summary>BLS threshold signatures (not yet implemented).</summary>
        BLS = 4
    }

    /// <summary>
    /// Key share held by one party.
    /// </summary>
    public class KeyShare : IDisposable
    {
        private bool disposed;

        /// <summary>Gets the 1-based party ID.</summary>
        public int PartyId { get; }

        /// <summary>Gets the 1-based share index.</summary>
        public byte ShareIndex { get; }

        /// <summary>Gets the 32-byte private key share scalar.</summary>
        public byte[] PrivateShare { get; }

        /// <summary>Gets the 32-byte group public key shared by all parties.</summary>
        public byte[] PublicKey { get; }

        /// <summary>Gets the Feldman VSS polynomial commitments for share verification.</summary>
        public byte[][] PublicCommitments { get; }

        /// <summary>Gets the 32-byte public verification share (<c>Y_i = [sk_i]B</c>) for this party.</summary>
        public byte[] VerificationShare { get; }

        /// <summary>Gets the minimum number of parties (<c>t</c>) required to sign.</summary>
        public int Threshold { get; }

        /// <summary>Gets the total number of parties (<c>n</c>).</summary>
        public int TotalParties { get; }

        /// <summary>Gets the signature scheme.</summary>
        public SignatureScheme Scheme { get; }

        internal KeyShare(
            int partyId,
            byte shareIndex,
            byte[] privateShare,
            byte[] publicKey,
            byte[][] publicCommitments,
            int threshold,
            int totalParties,
            SignatureScheme scheme,
            byte[]? verificationShare = null)
        {
            PartyId = partyId;
            ShareIndex = shareIndex;
            PrivateShare = privateShare;
            PublicKey = publicKey;
            PublicCommitments = publicCommitments;
            VerificationShare = verificationShare ?? [];
            Threshold = threshold;
            TotalParties = totalParties;
            Scheme = scheme;
        }

        /// <summary>
        /// Converts this key share into a <see cref="FrostKeyShare"/>.
        /// </summary>
        /// <returns>The equivalent <see cref="FrostKeyShare"/>.</returns>
        public FrostKeyShare ToFrostKeyShare()
        {
            ArgumentHelper.ThrowIfDisposed(disposed, this);
            EnsureSupportedScheme(Scheme);
            return new FrostKeyShare(PartyId, PrivateShare, VerificationShare, PublicKey, Threshold, TotalParties);
        }

        /// <summary>
        /// Securely zeroes the private key share in memory.
        /// </summary>
        public void Clear()
        {
            SecureMemoryOperations.SecureClear(PrivateShare);
        }

        /// <summary>
        /// Releases resources and securely clears the private key share.
        /// </summary>
        /// <param name="disposing">True when called from <see cref="Dispose()"/>.</param>
        protected virtual void Dispose(bool disposing)
        {
            if (disposing && !disposed)
            {
                Clear();
                disposed = true;
            }
        }

        /// <inheritdoc />
        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>
    /// Partial signature produced by one party during Round 2.
    /// </summary>
    public class PartialSignature
    {
        /// <summary>Gets the 1-based party ID that created this partial signature.</summary>
        public int PartyId { get; }

        /// <summary>Gets the 1-based share index.</summary>
        public byte ShareIndex { get; }

        /// <summary>Gets the 32-byte partial signature scalar (<c>z_i</c>).</summary>
        public byte[] Value { get; }

        /// <summary>Gets the 64-byte Round 1 commitment pair (<c>D_i || E_i</c>).</summary>
        public byte[] Commitment { get; }

        internal byte[]? VerificationShare { get; }

        internal int MinThreshold { get; }

        internal PartialSignature(
            int partyId,
            byte shareIndex,
            byte[] value,
            byte[] commitment,
            byte[]? verificationShare = null,
            int minThreshold = 2)
        {
            PartyId = partyId;
            ShareIndex = shareIndex;
            Value = value;
            Commitment = commitment;
            VerificationShare = verificationShare;
            MinThreshold = minThreshold;
        }
    }

    /// <summary>
    /// Complete aggregated threshold signature.
    /// </summary>
    public class ThresholdSignature
    {
        /// <summary>Gets the 32-byte <c>R</c> component of the signature.</summary>
        public byte[] R { get; }

        /// <summary>Gets the 32-byte <c>S</c> (scalar <c>z</c>) component of the signature.</summary>
        public byte[] S { get; }

        /// <summary>Gets the sorted list of participating signer party IDs.</summary>
        public int[] Signers { get; }

        /// <summary>Gets the signature scheme used.</summary>
        public SignatureScheme Scheme { get; }

        internal ThresholdSignature(byte[] r, byte[] s, int[] signers, SignatureScheme scheme)
        {
            R = r;
            S = s;
            Signers = signers;
            Scheme = scheme;
        }

        /// <summary>
        /// Gets the total size of the signature in bytes.
        /// </summary>
        public int Size => R.Length + S.Length;

        /// <summary>
        /// Serializes the signature as <c>R || S</c> (64-byte RFC 8032 Ed25519 signature).
        /// </summary>
        /// <returns>The concatenated signature bytes.</returns>
        public byte[] ToBytes()
        {
            var result = new byte[R.Length + S.Length];
            R.CopyTo(result, 0);
            S.CopyTo(result, R.Length);
            return result;
        }
    }

    /// <summary>
    /// Result of threshold key generation.
    /// </summary>
    public class KeyGenerationResult : IDisposable
    {
        private bool disposed;

        /// <summary>Gets the key share for each party.</summary>
        public KeyShare[] KeyShares { get; }

        /// <summary>Gets the 32-byte group public key.</summary>
        public byte[] PublicKey { get; }

        /// <summary>Gets the public verification shares for all parties.</summary>
        public FrostVerificationShare[] VerificationShares { get; }

        /// <summary>Gets the Feldman VSS polynomial commitments.</summary>
        public byte[][] VssCommitments { get; }

        /// <summary>Gets a value indicating whether key generation succeeded.</summary>
        public bool Success { get; }

        internal KeyGenerationResult(
            KeyShare[] keyShares,
            byte[] publicKey,
            bool success,
            FrostVerificationShare[]? verificationShares = null,
            byte[][]? vssCommitments = null)
        {
            KeyShares = keyShares;
            PublicKey = publicKey;
            Success = success;
            VerificationShares = verificationShares ?? [];
            VssCommitments = vssCommitments ?? [];
        }

        /// <summary>
        /// Securely zeroes all private key shares in this result.
        /// </summary>
        public void Clear()
        {
            foreach (var share in KeyShares)
            {
                share.Clear();
            }
        }

        /// <summary>
        /// Releases resources and securely clears all private key shares.
        /// </summary>
        /// <param name="disposing">True when called from <see cref="Dispose()"/>.</param>
        protected virtual void Dispose(bool disposing)
        {
            if (disposing && !disposed)
            {
                foreach (var share in KeyShares)
                {
                    share.Dispose();
                }

                disposed = true;
            }
        }

        /// <inheritdoc />
        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>
    /// Generates t-of-n threshold key shares using RFC 9591 FROST(Ed25519, SHA-512) trusted-dealer key generation.
    /// </summary>
    /// <param name="numParties">Total number of parties (<c>n</c>, 2..255).</param>
    /// <param name="threshold">Minimum number of signers required (<c>t</c>, 2..<paramref name="numParties"/>).</param>
    /// <param name="scheme">Signature scheme (only <see cref="SignatureScheme.EdDSA"/> is supported).</param>
    /// <returns>The generated key shares, group public key, verification shares, and VSS commitments.</returns>
    public KeyGenerationResult GenerateKeys(
        int numParties,
        int threshold,
        SignatureScheme scheme = SignatureScheme.EdDSA)
    {
        EnsureSupportedScheme(scheme);

        if (numParties > byte.MaxValue)
        {
            throw new ArgumentOutOfRangeException(
                nameof(numParties),
                numParties,
                $"ThresholdSignatures supports at most {byte.MaxValue} parties. Use FrostEd25519 directly for larger groups.");
        }

        using var pkg = FrostEd25519.GenerateKeys(numParties, threshold, policy);
        var shares = new KeyShare[numParties];
        for (var i = 0; i < numParties; i++)
        {
            var fs = pkg.KeyShares[i];
            shares[i] = new KeyShare(
                fs.Identifier,
                (byte)fs.Identifier,
                fs.SecretShare.ToArray(),
                pkg.GroupPublicKey.ToArray(),
                CloneCommitments(pkg.VssCommitments),
                threshold,
                numParties,
                scheme,
                fs.VerificationShare.ToArray());
        }

        return new KeyGenerationResult(
            shares,
            pkg.GroupPublicKey.ToArray(),
            success: true,
            pkg.VerificationShares,
            CloneCommitments(pkg.VssCommitments));
    }

    /// <summary>
    /// Executes FROST Round 1: generates single-use secret nonces and public commitments for <paramref name="keyShare"/>.
    /// </summary>
    /// <param name="keyShare">The participating party's key share.</param>
    /// <returns>The single-use nonces and public Round 1 commitment.</returns>
    public (FrostSigningNonces Nonces, FrostSigningCommitment Commitment) Commit(KeyShare keyShare)
    {
        ArgumentHelper.ThrowIfNull(keyShare);
        EnsureSupportedScheme(keyShare.Scheme);
        using var frostShare = keyShare.ToFrostKeyShare();
        return FrostEd25519.Commit(frostShare, policy);
    }

    /// <summary>
    /// Single-round partial signing is not supported because RFC 9591 FROST requires two rounds.
    /// Use <see cref="Commit"/> in Round 1 and
    /// <see cref="SignPartial(ReadOnlySpan{byte}, KeyShare, FrostSigningNonces, IReadOnlyList{FrostSigningCommitment})"/>
    /// in Round 2.
    /// </summary>
    /// <param name="message">Message to sign.</param>
    /// <param name="keyShare">Party's key share.</param>
    /// <param name="signers">Participating parties.</param>
    /// <param name="nonce">Optional nonce.</param>
    /// <returns>No result; throws <see cref="NotSupportedException"/>.</returns>
    /// <exception cref="NotSupportedException">FROST requires two-round signing with Round 1 commitments.</exception>
    public PartialSignature SignPartial(
        ReadOnlySpan<byte> message,
        KeyShare keyShare,
        int[] signers,
        byte[]? nonce = null)
    {
        _ = message;
        _ = keyShare;
        _ = signers;
        _ = nonce;
        throw new NotSupportedException(
            "Single-round threshold signing is insecure and not supported. Use Commit() in Round 1 followed by SignPartial(message, keyShare, nonces, commitments) in Round 2.");
    }

    /// <summary>
    /// Executes FROST Round 2: produces a partial signature share using the party's single-use Round 1 nonces
    /// and the set of all participating signers' Round 1 commitments.
    /// </summary>
    /// <param name="message">Message bytes to sign.</param>
    /// <param name="keyShare">Party's key share.</param>
    /// <param name="nonces">Single-use Round 1 nonces (consumed and zeroized).</param>
    /// <param name="commitments">All participating signers' Round 1 commitments.</param>
    /// <returns>The participant's partial signature.</returns>
    public PartialSignature SignPartial(
        ReadOnlySpan<byte> message,
        KeyShare keyShare,
        FrostSigningNonces nonces,
        IReadOnlyList<FrostSigningCommitment> commitments)
    {
        ArgumentHelper.ThrowIfNull(keyShare);
        ArgumentHelper.ThrowIfNull(nonces);
        ArgumentHelper.ThrowIfNull(commitments);
        EnsureSupportedScheme(keyShare.Scheme);

        using var frostShare = keyShare.ToFrostKeyShare();
        var sigShare = FrostEd25519.SignShare(frostShare, nonces, commitments, message, policy);

        var commitmentBytes = new byte[FrostEd25519.ElementSize * 2];
        nonces.HidingCommitmentBytes.CopyTo(commitmentBytes.AsSpan(0, FrostEd25519.ElementSize));
        nonces.BindingCommitmentBytes.CopyTo(commitmentBytes.AsSpan(FrostEd25519.ElementSize, FrostEd25519.ElementSize));

        return new PartialSignature(
            keyShare.PartyId,
            keyShare.ShareIndex,
            sigShare.Share,
            commitmentBytes,
            keyShare.VerificationShare.ToArray(),
            keyShare.Threshold);
    }

    /// <summary>
    /// Verifies each partial signature against its verification share and aggregates them into a complete
    /// RFC 8032 Ed25519 threshold signature.
    /// </summary>
    /// <param name="message">Message that was signed.</param>
    /// <param name="partialSignatures">Partial signatures from participating signers.</param>
    /// <param name="publicKey">The 32-byte group public key.</param>
    /// <param name="scheme">Signature scheme (only <see cref="SignatureScheme.EdDSA"/> is supported).</param>
    /// <returns>The aggregated threshold signature.</returns>
    public ThresholdSignature CombineSignatures(
        ReadOnlySpan<byte> message,
        PartialSignature[] partialSignatures,
        byte[] publicKey,
        SignatureScheme scheme)
    {
        EnsureSupportedScheme(scheme);
        ArgumentHelper.ThrowIfNull(partialSignatures);
        ArgumentHelper.ThrowIfNull(publicKey);

        if (partialSignatures.Length < 2)
        {
            throw new ArgumentException("At least 2 partial signatures are required.", nameof(partialSignatures));
        }

        var commitments = new FrostSigningCommitment[partialSignatures.Length];
        var verificationShares = new FrostVerificationShare[partialSignatures.Length];
        var minSigners = 2;

        for (var i = 0; i < partialSignatures.Length; i++)
        {
            var ps = partialSignatures[i] ?? throw new ArgumentException("Partial signature array contains a null element.", nameof(partialSignatures));
            if (ps.Commitment.Length != FrostEd25519.ElementSize * 2)
            {
                throw new ArgumentException(
                    $"Partial signature for party {ps.PartyId} does not contain a valid 64-byte FROST commitment pair.",
                    nameof(partialSignatures));
            }

            if (ps.VerificationShare is null || ps.VerificationShare.Length != FrostEd25519.ElementSize)
            {
                throw new ArgumentException(
                    $"Partial signature for party {ps.PartyId} does not include a verification share. Use the overload accepting verificationShares.",
                    nameof(partialSignatures));
            }

            commitments[i] = new FrostSigningCommitment(
                ps.PartyId,
                ps.Commitment.AsSpan(0, FrostEd25519.ElementSize).ToArray(),
                ps.Commitment.AsSpan(FrostEd25519.ElementSize, FrostEd25519.ElementSize).ToArray());
            verificationShares[i] = new FrostVerificationShare(ps.PartyId, ps.VerificationShare);
            if (ps.MinThreshold > minSigners)
            {
                minSigners = ps.MinThreshold;
            }
        }

        return CombineSignatures(message, partialSignatures, commitments, publicKey, verificationShares, scheme, minSigners);
    }

    /// <summary>
    /// Verifies each partial signature against explicit Round 1 commitments and public verification shares,
    /// then aggregates them into a complete RFC 8032 Ed25519 threshold signature.
    /// </summary>
    /// <param name="message">Message that was signed.</param>
    /// <param name="partialSignatures">Partial signatures from participating signers.</param>
    /// <param name="commitments">Round 1 commitments from participating signers.</param>
    /// <param name="publicKey">The 32-byte group public key.</param>
    /// <param name="verificationShares">Public verification shares for the signers.</param>
    /// <param name="scheme">Signature scheme (only <see cref="SignatureScheme.EdDSA"/> is supported).</param>
    /// <param name="minSigners">Minimum required signers (threshold).</param>
    /// <returns>The aggregated threshold signature.</returns>
    public ThresholdSignature CombineSignatures(
        ReadOnlySpan<byte> message,
        PartialSignature[] partialSignatures,
        IReadOnlyList<FrostSigningCommitment> commitments,
        byte[] publicKey,
        IReadOnlyList<FrostVerificationShare> verificationShares,
        SignatureScheme scheme = SignatureScheme.EdDSA,
        int minSigners = 2)
    {
        EnsureSupportedScheme(scheme);
        ArgumentHelper.ThrowIfNull(partialSignatures);
        ArgumentHelper.ThrowIfNull(commitments);
        ArgumentHelper.ThrowIfNull(publicKey);
        ArgumentHelper.ThrowIfNull(verificationShares);

        var frostShares = new FrostSignatureShare[partialSignatures.Length];
        var signerIds = new int[partialSignatures.Length];
        for (var i = 0; i < partialSignatures.Length; i++)
        {
            var ps = partialSignatures[i] ?? throw new ArgumentException("Partial signature array contains a null element.", nameof(partialSignatures));
            frostShares[i] = new FrostSignatureShare(ps.PartyId, ps.Value);
            signerIds[i] = ps.PartyId;
        }

        Array.Sort(signerIds);
        var aggregated = FrostEd25519.Aggregate(
            commitments,
            frostShares,
            publicKey,
            verificationShares,
            message,
            minSigners,
            policy);

        var r = aggregated.AsSpan(0, FrostEd25519.ElementSize).ToArray();
        var s = aggregated.AsSpan(FrostEd25519.ElementSize, FrostEd25519.ScalarSize).ToArray();
        return new ThresholdSignature(r, s, signerIds, scheme);
    }

    /// <summary>
    /// Verifies a threshold signature using standard RFC 8032 Ed25519 verification.
    /// </summary>
    /// <param name="message">Message bytes that were signed.</param>
    /// <param name="signature">Threshold signature to verify.</param>
    /// <param name="publicKey">The 32-byte group public key.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public bool VerifySignature(
        ReadOnlySpan<byte> message,
        ThresholdSignature signature,
        byte[] publicKey)
    {
        ArgumentHelper.ThrowIfNull(signature);
        ArgumentHelper.ThrowIfNull(publicKey);
        EnsureSupportedScheme(signature.Scheme);

        if (signature.R.Length != FrostEd25519.ElementSize || signature.S.Length != FrostEd25519.ScalarSize)
        {
            return false;
        }

        Span<byte> rawSig = stackalloc byte[FrostEd25519.SignatureSize];
        signature.R.CopyTo(rawSig.Slice(0, FrostEd25519.ElementSize));
        signature.S.CopyTo(rawSig.Slice(FrostEd25519.ElementSize, FrostEd25519.ScalarSize));
        return FrostEd25519.Verify(message, rawSig, publicKey, policy);
    }

    private static void EnsureSupportedScheme(SignatureScheme scheme)
    {
        if (scheme != SignatureScheme.EdDSA)
        {
            throw new NotSupportedException(
                $"Threshold signature scheme '{scheme}' is not supported. Use SignatureScheme.EdDSA for RFC 9591 FROST(Ed25519, SHA-512).");
        }
    }

    private static byte[][] CloneCommitments(byte[][] commitments)
    {
        var copy = new byte[commitments.Length][];
        for (var i = 0; i < commitments.Length; i++)
        {
            copy[i] = commitments[i].ToArray();
        }

        return copy;
    }
}
#endif
