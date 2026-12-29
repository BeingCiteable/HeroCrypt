using HeroCrypt.Polyfills;
using HeroCrypt.Security;

namespace HeroCrypt.Protocols.SecretSharing;

#if !NETSTANDARD2_0

/// <summary>
/// Fluent builder for RFC 9591 FROST(Ed25519, SHA-512) threshold signatures.
/// </summary>
public sealed class ThresholdSignatureBuilder
{
    private int numParties = 3;
    private int threshold = 2;
    private ThresholdSignatures.SignatureScheme scheme = ThresholdSignatures.SignatureScheme.EdDSA;
    private byte[]? message;
    private ThresholdSignatures.KeyShare? keyShare;
    private int[]? signers;
    private FrostSigningNonces? nonces;
    private IReadOnlyList<FrostSigningCommitment>? commitments;
    private IReadOnlyList<FrostVerificationShare>? verificationShares;
    private ThresholdSignatures.PartialSignature[]? partialSignatures;
    private byte[]? publicKey;
    private SecurityPolicyOptions? policy;

    /// <summary>
    /// Sets the total number of parties (<c>n</c>).
    /// </summary>
    /// <param name="count">Number of parties.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithParties(int count)
    {
        numParties = count;
        return this;
    }

    /// <summary>
    /// Sets the minimum number of signers required (<c>t</c> in a t-of-n scheme).
    /// </summary>
    /// <param name="threshold">The minimum signer threshold (at least 2).</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithThreshold(int threshold)
    {
        this.threshold = threshold;
        return this;
    }

    /// <summary>
    /// Sets the signature scheme. Defaults to <see cref="ThresholdSignatures.SignatureScheme.EdDSA"/>.
    /// </summary>
    /// <param name="scheme">The signature scheme to use.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithScheme(ThresholdSignatures.SignatureScheme scheme)
    {
        this.scheme = scheme;
        return this;
    }

    /// <summary>
    /// Sets the message to sign or verify.
    /// </summary>
    /// <param name="message">The message bytes.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithMessage(byte[] message)
    {
        ArgumentHelper.ThrowIfNull(message);
        this.message = message;
        return this;
    }

    /// <summary>
    /// Sets the key share for Round 1 commitment or Round 2 signing.
    /// </summary>
    /// <param name="keyShare">The party's key share.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithKeyShare(ThresholdSignatures.KeyShare keyShare)
    {
        ArgumentHelper.ThrowIfNull(keyShare);
        this.keyShare = keyShare;
        return this;
    }

    /// <summary>
    /// Sets the list of participating signers.
    /// </summary>
    /// <param name="signers">Array of signer party IDs.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithSigners(int[] signers)
    {
        ArgumentHelper.ThrowIfNull(signers);
        this.signers = signers;
        return this;
    }

    /// <summary>
    /// Sets the single-use Round 1 nonces for Round 2 partial signing.
    /// </summary>
    /// <param name="nonces">The participant's Round 1 nonces.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithNonces(FrostSigningNonces nonces)
    {
        ArgumentHelper.ThrowIfNull(nonces);
        this.nonces = nonces;
        return this;
    }

    /// <summary>
    /// Sets the Round 1 signing commitments from all participating signers.
    /// </summary>
    /// <param name="commitments">The Round 1 commitments.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithCommitments(IReadOnlyList<FrostSigningCommitment> commitments)
    {
        ArgumentHelper.ThrowIfNull(commitments);
        this.commitments = commitments;
        return this;
    }

    /// <summary>
    /// Sets the public verification shares for signature combination.
    /// </summary>
    /// <param name="verificationShares">The participants' public verification shares.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithVerificationShares(IReadOnlyList<FrostVerificationShare> verificationShares)
    {
        ArgumentHelper.ThrowIfNull(verificationShares);
        this.verificationShares = verificationShares;
        return this;
    }

    /// <summary>
    /// Sets partial signatures for combination.
    /// </summary>
    /// <param name="partials">The partial signatures to combine.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithPartialSignatures(ThresholdSignatures.PartialSignature[] partials)
    {
        ArgumentHelper.ThrowIfNull(partials);
        partialSignatures = partials;
        return this;
    }

    /// <summary>
    /// Sets the group public key for verification or combination.
    /// </summary>
    /// <param name="publicKey">The 32-byte group public key bytes.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithPublicKey(byte[] publicKey)
    {
        ArgumentHelper.ThrowIfNull(publicKey);
        this.publicKey = publicKey;
        return this;
    }

    /// <summary>
    /// Sets an optional security policy override for threshold operations.
    /// </summary>
    /// <param name="policy">The security policy options.</param>
    /// <returns>This builder for chaining.</returns>
    public ThresholdSignatureBuilder WithPolicy(SecurityPolicyOptions policy)
    {
        ArgumentHelper.ThrowIfNull(policy);
        this.policy = policy;
        return this;
    }

    /// <summary>
    /// Generates t-of-n threshold key shares for all parties.
    /// </summary>
    /// <returns>Key generation result with shares and group public key.</returns>
    public ThresholdSignatures.KeyGenerationResult GenerateKeys()
    {
        var protocol = new ThresholdSignatures(policy);
        return protocol.GenerateKeys(numParties, threshold, scheme);
    }

    /// <summary>
    /// Executes FROST Round 1 commitment generation for the configured key share.
    /// </summary>
    /// <returns>The single-use secret nonces and public Round 1 commitment.</returns>
    public (FrostSigningNonces Nonces, FrostSigningCommitment Commitment) Commit()
    {
        if (keyShare is null)
        {
            throw new InvalidOperationException("Key share not set. Use WithKeyShare() first.");
        }

        var protocol = new ThresholdSignatures(policy);
        return protocol.Commit(keyShare);
    }

    /// <summary>
    /// Executes FROST Round 2 partial signing using the configured key share, nonces, commitments, and message.
    /// </summary>
    /// <returns>The partial signature from this party.</returns>
    public ThresholdSignatures.PartialSignature SignPartial()
    {
        if (message is null)
        {
            throw new InvalidOperationException("Message not set. Use WithMessage() first.");
        }

        if (keyShare is null)
        {
            throw new InvalidOperationException("Key share not set. Use WithKeyShare() first.");
        }

        var protocol = new ThresholdSignatures(policy);
        if (nonces is not null && commitments is not null)
        {
            return protocol.SignPartial(message, keyShare, nonces, commitments);
        }

        if (signers is null)
        {
            throw new InvalidOperationException(
                "Round 1 nonces and commitments not set. Use WithNonces() and WithCommitments() first.");
        }

        return protocol.SignPartial(message, keyShare, signers);
    }

    /// <summary>
    /// Combines partial signatures into a complete threshold signature.
    /// </summary>
    /// <returns>The combined threshold signature.</returns>
    public ThresholdSignatures.ThresholdSignature CombineSignatures()
    {
        if (message is null)
        {
            throw new InvalidOperationException("Message not set. Use WithMessage() first.");
        }

        if (partialSignatures is null)
        {
            throw new InvalidOperationException("Partial signatures not set. Use WithPartialSignatures() first.");
        }

        if (publicKey is null)
        {
            throw new InvalidOperationException("Public key not set. Use WithPublicKey() first.");
        }

        var protocol = new ThresholdSignatures(policy);
        if (commitments is not null && verificationShares is not null)
        {
            return protocol.CombineSignatures(
                message,
                partialSignatures,
                commitments,
                publicKey,
                verificationShares,
                scheme,
                threshold);
        }

        return protocol.CombineSignatures(message, partialSignatures, publicKey, scheme);
    }

    /// <summary>
    /// Verifies a threshold signature against the configured message and group public key.
    /// </summary>
    /// <param name="signature">The signature to verify.</param>
    /// <returns><see langword="true"/> if the signature is valid; otherwise, <see langword="false"/>.</returns>
    public bool VerifySignature(ThresholdSignatures.ThresholdSignature signature)
    {
        if (message is null)
        {
            throw new InvalidOperationException("Message not set. Use WithMessage() first.");
        }

        if (publicKey is null)
        {
            throw new InvalidOperationException("Public key not set. Use WithPublicKey() first.");
        }

        var protocol = new ThresholdSignatures(policy);
        return protocol.VerifySignature(message, signature, publicKey);
    }
}

#endif
