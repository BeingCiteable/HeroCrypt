# Migration Guide

## AES-OCB RFC 7253 ciphertext-format correction (proposed; not yet released)

> **Migration-blocking change — Draft [PR #197](https://github.com/KoalaFacts/HeroCrypt/pull/197).** This section describes a proposed fix, **not an already published release**. No release version or deployment date has been assigned. Do not enable it in production simply because its CI passes.

The previous HeroCrypt AES-OCB implementation does **not** produce the RFC 7253 wire format: it XORed `L_$` into the initial offset, derived full-block offsets from `L_*` instead of `L_0`, and did not explicitly zero the OCB checksum or associated-data HASH offset/sum accumulators. The corrected initial offset is selected directly from Stretch, without that XOR. The proposed correction changes ciphertext and/or the 16-byte authentication tag for existing key/nonce/AAD/plaintext combinations **without changing the public method signatures**. Even a zero-length plaintext with no AAD can have a different tag. Consequently, old records may fail authentication under the corrected `AesOcbBuilder` / `DecryptionBuilder`. An encrypt/decrypt round trip under the old implementation does not establish RFC compliance or adequate historical integrity.

**Bounded published-package exposure (static inventory; not deployment evidence):** The [official HeroCrypt NuGet version index](https://api.nuget.org/v3-flatcontainer/herocrypt/index.json), with package nuspec/assembly metadata and corresponding sources reviewed in [PR #197's provenance audit](https://github.com/KoalaFacts/HeroCrypt/pull/197#issuecomment-6424664683), identified the old OCB implementation in the published versions **0.1.0, 0.1.2, 0.2.0, 0.3.0, 1.0.0, 1.0.1, 1.0.2, 1.0.3, 1.0.4, 1.0.5, and 1.1.0**. The audit identified OCB methods in all **44 packaged target-framework DLLs**, but did **not** execute all 44 binaries, validate arbitrary stored records, or establish any application's actual usage. For the first five listed releases, DLL informational commit and package nuspec/tag commits differ; OCB source agreement between those recorded revisions does **not** establish whole-build identity. Tag-only `v0.1.1` was not in the NuGet index snapshot, and **no fixed package version is assigned**: the proposed RFC correction remains unmerged/unreleased. Verify the index and the actual writer binary/provenance again before planning a deployment.

**Separate limited runtime evidence:** Earlier local tests reported 16 synthetic records written by an old `3720d2be` source build that were rejected by a corrected `47557d26` source build and recovered by an isolated old-reader process. Those were **not tests of all officially packaged DLLs**, and neither an old-reader round trip nor the synthetic dataset establishes authenticity or recoverability of arbitrary real-world records.

**Do not add an automatic legacy retry, heuristic decryption fallback, or downgrade on authentication failure.** Ciphertext or tag bytes alone cannot reliably prove which implementation wrote a record; a failing tag must never be used as a version discriminator. No compatibility decoder or automatic migration tool is included in PR #197. The 16 RFC 7253 Appendix A test vectors validate the corrected algorithm, **not** the authenticity of previously stored nonstandard ciphertext.

### Required migration before adopting the correction

1. **Inventory and identify provenance.** Find every use of HeroCrypt AES-OCB, including persisted databases, backups, exported data and dependent services. Obtain trusted records of the writer package version/commit, encryption profile, key identifier, nonce, tag length, exact AAD and storage schema. If writer provenance is unknown, classify the records as *unverified* rather than attempting opportunistic dual decryption. OCB ciphertext has no built-in version marker in this API.
2. **Pause writes and retain recoverable backups.** Take immutable, access-controlled backups of ciphertext **and** its nonce/AAD/key identifiers. Record counts, signed/checksummed manifests where independently trustworthy, and a recovery/rollback plan. Do not publish keys, plaintext or migration logs containing secrets.
3. **Recover only from a trusted source.** Prefer authoritative plaintext or an independently authenticated backup. Where those do not exist and recovery is necessary, use a *separate*, access-restricted, audited, deliberately invoked legacy environment pinned to the **verified original** HeroCrypt build and inputs. Do not make that code path remotely callable or place it into the new production decryptor. Independently establish integrity/provenance (for example, a prior trusted signature or authenticated source record) **before** accepting recovered plaintext. A legacy decrypt/tag success alone is not proof of authenticity or RFC 7253 security; if independent verification is impossible, quarantine the record and seek a security decision rather than silently treating it as valid.
4. **Re-encrypt into a versioned envelope.** Following independent verification, encrypt with the corrected implementation and fresh key material (preferred), with a never-repeated nonce for each encryption under that key; never replay old key/nonce pairs. Persist an authenticated, explicitly versioned envelope recording algorithm/profile, key ID, fresh nonce, AAD context, ciphertext and tag. Keep stable identifiers or external metadata authenticated/bound to the record as appropriate. The current API returns ciphertext **with** its 16-byte tag and separately supplies the nonce; preserve both exactly. Maintain authenticated AAD and prevent cross-record substitution/replay at the application level.
5. **Validate and switch over deliberately.** Verify every migrated record with the corrected decryptor and independently trusted expected contents, compare inventory counts/hashes, and test restoration before enabling new writers or removing the isolated recovery path. Exercise RFC 7253 independent vectors and all .NET 8/9/10 cross-platform CI/security/package gates for the exact release commit. Deploy in an explicit compatibility window with incident rollback procedures that never resume legacy encryption automatically. Securely retire old keys and restricted tools under the application's retention policy.

**Review and deployment requirements:** [CONTRIBUTING.md](../CONTRIBUTING.md) requires maintainer approval, passing CI, additional security review for cryptographic implementations, and review by another developer. Verify those requirements against the final commit; a code-review receipt is not by itself a completed security review, and a missing service status does not prove that no independent review exists. Before deploying the corrected format to an application, record its inventory/compatibility decision and validate recovery for affected data (or establish non-use). These application deployment checks do not claim that production data has already been migrated. This guide does not publish a package or authorize production migration. Track [issue #196](https://github.com/KoalaFacts/HeroCrypt/issues/196).

**Empty builder nonce:** `AesOcbBuilder` now rejects encryption and decryption with an explicitly empty nonce using `InvalidOperationException`, including empty array/span inputs and `WithRandomNonce(0)`. Previously, encryption silently generated an internal nonce that the ciphertext-only builder discarded. Such output cannot be recovered from an empty `GetNonce()` result. Configure and retain a valid 1–15 byte nonce; the core's explicit random-nonce API is unchanged.

This guide helps you migrate between HeroCrypt versions and from other cryptographic libraries.

## AES-SIV builder missing or empty nonce (proposed; not released)

[PR #199](https://github.com/KoalaFacts/HeroCrypt/pull/199) addresses
[issue #198](https://github.com/KoalaFacts/HeroCrypt/issues/198) in the
**high-level** `AesSivBuilder`; it does not change `AesSivCore` default
random-nonce behaviour. Before this correction, `Encrypt` with no configured
nonce or an explicitly empty nonce silently asked the core to generate a fresh
random nonce. The builder returned only the SIV-prefixed ciphertext, not that
nonce. Authentication depends on the nonce as an S2V input, so a record for
which that nonce was never captured generally **cannot be decrypted** using
the public API. Supplying an empty nonce does not recover the old data.

For a controlled upgrade:

1. **Inventory** stored AES-SIV records and their exact producing package,
   assembly and API usage. Distinguish explicit `WithNonce` /
   `WithRandomNonce` calls with a separately retained nonce from legacy
   omitted/empty-nonce builder calls. Do not infer this classification from
   SIV-prefixed ciphertext alone.
2. Preserve original records, application metadata and authenticated backups.
   For records with an externally retained correct nonce, validate decryption
   and authentication with the original key, nonce and associated data before
   re-encrypting or changing formats.
3. If a legacy random nonce was discarded, **do not** attempt a silent
   deterministic fallback, skip tag checks, guess nonces, or claim a migration
   succeeded. Restore a trusted, independently authenticated plaintext source
   or original backup if one exists; otherwise treat the affected plaintext
   as unrecoverable.
4. For new writes, omitted/empty nonce requests use RFC 5297 deterministic
   mode. Identical key, associated data and plaintext yield identical outputs,
   which leaks message equality; decide explicitly whether this is acceptable.
   If randomized encryption is required, use `WithRandomNonce()` and persist
   the value returned by `GetNonce()` **alongside** ciphertext and the
   authenticated-data context for future decryption.
5. Test fixed RFC 5297 vectors, cross-instance decryption, tampered-ciphertext
   rejection and a representative recovery dataset before deployment. Roll
   forward only after identifying and accounting for affected stored records.

This is **unreleased** compatibility guidance; it does not assert that every
published HeroCrypt version has the same defect. Confirm affected versions
using their actual package/assembly and source provenance. No automatic
unauthenticated legacy-decryption mode is provided.

## ChaCha variant counter boundary

`ChaChaVariants.Transform` and `ChaChaVariants.GenerateKeystream` now reject
requests that would extend past the final 32-bit ChaCha block counter
(`uint.MaxValue`). A counter exhaustion error is reported as
`CryptographicException` **before modifying the caller's output buffer**.
The last valid 64-byte block, including a partial block, is still supported.
Empty requests remain permitted.

Earlier versions could silently wrap to counter zero in these variant APIs and
repeat keystream for the same key/nonce pair. Do not rely on the former wrapping
behavior or treat such historical ciphertext as safely encrypted. Identify affected
records using trusted metadata and regenerate encryption using fresh, unique
key/nonce assignments. Callers issuing separate transforms must still track
counter ranges and prevent key/nonce reuse across calls; this validation only
covers each individual request. The ChaCha20 core has its own counter preflight.

## ChaCha variant selector validation

`ChaChaVariants.Transform` and `ChaChaVariants.GenerateKeystream` now reject
undefined `ChaChaVariant` enum values with `ArgumentException` **before
writing output**, even for an empty request. Only `ChaCha8`, `ChaCha12`
and `ChaCha20` are supported. The existing `ValidateParameters` method
already checked this; the operations now enforce the same check themselves.

Previously, casting arbitrary integers to `ChaChaVariant` could select an
unreviewed number of rounds. In particular, a zero-round value skips the
ChaCha mixing rounds entirely, yielding cryptographically unsafe output.
Previously produced data under an undefined selector must not be regarded as
confidential. Identify impacted records with trusted metadata and re-encrypt
from a trusted plaintext source using a supported algorithm, fresh key/nonce
material and authenticated encryption. Valid ChaCha8/12/20 outputs and API
signatures are unchanged.

## OpenPGP encrypted-content cipher policy

Message decryption now validates the recovered **data cipher** against the configured
security policy before decrypting content. Standard (the default), Strict and Compliance
reject 3DES content for RSA recipients, direct-key SKESK messages and AES-wrapped SKESK
messages. An allowed AES wrapping cipher does not authorize a disallowed inner data
cipher. `TryDecrypt` returns `false` with no plaintext and the same generic failure used
for session-key or integrity failures; `Decrypt` throws `CryptographicException`.

For deliberate import of supported legacy 3DES data, configure that decryptor with
`.WithSecurityPolicy(new SecurityPolicyOptions(SecurityLevel.None))`. This opt-in does
not enable the dangerous deterministic-mode switch included in `SecurityPolicyOptions.Testing`.
Validate recovered data against trusted records and re-encrypt it with AES. Policy is
checked on every decryption, including after a policy change on a reused decryptor;
configuring a key or passphrase before the policy does not bypass it.

High-level encryption remains AES-only (AES-128, AES-192 and AES-256), including with a
legacy policy. The historical Twofish/Camellia recovery guidance below still applies:
the legacy opt-in does not reinterpret mislabeled AES bytes or add automatic repair.

## Release qualification in v1.0.5

This is a security patch with deliberate acceptance-policy changes. Previously
accepted but unsafe/nonstandard inputs can now fail. It does not add OpenPGP OCB,
a high-level signed-and-encrypted API, or a universal production/audit certification.

- Keep protected backups and validate representative stored data before updating.
  Follow the existing after-v1.0.4 signature/envelope recovery sections below.
- Pin the package version and verify its repository commit. The GitHub release
  contains package checksums, toolchain details and security/readiness documents;
  NuGet may add a repository signature without changing library payloads.
- Use the supported [production profiles](../PRODUCTION_READINESS.md). In particular,
  OpenPGP GCM requires a supported modern runtime, decrypting a literal payload does
  not authenticate its sender, and complete v6 interoperability with external
  applications needs application-specific tests.
- Do not expose RSA PKCS#1 v1.5 session decryption as an unauthenticated remotely
  observable service. Generic errors are not proof of constant-time implicit
  rejection. This release does not establish that provider-dependent property.
- Keep externally trusted identity, revocation and freshness decisions. Do not
  treat absent supplied revocations, a generic validation result or an algorithm
  name alone as authorization to use a key.

A rollback may reintroduce security defects. Prefer a new corrective version or
pause the affected feature; never replace a published package or retarget a tag.

## OpenPGP recipient acceptance and failure handling in v1.0.5

- A ring recipient now needs current authenticated Encrypt Communications or Encrypt
  Storage permission. Subkeys need an exact authenticated binding; revoked, expired,
  future or unsupported policy cannot authorize encryption. If no eligible supported
  key remains, encryption throws `InvalidOperationException`. A separately added raw
  copy of a denied ring key cannot override this decision in either order.
- Raw packet-only recipients remain available for callers that independently manage
  policy. Do not switch to that overload just to bypass an unexplained ring failure.
  Reissue missing/incorrect bindings or flags through the trusted key owner instead.
- High-level message encryption rejects non-AES data ciphers. Historical output
  selected with a Twofish/Camellia label may contain AES-CFB bytes. Recover only in an
  isolated, trusted process and re-encrypt valid data; no automatic relabeling or
  fallback is supported.
- Treat session-key and integrity failures as one generic decryption failure. Do not
  parse old exception text or expose detailed internal failures to remote callers.
  Malformed short CFB containers return failure without leaking partial plaintext.
  The RSA timing-exposure warning above still applies.
- Recipient metadata follows the actual PKESK version. A v6 key's ID is its first
  eight fingerprint bytes even inside a v3 PKESK; a v4 key's ID remains the last eight.
  Use full fingerprints for trusted identity binding, not key IDs alone.
- `PgpFeatures.SeipdV2` is the RFC 9580 0x08 capability. The published 0x02 and 0x04
  members retain their numeric values but are obsolete because those bits are
  reserved. Do not rewrite authenticated existing signatures. Generator defaults
  remain conservative; explicit capability signaling must match the implementation
  and cipher preferences of the application.

## OpenPGP encrypted-envelope correction after v1.0.4

- AES-GCM messages now follow RFC 9580 SEIPD v2: HKDF derives the message key and
  nonce prefix, chunk sizes mean `2^(c + 6)` for `c` from 0 to 16, and chunk and
  final tags authenticate the specified header and total plaintext length.
  New messages use `c = 6` (4096 bytes). GCM is the supported AEAD mode;
  EAX/OCB encryption and decryption remain unsupported.
- SEIPD v1 uses PKESK v3/SKESK v4; SEIPD v2 uses PKESK v6/SKESK v6, independently
  of recipient key version. V6 PKESK encodes the recipient count before the key
  version and fingerprint. RSA v6 session plaintext omits the cipher octet.
  X25519 derives a 16-byte AES Key Wrap key from the ephemeral public key,
  recipient public key and shared secret; only v3 includes a clear cipher octet.
- V4 SKESK encrypted plaintext is the cipher octet followed by the session key,
  with no checksum. V6 uses counted S2K/IV fields, HKDF and authenticated wrapping.
  `CreateV6` creates these packets. A v4 SKESK alone cannot confirm a passphrase;
  authenticate the complete encrypted message before accepting its candidate key.
  Message decryption now tries later candidates after authentication failure.
  New SKESK factories reject unsalted Simple S2K; legacy direct-key packets can
  still be read. AES wrapping is supported; other wrapping ciphers are rejected.
- Ciphertext produced by the historical nonstandard envelope implementation may
  fail to decrypt after this correction. Recover it only through a trusted,
  isolated copy of the original implementation, validate recovered data against
  trusted records, then re-encrypt with the corrected implementation. Retain a
  protected backup until recovery is verified. Do not relabel packet versions,
  strip checksums or enable an automatic legacy-decryption fallback.
- This change covers RSA/X25519 and AES session wrapping, not all OpenPGP
  algorithms or message grammar. ECDH v6 session decryption is explicitly
  unsupported. Identity trust and recipient-key authorization remain caller policy.

## OpenPGP signing-key policy after v1.0.4

- `WithPublicKeyRing` document verification now requires current authenticated hashed
  Sign permission. Primary keys require supported current self-signature policy;
  subkeys require a current exact primary-key binding and independently authenticated
  embedded type-0x19 back signature over that same primary/subkey pair. Primary and
  signing-subkey expiration/revocation reject current ring acceptance. A cryptographic
  signature from an unbound or adopted subkey is insufficient.
- Exactly one embedded back signature is allowed across hashed/unhashed subpackets.
  Its signer must be the subkey, with a current creation time and unexpired signature.
  Future bindings are not effective early; permission removal, expired newest binding,
  duplicate/unknown Key Flags and equal-time conflicts do not use older policy.
  Key Flags may contain trailing zero octets; unsigned flags never grant permission.
  Invalid unhashed metadata cannot hide authenticated newer policy and restore older
  permission: the selected packet fails closed instead of being silently repaired.
- `VerifySubkeyBindings` and `FullValidation` now check current bindings and signing
  cross-certifications. `AtTime` affects that selection as well as expiration.
  Explicit encryption-only usage on encryption-capable subkeys needs no back signature.
  Structural-only validation remains limited, and confirmed revocation/expiration
  remain validator warnings; `IsValid` alone is not document acceptance.
- `WithPublicKey` alone retains raw cryptographic verification for applications that
  evaluate policy themselves. When the same key appears in a configured ring, adding
  it separately in either order cannot bypass ring policy. `VerifyPrimaryKeyBinding`
  provides typed cryptographic verification of type 0x19 without current usage policy.
- Reissue missing bindings/flags/back signatures through trusted primary/subkey owners.
  Do not synthesize consent from public keys, relabel signed fields or add a legacy
  fallback. Preserve trusted current policy and revoked-key decisions. Identity trust,
  stripped evidence, metadata freshness, historical document acceptance and document
  signature expiration remain application responsibilities. Unsupported critical
  policy fields still fail closed; this is a supported subset, not full OpenPGP policy.

## OpenPGP preferences and object association after v1.0.4

- Preference getters now authenticate current self-signatures. A current Direct Key
  self-signature takes precedence and is required for V6. For V4 without Direct Key
  policy, use the current authenticated primary User ID; absent a primary marker,
  all current authenticated User ID policies must agree. Missing authentication or
  conflicting policy throws `InvalidOperationException`. An absent preference field
  in the selected authenticated signature returns `null`, without older fallback.
- Future signatures do not become effective early. An expired newest signature,
  equal-time conflicting policy, duplicate preference fields, malformed primary
  markers, incomplete AEAD pairs and unsupported critical policy fail closed.
  Certification revocation policy remains unsupported. Preference IDs are advertised
  values, including unknown IDs; they do not prove implementation support or perform
  recipient-specific algorithm negotiation.
- `GetPrimaryUserId()` evaluates current self-certifications and Boolean primary
  markers. Without a true marker, it returns the first authenticated User ID.
  An empty User ID collection returns `null`; present but unauthenticated User IDs
  cause an exception. Equal-time conflicting primary markers cause an exception.
- `GetSignaturesForUserId()` and `GetSubkeyBindingSignatures()` return only supported
  authenticated primary-key signatures over the exact object. Third-party signatures
  and unsupported candidates remain in raw `Signatures`. These queries establish
  cryptographic association, not current certification validity or revocation policy.
- Export writes each signature occurrence once. Verified object association takes
  precedence over imported packet position. Import retains unverified placement for
  third-party, User Attribute and unsupported signatures through ring modifications
  and secret-to-public extraction. Placement is not authentication. Component-based
  construction without imported layout places unassociated raw signatures in the
  primary packet group; callers must not infer certification from that position.
- `PreferredAeadAlgorithms` now uses RFC 9580 type **39**, replacing reserved legacy
  type **34**. Raw imported signed bytes remain intact, but a selected authenticated
  type-34 policy makes the AEAD preference getter throw. Reissue it with trusted
  signing keys using type 39. Do not rewrite signed bytes or treat old output as
  standards-based evidence. There is no legacy alias or verification fallback.
- Preserve independently trusted current policy and revocation decisions. These
  APIs do not establish identity trust, metadata freshness, protection against
  stripped signatures, signing-subkey cross-certification, historical acceptance
  or a complete OpenPGP recipient-context policy engine.

## OpenPGP key-ring validation changes after v1.0.4

- `VerifySubkeyBindings()` and `FullValidation()` now reject subkeys without any
  binding signature. Previously this produced only a warning and `IsValid` was true.
  A binding must verify under the primary key for the exact subkey. Structural-only
  validation remains a presence check and does not establish cryptographic trust.
- `CheckRevocation()` now authenticates revocations under the primary key even when
  self-certification verification is disabled. Forged, malformed, misattributed or
  unsupported evidence produces `InvalidRevocationSignature` errors. Designated
  revokers are unsupported. A subkey revocation applies only to its signed subkey;
  unrelated subkeys are no longer reported revoked. Reasons come from verified
  signatures, and invalid evidence cannot erase a confirmed revocation warning.
- Genuine revocation and expiration remain warnings: `IsValid` means no validation
  errors, not permission to use an expired or revoked key. Callers must enforce their
  own trust, key-usage, freshness and acceptance policies. Expiration policy now
  requires authenticated current self-signatures as described below.
  Current signing-subkey cross-certification is now checked as described above;
  complete OpenPGP key-ring trust is not established by these checks.
- Preserve previously trusted revocation decisions during migration. Reissue legacy
  nonstandard revocation evidence through the trusted process described below;
  validation failure is not evidence that a previously revoked key is usable.

## OpenPGP revocation status changes after v1.0.4

- `PgpPublicKeyRing.IsRevoked`, `PgpSecretKeyRing.IsKeyRevoked` and both
  `GetRevocationReason()` methods now authenticate primary-key revocations under
  the exact primary key. Invalid-only or unsupported designated-revoker evidence
  throws `InvalidOperationException`; do not translate that failure into permission
  to use the key. No candidates returns false/null, which means no supplied evidence,
  not proof that revocation evidence has never existed.
- Genuine evidence mixed with invalid packets still confirms revocation. The
  validator also reports each invalid signature as an error. Candidate enumeration
  through `GetRevocationSignatures()` and `GetSubkeyRevocationSignatures()` returns
  raw unverified packets, including invalid ones.
- Reasons come only from authenticated hashed fields. A confirmed compromise reason
  dominates superseded/retired reasons regardless of packet order. Missing, empty,
  duplicate, unknown or certification-only reason fields normalize to `NoReason`;
  conflicting non-compromise codes also yield `NoReason`. Conflicting texts for the
  same code yield a null text. `IsHardRevocation()` classifies only `KeySuperseded`
  and `KeyRetired` as soft; unspecified and unknown key reasons are conservative.
- These APIs establish supplied self-revocation evidence. They do not evaluate
  historical signature acceptance, revocation effective times, freshness, complete
  key trust or removal of evidence from a ring. Secret-key status checks use public
  material and require no passphrase. Preserve independently trusted revocation
  decisions and apply your application's acceptance policy.

## OpenPGP expiration policy changes after v1.0.4

- `GetKeyLifetime()`, `GetExpirationTime()` and `IsExpiredAt()` now authenticate
  primary-key policy. Missing, ambiguous or unsupported evidence throws
  `InvalidOperationException`; `CheckExpiration()` reports `InvalidExpirationEvidence`
  instead. Do not catch this error and interpret it as an unlimited lifetime.
- Selection uses the newest authenticated self-signature for the actual signed
  object, ignoring signatures dated after the evaluation time or before key creation.
  Absent or zero key expiration in that selected signature means no expiration;
  an older expiration value is not a fallback. Equal-time conflicting signatures
  and an expired newest self-signature fail closed. Dates use encoded whole seconds.
- A current authenticated Direct Key self-signature supplies whole-key policy.
  V6 requires one; generation now includes it. Without a Direct Key policy, V4
  authenticated User ID policies must agree on expiration. Certification revocations
  and unsupported critical policy fields are rejected by this supported subset.
  This does not establish complete OpenPGP policy processing, key trust or protection
  against removal of newer signatures from imported key rings.
- Expiration updates now authenticate existing policy before copying key flags.
  Their creation timestamp must be strictly later, in encoded whole seconds, than
  the selected self-signature. An immediate update within the same second throws;
  use a later timestamp when that time has arrived. V6 and multiple-User-ID updates
  emit Direct Key signatures so the new expiration applies to the whole key.
- Preserve independently trusted keys, latest policy and revocation decisions.
  Historical V6 rings without a valid Direct Key signature need trusted regeneration
  or reissuance; the updater does not bootstrap unauthenticated policy. Validation
  failure is not evidence that an expired or revoked key has become usable.

## OpenPGP verification boundary changes after v1.0.4

- Successful verification now reports the actual verification key's raw fingerprint
  (without the subpacket's version byte) and key ID. Check trusted fingerprints
  independently; packet issuer claims cannot substitute for trust validation.
- Signature versions/algorithms and issuer hints must match the verification key.
  Weak/unsupported signature hashes, malformed or duplicate issuer/time fields,
  unsupported critical subpackets and noncanonical/trailing RSA signature data reject.
- Use dedicated verification methods for key/certification signatures. The document
  overload accepts only binary/text signatures. Inline messages require one literal
  packet and one signature in order, plus an optional matching one-pass packet.
  Multiple signatures, packet overwrites and unexpected critical packets reject.
- V6 signing keys automatically select V6 document signatures. Explicit V6 mode
  requires a V6 key; both configuration orders reject a V4 key. One-pass packets
  reuse the actual signature salt rather than generating a different salt.
- V6 salts now use RFC 9580 Table 23 lengths (16/24/32 bytes for SHA-256/384/512).
  Unknown or unsupported V6 hash IDs have no default salt size. Historical
  signatures using digest-sized salts are rejected by the verifier.
- These checks do not establish key trust, revocation, expiration or recipient-context
  policy. See [verification scope](../SECURITY.md#openpgp-signature-verification-scope).

## OpenPGP signature hash correction after v1.0.4

- Parsed signature subpackets now retain their original length encoding. Verification
  authenticates the received signed bytes rather than a normalized reconstruction.
  Changing a hashed subpacket's length form without re-signing is rejected; legitimate
  signatures over five-octet lengths are accepted. Rebuilding a parsed subpacket from
  semantic values can change its signed bytes and requires a new signature. Original
  wire encodings lost by earlier serialization cannot be recovered from the decoded
  values alone; retain originals or reissue signatures through a trusted process.
- V4 and V6 signatures now hash the complete signature header through hashed
  subpackets, followed by a six-byte trailer containing a four-byte header length.
  V6 key/certification signatures hash their salt first and use the V6 key-material
  prefix. This applies to document signing, certification, key generation, subkey
  binding, expiration updates, revocation and rotation.
- **Historical HeroCrypt signatures and key-ring certifications require migration.**
  Their nonstandard hashes are rejected. There is no automatic legacy retry.
  Preserve independently trusted keys and original data, then re-sign known trusted
  content and regenerate certifications/bindings using corrected APIs. For already
  revoked keys, preserve the revocation decision and reissue revocation evidence
  under the same trusted signing key. Do not treat historical signature acceptance
  as standards-based proof of authenticity or remove a revocation during migration.
- Canonical document signatures normalize CR, LF and CRLF to CRLF in both signing
  and verification. Trailing spaces/tabs are preserved and authenticated. Historical
  text signatures that trimmed whitespace must be reissued from trusted originals.
- Independent RFC constructions cover V4 RSA and V6 RSA/Ed25519 hashing; V4 RSA
  document signatures also cross-verify with Bouncy Castle. These checks cover the
  tested signature paths, not full OpenPGP interoperability or key-ring trust.

## Hybrid encryption hardening in v1.0.4

- RSA envelopes now require an explicit canonical `Algorithm` name (`AesGcm`,
  `ChaCha20Poly1305` or `XChaCha20Poly1305`), a 32-byte wrapped payload key, RSA
  keys of at least 2048 bits and exactly one correctly labelled SPKI/PKCS8 PEM block
  without trailing DER data. Invalid inputs previously accepted are now rejected.
  Valid generated envelopes retain their wire format. Recover malformed historical
  data only through a trusted migration process; do not guess algorithms from
  untrusted metadata or silently downgrade validation.
- X25519 rejects all-zero key agreement output and ignores the top input bit as
  required by RFC 7748. Normal generated keys/ciphertexts keep their derivation.
  Historical data created with a nonstandard high-bit public-key interpretation
  may no longer decrypt. Review such data using trusted key material; do not add
  a fallback to the incorrect interpretation. Low-order points are always rejected.
- .NET 10 now exposes the four ML-KEM operation suites that were accidentally
  excluded from compilation. Native platform support is still required. Imported
  ML-KEM keys must match the selected parameter set; `ImportPublicKey` now enforces
  its `level` argument (default 768). Pass 512/1024 explicitly when importing those
  primitive keys.
- None of these custom encryption compositions supplies sender authentication,
  replay protection or application context validation. `IsText` is untrusted metadata.
  See the [security model](../SECURITY.md#hybrid-encryption-security-model).
- X25519/ML-KEM operation suites now honor explicit `WithNonce` values and reject
  invalid nonce lengths. Remove testing-only deterministic mode from hybrid calls:
  it is now rejected, because randomized key contributions cannot provide the
  deterministic encryption behavior this option advertises.

## BIP39 wallet entry changes in v1.0.3

Earlier releases generated demonstration words such as `word0005` rather than the
official BIP39 English wordlist. Those phrases are not standard recovery phrases.
The corrected generator uses the official ordered 2048 words. **Generating a phrase
again from the same entropy can produce a different phrase and wallet.** Do not
translate placeholder words into their standard index equivalents and assume the
old wallet is preserved.

Preserve trusted existing seeds/private keys and verify the original wallet identity
before changing stored recovery material. `HdWalletBuilder.FromSeed` can use an
already recovered seed. For canonical ASCII placeholder phrases and ASCII
passphrases, raw `MnemonicToSeed` retains the same PBKDF2 input; it intentionally
does not validate a wordlist. It must not be treated as proof that such a phrase is
standard or valid. Historical Unicode passphrases or noncanonical text require
recovery using the original derivation rules or a trusted saved seed first.

`MnemonicToSeed` now follows the standard: NFKD normalization of mnemonic and
`"mnemonic" + passphrase`, PBKDF2-HMAC-SHA512 with 2048 iterations, 64-byte output.
It no longer lowercases or collapses raw mnemonic spaces. NFKD is not trimming,
case folding or password validation; a different passphrase still produces a valid
but different wallet. **Unicode or text normalization corrections can change the
seed for previously accepted inputs.**

`MnemonicToEntropy` now rejects invalid checksums, unknown English words and invalid
counts. `ValidateMnemonic` returns false for those inputs. The wallet builder checks
the same boundary and returns a canonical English phrase; accepted case, spacing
and NFKD-compatible English formatting are canonicalized before seed derivation.
Unknown words and legacy placeholder phrases reject instead of silently making a
wallet. Invalid-word errors no longer include the supplied recovery word.

English generation and validation are supported. Raw seed conversion can process
other Unicode mnemonic text, but this does not provide other language wordlists or
checksum validation. The standard's fixed 2048 iterations are an interoperability
requirement, not a recommendation for general password storage. Clear returned
seed/entropy arrays; managed mnemonic/passphrase strings cannot be reliably erased.

## BIP32 wallet boundary changes in v1.0.3

The corrected `Bip32HdWallet` parent fingerprint is the first four bytes of
RIPEMD160(SHA256(compressed public key)). Earlier fingerprints used double SHA-256
and are not standard BIP32 fingerprints. Recompute stored parent-fingerprint metadata
from trusted parent keys; the fingerprint correction does not change private key or
chain-code derivation. Fingerprints are identifiers with collisions, not authentication.

`ExtendedKey` now rejects invalid private scalars, malformed/off-curve public points,
non-four-byte fingerprints and nonzero root metadata. It owns copies of constructor
inputs, so `Clear` does not erase those input buffers; clear caller-owned originals
separately. Builder result seeds also own independent storage. Arrays remain mutable
and must not be changed concurrently with operations.

Builder source selection now follows the last call to `FromSeed`, `FromMnemonic`
or `GenerateMnemonic`. Null seed/mnemonic inputs and null, empty or whitespace paths
reject immediately instead of silently generating another wallet or returning the
master key. Use `WithPath("m")` to request the root explicitly.

Depth 255 cannot derive another child. Text paths require numeric components in
`0..2147483647`, with an apostrophe, `h` or `H` for hardening; whitespace, signs and
unmarked indices above this range reject. Replace raw high indices in paths with
their explicit hardened form, e.g. `2147483648` becomes `0'`. The raw `DeriveChild`
index API still accepts `uint` indices. Invalid derived scalars reject; retry the
next index and persist the actual chosen index rather than the originally requested one.

Private-parent derivation uses the portable secp256k1 core, including on macOS.
In v1.0.3–v1.4.0, public-parent child derivation and `xprv`/`xpub` import/export were
unavailable (both `CKDpub` and Base58Check `xprv`/`xpub`/`tprv`/`tpub` serialization/parsing
were added in v1.5.0). Compliance policy rejects the
secp256k1 wallet construction; earlier successful calls did not prove compliance.

Protect extended public material: combined with a non-hardened child private key it
can reveal the parent private key, as specified by BIP32. This audit provides no
managed-runtime constant-time, complete zeroization or module-certification guarantee.

## Shamir reconstruction changes in v1.0.3

Use `Reconstruct(shares, originalThreshold)` and
`Verify(shares, expectedSecret, originalThreshold)` with the threshold from trusted
split metadata. The legacy overloads only require two shares and cannot infer the
original threshold. Configure `SecretSharingBuilder.WithThreshold` explicitly when
recovering shares created with a threshold other than the default two.

Malformed, empty, duplicate-index, zero-index and mismatched-length shares now
reject before interpolation. A sufficient count does not establish authenticity
or that all shares belong to one session. Preserve trusted sharing-session metadata
and authenticate shares separately; this is not verifiable secret sharing.

## MPC security change in v1.0.2

`SecureMpc.SecureSum`, `SecureMultiply`, `PrivateSetIntersection`, and
`GenerateBeaverTriples` now throw `NotSupportedException`. The corresponding
configured `MpcBuilder` operations are also unsupported. No reviewed MPC or private
set intersection protocol is currently implemented. Security policies and models,
including `Malicious` and `Covert`, cannot enable these operations.

The former implementation gathered all parties' plaintext inputs or shares in one
process and did not authenticate participants or preprocessing material. Selecting
a security model did not enforce it. PSI was a local hash-based set comparison,
and multiplication accepted invalid thresholds and corrupted Beaver triples.
Unequal sum input lengths could silently discard trailing bytes.

Review applications that relied on these APIs for privacy or tamper detection.
Previously computed results do not prove that inputs remained private or that
participants and triples were authenticated. Independently revalidate results from
trusted inputs, and reassess any disclosure of party inputs to the executing process.
Use a reviewed distributed protocol with explicit participant and trust boundaries
before resuming MPC or PSI. Catching `NotSupportedException` and continuing with a
plaintext calculation does not restore those security guarantees.

## Threshold signature security change in v1.0.1

The threshold signature simulation was removed in v1.0.1 (`ThresholdSignatures` and
`ThresholdSignatureBuilder` threw `NotSupportedException` through v1.4.0).
In v1.5.0, RFC 9591 `FROST(Ed25519, SHA-512)` threshold signing was implemented for
`SignatureScheme.EdDSA` (trusted-dealer scope; see [Production Readiness](../PRODUCTION_READINESS.md#frost-rfc-9591-trusted-dealer-scope));
`Schnorr`, `ECDSA`, and `BLS` remain unsupported.

Previously accepted threshold signatures were public hash values that anyone could
forge using only the public key and message. Do not use them as proof of approval
or authenticity. Re-establish approvals from an authoritative source and use a
reviewed signing protocol before accepting new signatures. Existing threshold
signature values cannot be converted into authentic signatures.

## Table of Contents

1. [Migrating to v1.0](#migrating-to-v10)
2. [New Text Encoding Methods](#new-text-encoding-methods)
3. [Fluent Builders Replace Services](#fluent-builders-replace-services)
4. [Deprecated and Removed](#deprecated-and-removed)
5. [Migrating from Other Libraries](#migrating-from-other-libraries)

---

## Migrating to v1.0

### Security: replace secp256k1 signatures from v0.1.0 through v0.3.0

HeroCrypt v0.1.0 through v0.3.0 produced a 64-byte value using a MAC key derived
from the public key instead of an ECDSA signature. Anyone with the public key
could forge that value. **Do not use signatures created by those versions as
proof of authenticity**, even if an older HeroCrypt verifier accepts them.

Version 1.0.0 signs with secp256k1 ECDSA and emits a 64-byte `r || s` signature
with a normalized low-S value. The unified builder hashes input data with
SHA-256 before signing or verifying it. The algorithm-specific
`Secp256k1Builder` accepts an already computed 32-byte message hash.

To migrate stored signatures:

1. Upgrade every signer and verifier to 1.0.0 before accepting new signatures.
2. Identify records signed with v0.1.0 through v0.3.0 using trusted version or
   creation metadata. Both formats are 64 bytes, so length cannot identify the
   old values.
3. Re-establish each original message from an authoritative source and sign it
   again with the private key. Do not automatically re-sign a message merely
   because its old signature verifies.
4. Replace the stored signature and record the new signature format or version.
   If the message cannot be authenticated independently, invalidate the old
   signature and request a new signed record.
5. Review any authorization decisions that relied solely on old signatures.

There is no safe conversion from an old signature to ECDSA. This flaw did not
expose the private key, so a key change alone cannot repair previously trusted
records.

```csharp
using var signer = HeroCryptBuilder.Sign()
    .WithSecp256k1()
    .WithPrivateKey(privateKey);
byte[] signature = signer.Sign(authenticatedMessage);

using var verifier = HeroCryptBuilder.Verify()
    .WithSecp256k1()
    .WithPublicKey(publicKey)
    .WithSignature(signature);
bool isValid = verifier.Verify(authenticatedMessage);
```

### Breaking Changes

- **Dropped .NET 6.0 and .NET 7.0 support** - Now requires .NET 8.0+ or .NET Standard 2.0
- Service layer removed - use fluent builders directly
- Interface abstractions removed - builders are the public surface

### Updated Method Names

Some builder methods have been renamed for consistency:

| Old Method | New Method |
|------------|------------|
| `UseArgon2()` | `WithArgon2id()` |
| `WithKeyLength(n)` | `WithOutputLength(n)` |
| `Build()` | `DeriveKey()` |

---

## New Text Encoding Methods

HeroCrypt now includes convenient text encoding methods on all operation builders. This eliminates manual `Convert.ToBase64String()` and `Convert.FromBase64String()` calls.

### Before (Manual Conversion)

```csharp
// Old approach - manual encoding
var hash = kdf.DeriveKey();
var hashBase64 = Convert.ToBase64String(hash);  // Manual

var storedSalt = Convert.FromBase64String(saltBase64);  // Manual
kdf.WithSalt(storedSalt);
```

### After (Built-in Encoding)

```csharp
// New approach - fluent encoding methods
var hashBase64 = kdf.DeriveKeyToBase64();  // Direct

kdf.WithSaltFromBase64(saltBase64);  // Direct
```

### Available Encoding Methods

| Builder | Output Methods | Input Methods |
|---------|----------------|---------------|
| EncryptionBuilder | `GetKeyAsHex/Base64/Base64Url()` | `WithKeyFromHex/Base64/Base64Url()` |
| DecryptionBuilder | `DecryptFromHex/Base64/Base64Url()` | `WithKeyFromHex/Base64/Base64Url()`, `WithNonceFromHex/Base64/Base64Url()` |
| HashBuilder | `ComputeHashToHex/Base64/Base64Url()` | `WithKeyFromHex/Base64/Base64Url()` |
| SignatureBuilder | `SignToHex/Base64/Base64Url()` | `WithKeyFromHex/Base64/Base64Url()` |
| VerificationBuilder | - | `WithKeyFromHex/Base64/Base64Url()`, `WithSignatureFromHex/Base64/Base64Url()` |
| KeyDerivationBuilder | `DeriveKeyToHex/Base64/Base64Url()`, `GetSaltAsHex/Base64/Base64Url()` | `WithSaltFromHex/Base64/Base64Url()` |

### Result Struct Properties

Encryption results have text encoding properties:

```csharp
var result = encryptor.Encrypt(plaintext);

// Text properties (no method call needed)
string ciphertextHex = result.CiphertextAsHex;
string nonceBase64 = result.NonceAsBase64;
string nonceBase64Url = result.NonceAsBase64Url;
```

### Choosing the Right Format

| Format | Use When |
|--------|----------|
| **Hex** | Logging, debugging, config files, human readability |
| **Base64** | Database storage, JSON payloads, file storage |
| **Base64Url** | URLs, query parameters, JWTs, HTTP headers, APIs |

---

## Fluent Builders Replace Services

The service layer has been removed. Use the fluent builders directly:

### Password Hashing (Argon2id)

```csharp
// New approach with fluent builders
using var kdf = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword("password")
    .WithRandomSalt()
    .WithOutputLength(32);

var hashHex = kdf.DeriveKeyToHex();
var saltHex = kdf.GetSaltAsHex();
```

### Encryption (ChaCha20-Poly1305)

```csharp
using var encryptor = HeroCryptBuilder.Encrypt()
    .WithChaCha20Poly1305()
    .WithRandomKey();

var result = encryptor.Encrypt("secret data");
var keyBase64 = encryptor.GetKeyAsBase64();
var ciphertextBase64 = result.CiphertextAsBase64;
var nonceBase64 = result.NonceAsBase64;
```

### Hashing (SHA-256)

```csharp
using var hasher = HeroCryptBuilder.Hash()
    .WithSha256();

var hashHex = hasher.ComputeHashToHex("data to hash");
```

---

## Deprecated and Removed

### Removed Classes

- All `*Service` classes: `AeadService`, `Argon2HashingService`, `KeyDerivationService`, `RsaService`, `PgpService`, etc.
- Interface abstractions: `IAeadService`, `IHashingService`, etc.

### Replacement Mapping

| Removed | Replacement |
|---------|-------------|
| `Argon2HashingService.Hash()` | `HeroCryptBuilder.DeriveKey().WithArgon2id()` |
| `AeadService.Encrypt()` | `HeroCryptBuilder.Encrypt().WithAesGcm()` |
| `KeyDerivationService.DeriveKey()` | `HeroCryptBuilder.DeriveKey().WithHkdfSha256()` |
| `RsaService.Sign()` | `HeroCryptBuilder.Sign().WithRsaPssSha256()` |

---

## Migrating from Other Libraries

### From System.Security.Cryptography

```csharp
// Before: Manual HMAC-SHA256
using var hmac = new HMACSHA256(key);
var hash = hmac.ComputeHash(data);
var hashBase64 = Convert.ToBase64String(hash);

// After: HeroCrypt fluent API
using var hasher = HeroCryptBuilder.Hash()
    .WithSha256()
    .WithKey(key);
var hashBase64 = hasher.ComputeHashToBase64(data);
```

### From Libsodium / NaCl

```csharp
// HeroCrypt ChaCha20-Poly1305 is compatible with libsodium
using var encryptor = HeroCryptBuilder.Encrypt()
    .WithChaCha20Poly1305()
    .WithKey(key);
var result = encryptor.Encrypt(plaintext);
```

### From BouncyCastle

```csharp
// Argon2 with same parameters as BouncyCastle
using var kdf = HeroCryptBuilder.DeriveKey()
    .WithArgon2id()
    .WithPassword(password)
    .WithSalt(salt)
    .WithOutputLength(32);
// Note: Default parameters are 3 iterations, 64MB memory, 4 parallelism
```

---

## Dependency Injection

There are no service types to register. If you need DI, wrap the builders in your own service classes:

```csharp
public interface ICryptoService
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string hash, string salt);
}

public class CryptoService : ICryptoService
{
    public string HashPassword(string password)
    {
        using var kdf = HeroCryptBuilder.DeriveKey()
            .WithArgon2id()
            .WithPassword(password)
            .WithRandomSalt()
            .WithOutputLength(32);
        return $"{kdf.GetSaltAsHex()}:{kdf.DeriveKeyToHex()}";
    }

    public bool VerifyPassword(string password, string hash, string salt)
    {
        using var kdf = HeroCryptBuilder.DeriveKey()
            .WithArgon2id()
            .WithPassword(password)
            .WithSaltFromHex(salt)
            .WithOutputLength(32);
        return kdf.DeriveKeyToHex() == hash;
    }
}
```

---

## Additional Resources

- [Getting Started](getting-started.md) - Quick start guide
- [API Patterns](api-patterns.md#text-encoding-conventions) - Text encoding naming conventions
- [Best Practices](best-practices.md) - Security recommendations
- [Troubleshooting](troubleshooting.md#text-encoding-issues) - Common encoding issues
