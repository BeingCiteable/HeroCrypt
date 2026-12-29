using System.Buffers.Binary;
using System.Security.Cryptography;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.AesEax;
#if NETSTANDARD
using HeroCrypt.Primitives.AesGcm;
#endif
using HeroCrypt.Primitives.AesOcb;
using HeroCrypt.Primitives.Hkdf;
using HeroCrypt.Security;

namespace HeroCrypt.Primitives.OpenPgp;

/// <summary>RFC 9580 SEIPD v2 AEAD (EAX, OCB, GCM) framing and authentication.</summary>
internal static class PgpSeipdAead
{
    internal const byte DefaultChunkSize = 6; // 2^(6 + 6) = 4096 bytes.
    private const int TagSize = 16;

    internal static int GetNonceLength(AeadAlgorithm aead) => aead switch
    {
        AeadAlgorithm.Eax => 16,
        AeadAlgorithm.Ocb => 15,
        AeadAlgorithm.Gcm => 12,
        _ => throw new NotSupportedException($"SEIPD v2 does not support AEAD algorithm {aead}.")
    };

    internal static void ValidateAeadPolicy(AeadAlgorithm aead, SecurityPolicyOptions? policy)
    {
        var effectivePolicy = SecurityPolicy.GetEffective(policy);
        switch (aead)
        {
            case AeadAlgorithm.Eax:
                effectivePolicy.ValidateSymmetric("AES-EAX");
                break;
            case AeadAlgorithm.Ocb:
                effectivePolicy.ValidateSymmetric("AES-OCB");
                break;
            case AeadAlgorithm.Gcm:
                effectivePolicy.ValidateSymmetric("AES-GCM");
                break;
            case AeadAlgorithm.None:
            default:
                throw new NotSupportedException($"SEIPD v2 does not support AEAD algorithm {aead}.");
        }
    }

    internal static byte[] Encrypt(byte[] plaintext, byte[] sessionKey,
        SymmetricCipherAlgorithm cipher, AeadAlgorithm aead, byte chunkSize, byte[] salt,
        SecurityPolicyOptions? policy)
    {
        byte[] aad = CreateHeader(sessionKey, cipher, aead, chunkSize, salt);
        ValidateAeadPolicy(aead, policy);

        int nonceLength = GetNonceLength(aead);
        int noncePrefixLength = nonceLength - 8;
        var material = DeriveMaterial(sessionKey, salt, aad, noncePrefixLength, policy);
        var nonce = new byte[nonceLength];
        try
        {
            int size = 1 << (chunkSize + 6);
            int chunks = Math.Max(1, (int)(((long)plaintext.Length + size - 1) / size));
            var result = new byte[checked(plaintext.Length + TagSize * chunks + TagSize)];
            material.AsSpan(sessionKey.Length, noncePrefixLength).CopyTo(nonce);

            var encryptionKey = material.AsSpan(0, sessionKey.Length);
#if !NETSTANDARD
            using var gcm = aead == AeadAlgorithm.Gcm
                ? new System.Security.Cryptography.AesGcm(encryptionKey, TagSize)
                : null;
#endif
            var ocb = aead == AeadAlgorithm.Ocb ? new AesOcbCore(policy) : null;

            int inputOffset = 0;
            int outputOffset = 0;
            for (int index = 0; index < chunks; index++)
            {
                int length = Math.Min(size, plaintext.Length - inputOffset);
                BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(noncePrefixLength), (ulong)index);
                EncryptChunk(
                    aead,
                    encryptionKey,
#if !NETSTANDARD
                    gcm,
#endif
                    ocb,
                    nonce,
                    plaintext.AsSpan(inputOffset, length),
                    result.AsSpan(outputOffset, length),
                    result.AsSpan(outputOffset + length, TagSize),
                    aad,
                    policy);
                inputOffset += length;
                outputOffset += length + TagSize;
            }

            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(noncePrefixLength), (ulong)chunks);
            var finalAad = FinalAad(aad, plaintext.Length);
            ReadOnlySpan<byte> empty = [];
            Span<byte> emptyOutput = [];
            EncryptChunk(
                aead,
                encryptionKey,
#if !NETSTANDARD
                gcm,
#endif
                ocb,
                nonce,
                empty,
                emptyOutput,
                result.AsSpan(outputOffset, TagSize),
                finalAad,
                policy);
            return result;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(material);
            SecureMemoryOperations.SecureClear(nonce);
        }
    }

    internal static byte[] Decrypt(PgpSymEncryptedIntegrityProtectedDataPacket packet,
        byte[] sessionKey, SecurityPolicyOptions? policy)
    {
        byte[] aad = CreateHeader(sessionKey, packet.CipherAlgorithm, packet.AeadAlgorithm,
            packet.ChunkSize, packet.Salt.Span);
        ValidateAeadPolicy(packet.AeadAlgorithm, policy);

        var data = packet.EncryptedData.Span;
        if (data.Length < TagSize * 2)
        {
            throw new CryptographicException("AEAD ciphertext is missing required authentication tags.");
        }

        int size = packet.GetChunkSizeBytes();
        int framedLength = data.Length - TagSize;
        int chunks = (int)(((long)framedLength + size + (TagSize - 1)) / (size + TagSize));
        int plaintextLength = framedLength - TagSize * chunks;
        int lastChunkLength = framedLength - (chunks - 1) * (size + TagSize) - TagSize;
        if (lastChunkLength <= 0 && !(chunks == 1 && framedLength == TagSize))
        {
            throw new CryptographicException("AEAD ciphertext contains an incomplete data chunk.");
        }

        int nonceLength = GetNonceLength(packet.AeadAlgorithm);
        int noncePrefixLength = nonceLength - 8;
        var material = DeriveMaterial(sessionKey, packet.Salt.Span, aad, noncePrefixLength, policy);
        var plaintext = new byte[plaintextLength];
        var nonce = new byte[nonceLength];
        bool authenticated = false;
        try
        {
            material.AsSpan(sessionKey.Length, noncePrefixLength).CopyTo(nonce);
            var encryptionKey = material.AsSpan(0, sessionKey.Length);
#if !NETSTANDARD
            using var gcm = packet.AeadAlgorithm == AeadAlgorithm.Gcm
                ? new System.Security.Cryptography.AesGcm(encryptionKey, TagSize)
                : null;
#endif
            var ocb = packet.AeadAlgorithm == AeadAlgorithm.Ocb ? new AesOcbCore(policy) : null;

            int inputOffset = 0;
            int outputOffset = 0;
            for (int index = 0; index < chunks; index++)
            {
                int length = Math.Min(size, plaintext.Length - outputOffset);
                BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(noncePrefixLength), (ulong)index);
                DecryptChunk(
                    packet.AeadAlgorithm,
                    encryptionKey,
#if !NETSTANDARD
                    gcm,
#endif
                    ocb,
                    nonce,
                    data.Slice(inputOffset, length),
                    data.Slice(inputOffset + length, TagSize),
                    plaintext.AsSpan(outputOffset, length),
                    aad,
                    policy,
                    "AEAD chunk authentication failed.");
                inputOffset += length + TagSize;
                outputOffset += length;
            }

            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(noncePrefixLength), (ulong)chunks);
            ReadOnlySpan<byte> empty = [];
            Span<byte> emptyOutput = [];
            DecryptChunk(
                packet.AeadAlgorithm,
                encryptionKey,
#if !NETSTANDARD
                gcm,
#endif
                ocb,
                nonce,
                empty,
                data.Slice(framedLength, TagSize),
                emptyOutput,
                FinalAad(aad, plaintext.Length),
                policy,
                "AEAD final authentication tag verification failed.");
            authenticated = true;
            return plaintext;
        }
        finally
        {
            SecureMemoryOperations.SecureClear(material);
            SecureMemoryOperations.SecureClear(nonce);
            if (!authenticated)
            {
                SecureMemoryOperations.SecureClear(plaintext);
            }
        }
    }

    private static void EncryptChunk(
        AeadAlgorithm aead,
        ReadOnlySpan<byte> key,
#if !NETSTANDARD
        System.Security.Cryptography.AesGcm? gcm,
#endif
        AesOcbCore? ocb,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag,
        ReadOnlySpan<byte> aad,
        SecurityPolicyOptions? policy)
    {
        switch (aead)
        {
            case AeadAlgorithm.Gcm:
#if NETSTANDARD
                ManagedAesGcm.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);
#else
                gcm!.Encrypt(nonce, plaintext, ciphertext, tag, aad);
#endif
                break;

            case AeadAlgorithm.Eax:
                if (!AesEaxCore.TryEncryptStatic(ciphertext, tag, plaintext, key, nonce, aad, TagSize, policy))
                {
                    throw new CryptographicException("AES-EAX chunk encryption failed.");
                }
                break;

            case AeadAlgorithm.Ocb:
                var encrypted = ocb!.Encrypt(plaintext, key, nonce, aad);
                encrypted.Ciphertext.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
                encrypted.Ciphertext.AsSpan(plaintext.Length, TagSize).CopyTo(tag);
                break;

            case AeadAlgorithm.None:
            default:
                throw new NotSupportedException($"SEIPD v2 does not support AEAD algorithm {aead}.");
        }
    }

    private static void DecryptChunk(
        AeadAlgorithm aead,
        ReadOnlySpan<byte> key,
#if !NETSTANDARD
        System.Security.Cryptography.AesGcm? gcm,
#endif
        AesOcbCore? ocb,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext,
        ReadOnlySpan<byte> aad,
        SecurityPolicyOptions? policy,
        string failureMessage)
    {
        switch (aead)
        {
            case AeadAlgorithm.Gcm:
#if NETSTANDARD
                if (!ManagedAesGcm.TryDecrypt(key, nonce, ciphertext, tag, plaintext, aad))
                {
                    throw new CryptographicException(failureMessage);
                }
#else
                gcm!.Decrypt(nonce, ciphertext, tag, plaintext, aad);
#endif
                break;

            case AeadAlgorithm.Eax:
                if (!AesEaxCore.TryDecryptStatic(plaintext, ciphertext, tag, key, nonce, aad, policy))
                {
                    throw new CryptographicException(failureMessage);
                }
                break;

            case AeadAlgorithm.Ocb:
                // AesOcbCore.Decrypt expects ciphertext || tag contiguously.
                var combined = new byte[ciphertext.Length + tag.Length];
                ciphertext.CopyTo(combined);
                tag.CopyTo(combined.AsSpan(ciphertext.Length));
                byte[]? decrypted = null;
                try
                {
                    decrypted = ocb!.Decrypt(combined, key, nonce, aad);
                    decrypted.CopyTo(plaintext);
                }
                finally
                {
                    SecureMemoryOperations.SecureClear(combined);
                    if (decrypted != null)
                    {
                        SecureMemoryOperations.SecureClear(decrypted);
                    }
                }
                break;

            case AeadAlgorithm.None:
            default:
                throw new NotSupportedException($"SEIPD v2 does not support AEAD algorithm {aead}.");
        }
    }

    private static byte[] CreateHeader(byte[] sessionKey, SymmetricCipherAlgorithm cipher,
        AeadAlgorithm aead, byte chunkSize, ReadOnlySpan<byte> salt)
    {
        if (cipher is not (SymmetricCipherAlgorithm.Aes128 or SymmetricCipherAlgorithm.Aes192 or SymmetricCipherAlgorithm.Aes256)
            || aead is not (AeadAlgorithm.Eax or AeadAlgorithm.Ocb or AeadAlgorithm.Gcm))
        {
            throw new NotSupportedException("SEIPD v2 supports only AES with EAX, OCB, or GCM.");
        }

        if (chunkSize > 16 || salt.Length != 32 || sessionKey.Length != PgpKeyEncryption.GetSessionKeySize(cipher))
        {
            throw new CryptographicException("Invalid SEIPD v2 chunk size, salt or session key length.");
        }

        return [0xD2, 2, (byte)cipher, (byte)aead, chunkSize];
    }

    private static byte[] DeriveMaterial(byte[] sessionKey, ReadOnlySpan<byte> salt, byte[] info,
        int noncePrefixLength, SecurityPolicyOptions? policy)
        => new HkdfCore(policy).DeriveKey(sessionKey, salt.ToArray(), info, sessionKey.Length + noncePrefixLength, HashAlgorithmName.SHA256);

    private static byte[] FinalAad(byte[] header, int length)
    {
        var result = new byte[13];
        header.CopyTo(result, 0);
        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(5), (ulong)length);
        return result;
    }
}
