using System.Buffers.Binary;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.OpenPgp;

namespace HeroCrypt.Tests.Primitives.OpenPgp;

/// <summary>
/// Regression tests for OpenPGP parser/decryptor hardening against memory allocation bombs,
/// signed integer overflows, uncaught exceptions in TryRead, AEAD chunk size shift overflows,
/// and SKESK packet stacking DoS.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
[Trait("Category", TestCategories.FAST)]
public class PgpChaosHardeningRegressionTests
{
    private const long MaxBombAllocationBytes = 1024 * 1024; // 1 MiB

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PgpPacketReader_NewFormat256MiBBomb_FailsClosedWithBoundedAllocation(bool seekable)
    {
        // 6-byte new-format LiteralData packet claiming 256 MiB body (0x10000000) with 0 body bytes.
        byte[] bomb = [0xCB, 0xFF, 0x10, 0x00, 0x00, 0x00];

        AssertBombFailsClosedWithBoundedAllocation(bomb, seekable);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PgpPacketReader_OldFormat256MiBBomb_FailsClosedWithBoundedAllocation(bool seekable)
    {
        // 5-byte old-format 4-octet-length packet claiming 256 MiB body (0x10000000) with 0 body bytes.
        byte[] bomb = [0x82, 0x10, 0x00, 0x00, 0x00];

        AssertBombFailsClosedWithBoundedAllocation(bomb, seekable);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PgpPacketReader_ValidLargePacketAbove64KiB_ReadsExactBody(bool seekable)
    {
        byte[] expectedBody = new byte[(64 * 1024 * 2) + 1234];
        for (int i = 0; i < expectedBody.Length; i++)
        {
            expectedBody[i] = (byte)(i & 0xFF);
        }

        byte[] encoded;
        using (var ms = new MemoryStream())
        {
            using (var writer = new PgpPacketWriter(ms, leaveOpen: true))
            {
                writer.WritePacket(PgpPacketTag.LiteralData, expectedBody, PgpPacketFormat.New);
            }

            encoded = ms.ToArray();
        }

        using Stream stream = seekable ? new MemoryStream(encoded) : new NonSeekableChunkedStream(encoded, maxReadChunk: 4096);
        using var reader = new PgpPacketReader(stream);

        Assert.True(reader.ReadNextPacket(out var tag, out var body));
        Assert.Equal(PgpPacketTag.LiteralData, tag);
        Assert.Equal(expectedBody, body.ToArray());
        Assert.False(reader.ReadNextPacket(out _, out _));
    }

    [Fact]
    public void PgpPacketReader_NonSeekableTruncatedLargePacket_ThrowsInvalidDataException()
    {
        // Claim 150 KiB body in new-format 5-octet header, provide only 70 KiB.
        const int claimedLength = 150 * 1024;
        byte[] data = new byte[6 + (70 * 1024)];
        data[0] = 0xCB;
        data[1] = 0xFF;
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(2, 4), claimedLength);

        using var stream = new NonSeekableChunkedStream(data, maxReadChunk: 8192);
        using var reader = new PgpPacketReader(stream);

        Assert.Throws<InvalidDataException>(() => reader.ReadNextPacket(out _, out _));
    }

    [Theory]
    [InlineData(0x7FFFFFFFu)]
    [InlineData(65537u)]
    public void PgpSecretKeyPacket_TryReadV6_OversizedOrOverflowingPublicKeyLength_ReturnsFalse(uint publicKeyLength)
    {
        // V6 secret key header: version(1) + creation(4) + alg(1) + keylen(4) + scalarCount(1) = 11 bytes
        byte[] source = new byte[12];
        source[0] = 6;
        source[5] = (byte)PgpPublicKeyAlgorithm.Ed25519;
        BinaryPrimitives.WriteUInt32BigEndian(source.AsSpan(6, 4), publicKeyLength);

        bool parsed = PgpSecretKeyPacket.TryRead(source, isSubkey: false, out _, out var error);

        Assert.False(parsed);
        Assert.NotNull(error);
        Assert.NotEmpty(error);
    }

    [Fact]
    public void PgpSecretKeyPacket_TryReadV4_UnsupportedCipher_ReturnsFalseWithoutThrowing()
    {
        // Repro: [4, 0,0,0,0, 27, ..32x0, 254, 0xFF, 0, 8]
        byte[] source = BuildV4UnsupportedCipherSecretKeyBody();

        bool parsed = PgpSecretKeyPacket.TryRead(source, isSubkey: false, out _, out var error);

        Assert.False(parsed);
        Assert.Contains("cipher", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PgpSecretKeyRing_TryRead_V4UnsupportedCipher_ReturnsFalseWithoutThrowing()
    {
        byte[] body = BuildV4UnsupportedCipherSecretKeyBody();
        byte[] packetBytes;
        using (var ms = new MemoryStream())
        {
            using (var writer = new PgpPacketWriter(ms, leaveOpen: true))
            {
                writer.WritePacket(PgpPacketTag.SecretKey, body, PgpPacketFormat.New);
            }

            packetBytes = ms.ToArray();
        }

        bool parsed = PgpSecretKeyRing.TryRead(packetBytes, out _, out var error);

        Assert.False(parsed);
        Assert.NotNull(error);
        Assert.NotEmpty(error);
    }

    [Fact]
    public void PgpSecretKeyPacket_TryReadV4_TruncatedEd25519PublicKey_ReturnsFalseWithoutThrowing()
    {
        byte[] source = [4, 0, 0, 0, 0, (byte)PgpPublicKeyAlgorithm.Ed25519, 0];

        bool parsed = PgpSecretKeyPacket.TryRead(source, isSubkey: false, out _, out var error);

        Assert.False(parsed);
        Assert.NotNull(error);
        Assert.NotEmpty(error);
    }

    [Fact]
    public void PgpUserAttributePacket_TryGetImageData_TruncatedImageSubpacket_ReturnsFalse()
    {
        byte[] data = [0x11, 0x01];
        var packet = new PgpUserAttributePacket(data);

        bool found = packet.TryGetImageData(out var imageData, out _);

        Assert.False(found);
        Assert.True(imageData.IsEmpty);
    }

    [Fact]
    public void PgpUserAttributePacket_TryGetImageData_OverflowingSubpacketLength_ReturnsFalse()
    {
        byte[] data = [0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0x02];
        var packet = new PgpUserAttributePacket(data);

        bool found = packet.TryGetImageData(out var imageData, out _);

        Assert.False(found);
        Assert.True(imageData.IsEmpty);
    }

    [Theory]
    [InlineData(17)]
    [InlineData(25)]
    [InlineData(26)]
    [InlineData(255)]
    public void PgpAeadEncryptedDataPacket_TryRead_InvalidChunkSize_ReturnsFalse(byte chunkSize)
    {
        byte[] source = [1, 9, 3, chunkSize];

        bool parsed = PgpAeadEncryptedDataPacket.TryRead(source, out _, out var error);

        Assert.False(parsed);
        Assert.Contains("chunk size", error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(17)]
    [InlineData(25)]
    [InlineData(26)]
    [InlineData(255)]
    public void PgpAeadEncryptedDataPacket_Constructor_InvalidChunkSize_ThrowsArgumentOutOfRangeException(byte chunkSize)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PgpAeadEncryptedDataPacket(
                SymmetricCipherAlgorithm.Aes256,
                AeadAlgorithm.Gcm,
                chunkSize,
                ReadOnlyMemory<byte>.Empty));
    }

    [Fact]
    public void PgpAeadEncryptedDataPacket_MaxValidChunkSize16_SucceedsAndIsPositive()
    {
        byte[] source = [1, 9, 3, 16];

        Assert.True(PgpAeadEncryptedDataPacket.TryRead(source, out var parsed, out var error), error);
        Assert.Equal(1 << 22, parsed.GetChunkSizeBytes());

        var constructed = new PgpAeadEncryptedDataPacket(
            SymmetricCipherAlgorithm.Aes256,
            AeadAlgorithm.Gcm,
            16,
            ReadOnlyMemory<byte>.Empty);
        Assert.Equal(1 << 22, constructed.GetChunkSizeBytes());
    }

    [Fact]
    public void PgpSignaturePacket_TryReadV6_OverflowingHashedLength_ReturnsFalse()
    {
        // V6 header: version(1) + sigtype(1) + pubalg(1) + hashalg(1) + hashedlen(4) + unhashedlen(4) + hash16(2) = 14 bytes
        byte[] source = new byte[16];
        source[0] = 6;
        source[2] = (byte)PgpPublicKeyAlgorithm.Ed25519;
        source[3] = 8; // SHA-256
        BinaryPrimitives.WriteUInt32BigEndian(source.AsSpan(4, 4), int.MaxValue);

        bool parsed = PgpSignaturePacket.TryRead(source, out _, out var error);

        Assert.False(parsed);
        Assert.NotNull(error);
        Assert.NotEmpty(error);
    }

    [Fact]
    public void PgpSignaturePacket_TryReadV6_OverflowingUnhashedLength_ReturnsFalse()
    {
        byte[] source = new byte[16];
        source[0] = 6;
        source[2] = (byte)PgpPublicKeyAlgorithm.Ed25519;
        source[3] = 8; // SHA-256
        BinaryPrimitives.WriteUInt32BigEndian(source.AsSpan(4, 4), 0u);
        BinaryPrimitives.WriteUInt32BigEndian(source.AsSpan(8, 4), int.MaxValue);

        bool parsed = PgpSignaturePacket.TryRead(source, out _, out var error);

        Assert.False(parsed);
        Assert.NotNull(error);
        Assert.NotEmpty(error);
    }

    [Fact]
    public void PgpSignaturePacket_TryReadV4_TruncatedHashedOrUnhashedLength_ReturnsFalse()
    {
        byte[] truncatedHashed = new byte[10];
        truncatedHashed[0] = 4;
        BinaryPrimitives.WriteUInt16BigEndian(truncatedHashed.AsSpan(4, 2), ushort.MaxValue);
        Assert.False(PgpSignaturePacket.TryRead(truncatedHashed, out _, out _));

        byte[] truncatedUnhashed = new byte[10];
        truncatedUnhashed[0] = 4;
        BinaryPrimitives.WriteUInt16BigEndian(truncatedUnhashed.AsSpan(6, 2), ushort.MaxValue);
        Assert.False(PgpSignaturePacket.TryRead(truncatedUnhashed, out _, out _));
    }

    [Fact]
    public void PgpMessageDecryptor_ExcessiveSkeskPackets_RejectedBeforeS2KWork()
    {
        // Use a high-iteration S2K specifier (encoded count 0xFF = 65,011,712 bytes) to confirm
        // 65 stacked SKESK packets are rejected during packet parsing before any S2K work runs.
        byte[] expensiveS2K = [0x03, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0xFF];
        byte[] message = BuildSkeskMessage(skeskCount: 65, expensiveS2K);

        using var decryptor = PgpMessageDecryptor.Create()
            .WithMessagePassphrase("passphrase");

        bool decrypted = decryptor.TryDecrypt(message, out _, out var error);

        Assert.False(decrypted);
        Assert.NotNull(error);
        Assert.Contains("SKESK", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PgpMessageDecryptor_Exactly64SkeskPackets_DoesNotTripSkeskPacketCap()
    {
        byte[] fastS2K = [0x00, 0x08]; // Simple S2K (SHA-256)
        byte[] message = BuildSkeskMessage(skeskCount: 64, fastS2K);

        using var decryptor = PgpMessageDecryptor.Create()
            .WithMessagePassphrase("passphrase");

        bool decrypted = decryptor.TryDecrypt(message, out _, out var error);

        Assert.False(decrypted);
        Assert.NotNull(error);
        Assert.DoesNotContain("too many SKESK", error, StringComparison.OrdinalIgnoreCase);
    }

    private static void AssertBombFailsClosedWithBoundedAllocation(byte[] bomb, bool seekable)
    {
        // Warm up type initialization and ArrayPool buckets with a tiny valid packet first.
        byte[] warmupPacket = [0xCB, 0x01, 0x41];
        using (Stream warmupStream = seekable ? new MemoryStream(warmupPacket) : new NonSeekableChunkedStream(warmupPacket, maxReadChunk: 64))
        using (var warmupReader = new PgpPacketReader(warmupStream))
        {
            Assert.True(warmupReader.ReadNextPacket(out _, out _));
        }

        using Stream stream = seekable ? new MemoryStream(bomb) : new NonSeekableChunkedStream(bomb, maxReadChunk: 64);
        using var reader = new PgpPacketReader(stream);

        long before = GC.GetAllocatedBytesForCurrentThread();
        Assert.Throws<InvalidDataException>(() => reader.ReadNextPacket(out _, out _));
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.True(
            allocated < MaxBombAllocationBytes,
            $"Expected < {MaxBombAllocationBytes} bytes allocated for truncated 256 MiB bomb (seekable={seekable}), got {allocated} bytes.");
    }

    private static byte[] BuildV4UnsupportedCipherSecretKeyBody()
    {
        byte[] source = new byte[42];
        source[0] = 4; // version 4
        source[5] = 27; // Ed25519 (32 bytes public key material at offset 6..37)
        source[38] = 254; // S2K usage = Sha1Hash
        source[39] = 0xFF; // unsupported cipher algorithm
        source[40] = 0; // Simple S2K
        source[41] = 8; // SHA-256
        return source;
    }

    private static byte[] BuildSkeskMessage(int skeskCount, byte[] s2kSpecifier)
    {
        var skesk = new PgpSymmetricKeyEncryptedSessionKeyPacket(
            SymmetricCipherAlgorithm.Aes256,
            s2kSpecifier);
        var seipd = PgpSymEncryptedIntegrityProtectedDataPacket.CreateV1(new byte[48]);

        using var ms = new MemoryStream();
        using (var writer = new PgpPacketWriter(ms, leaveOpen: true))
        {
            for (int i = 0; i < skeskCount; i++)
            {
                skesk.WriteTo(writer);
            }

            seipd.WriteTo(writer);
        }

        return ms.ToArray();
    }

    private sealed class NonSeekableChunkedStream(byte[] data, int maxReadChunk) : Stream
    {
        private int position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int remaining = data.Length - position;
            if (remaining <= 0)
            {
                return 0;
            }

            int toCopy = Math.Min(remaining, Math.Min(count, maxReadChunk));
            Array.Copy(data, position, buffer, offset, toCopy);
            position += toCopy;
            return toCopy;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
