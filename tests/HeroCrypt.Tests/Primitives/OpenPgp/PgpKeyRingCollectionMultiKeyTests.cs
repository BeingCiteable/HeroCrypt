using HeroCrypt.Primitives.OpenPgp;

namespace HeroCrypt.Tests.Primitives.OpenPgp;

/// <summary>
/// Regression tests for reading concatenated multi-key OpenPGP key ring collections.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.FAST)]
public class PgpKeyRingCollectionMultiKeyTests
{
    [Theory]
    [InlineData(2, false)]
    [InlineData(2, true)]
    [InlineData(3, false)]
    [InlineData(3, true)]
    public void PublicKeyRingCollection_TryRead_ConcatenatedRings_PreservesAllRingsAndLookups(int ringCount, bool nonSeekable)
    {
        var keys = GenerateKeyPairs(ringCount);
        var bytes = Concatenate(keys.Select(k => k.PublicKeyRing.ToArray()));

        using Stream stream = nonSeekable
            ? new NonSeekableReadStream(bytes)
            : new MemoryStream(bytes);

        var success = PgpPublicKeyRingCollection.TryRead(stream, out var collection, out var error);

        Assert.True(success);
        Assert.Null(error);
        Assert.Equal(ringCount, collection.Count);

        for (int i = 0; i < ringCount; i++)
        {
            var expected = keys[i].PublicKeyRing;
            Assert.Equal(expected.MasterFingerprint, collection.KeyRings[i].MasterFingerprint);
            Assert.Equal(expected.Subkeys.Count, collection.KeyRings[i].Subkeys.Count);
            Assert.Equal(expected.UserIds.Count, collection.KeyRings[i].UserIds.Count);

            var byMasterKeyId = collection.GetKeyRing(expected.MasterKeyId);
            Assert.NotNull(byMasterKeyId);
            Assert.Equal(expected.MasterFingerprint, byMasterKeyId.Value.MasterFingerprint);

            var byMasterFingerprint = collection.GetKeyRingByFingerprint(expected.MasterFingerprint);
            Assert.NotNull(byMasterFingerprint);
            Assert.Equal(expected.MasterFingerprint, byMasterFingerprint.Value.MasterFingerprint);

            Assert.NotNull(collection.GetPublicKey(expected.MasterKeyId));

            foreach (var subkey in expected.Subkeys)
            {
                var subkeyId = subkey.GetKeyId();
                var subkeyFingerprint = subkey.ComputeFingerprint();

                var bySubkeyId = collection.GetKeyRing(subkeyId);
                Assert.NotNull(bySubkeyId);
                Assert.Equal(expected.MasterFingerprint, bySubkeyId.Value.MasterFingerprint);

                var bySubkeyFingerprint = collection.GetKeyRingByFingerprint(subkeyFingerprint);
                Assert.NotNull(bySubkeyFingerprint);
                Assert.Equal(expected.MasterFingerprint, bySubkeyFingerprint.Value.MasterFingerprint);
            }

            var byUserId = collection.GetKeyRingsByUserId($"user{i}@example.com").ToList();
            Assert.Single(byUserId);
            Assert.Equal(expected.MasterFingerprint, byUserId[0].MasterFingerprint);
        }
    }

    [Theory]
    [InlineData(2, false)]
    [InlineData(2, true)]
    [InlineData(3, false)]
    [InlineData(3, true)]
    public void SecretKeyRingCollection_TryRead_ConcatenatedRings_PreservesAllRingsAndLookups(int ringCount, bool nonSeekable)
    {
        var keys = GenerateKeyPairs(ringCount);
        var bytes = Concatenate(keys.Select(k => k.SecretKeyRing.ToArray()));

        using Stream stream = nonSeekable
            ? new NonSeekableReadStream(bytes)
            : new MemoryStream(bytes);

        var success = PgpSecretKeyRingCollection.TryRead(stream, out var collection, out var error);

        Assert.True(success);
        Assert.Null(error);
        Assert.Equal(ringCount, collection.Count);

        for (int i = 0; i < ringCount; i++)
        {
            var expected = keys[i].SecretKeyRing;
            var expectedFingerprint = expected.MasterKey.ComputeFingerprint();
            Assert.Equal(expectedFingerprint, collection.KeyRings[i].MasterKey.ComputeFingerprint());
            Assert.Equal(expected.Subkeys.Count, collection.KeyRings[i].Subkeys.Count);
            Assert.Equal(expected.UserIds.Count, collection.KeyRings[i].UserIds.Count);

            var byMasterKeyId = collection.GetKeyRing(expected.MasterKeyId);
            Assert.NotNull(byMasterKeyId);
            Assert.Equal(expectedFingerprint, byMasterKeyId.Value.MasterKey.ComputeFingerprint());

            var byMasterFingerprint = collection.GetKeyRingByFingerprint(expectedFingerprint);
            Assert.NotNull(byMasterFingerprint);
            Assert.Equal(expectedFingerprint, byMasterFingerprint.Value.MasterKey.ComputeFingerprint());

            Assert.NotNull(collection.GetSecretKey(expected.MasterKeyId));

            foreach (var subkey in expected.Subkeys)
            {
                var subkeyId = subkey.GetKeyId();
                var subkeyFingerprint = subkey.ComputeFingerprint();

                var bySubkeyId = collection.GetKeyRing(subkeyId);
                Assert.NotNull(bySubkeyId);
                Assert.Equal(expectedFingerprint, bySubkeyId.Value.MasterKey.ComputeFingerprint());

                var bySubkeyFingerprint = collection.GetKeyRingByFingerprint(subkeyFingerprint);
                Assert.NotNull(bySubkeyFingerprint);
                Assert.Equal(expectedFingerprint, bySubkeyFingerprint.Value.MasterKey.ComputeFingerprint());
            }

            var byUserId = collection.GetKeyRingsByUserId($"user{i}@example.com").ToList();
            Assert.Single(byUserId);
            Assert.Equal(expectedFingerprint, byUserId[0].MasterKey.ComputeFingerprint());
        }
    }

    [Fact]
    public void PublicKeyRingCollection_TryRead_SingleRing_MatchesSingleKeyRingRead()
    {
        var key = GenerateKeyPairs(1)[0];
        var bytes = key.PublicKeyRing.ToArray();

        var single = PgpPublicKeyRing.Read(bytes);
        var collection = PgpPublicKeyRingCollection.Read(bytes);

        Assert.Equal(1, collection.Count);
        Assert.Equal(single.MasterFingerprint, collection.KeyRings[0].MasterFingerprint);
        Assert.Equal(single.Subkeys.Count, collection.KeyRings[0].Subkeys.Count);
        Assert.Equal(single.UserIds.Count, collection.KeyRings[0].UserIds.Count);
        Assert.Equal(single.Signatures.Count, collection.KeyRings[0].Signatures.Count);
        Assert.Equal(single.ToArray(), collection.KeyRings[0].ToArray());
    }

    [Fact]
    public void SecretKeyRingCollection_TryRead_SingleRing_MatchesSingleKeyRingRead()
    {
        var key = GenerateKeyPairs(1)[0];
        var bytes = key.SecretKeyRing.ToArray();

        var single = PgpSecretKeyRing.Read(bytes);
        var collection = PgpSecretKeyRingCollection.Read(bytes);

        Assert.Equal(1, collection.Count);
        Assert.Equal(single.MasterKey.ComputeFingerprint(), collection.KeyRings[0].MasterKey.ComputeFingerprint());
        Assert.Equal(single.Subkeys.Count, collection.KeyRings[0].Subkeys.Count);
        Assert.Equal(single.UserIds.Count, collection.KeyRings[0].UserIds.Count);
        Assert.Equal(single.Signatures.Count, collection.KeyRings[0].Signatures.Count);
        Assert.Equal(single.ToArray(), collection.KeyRings[0].ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TryRead_EmptyStream_ReturnsTrueWithEmptyCollection(bool nonSeekable)
    {
        using Stream publicStream = nonSeekable ? new NonSeekableReadStream([]) : new MemoryStream([]);
        Assert.True(PgpPublicKeyRingCollection.TryRead(publicStream, out var publicCollection, out var publicError));
        Assert.Null(publicError);
        Assert.Equal(0, publicCollection.Count);

        using Stream secretStream = nonSeekable ? new NonSeekableReadStream([]) : new MemoryStream([]);
        Assert.True(PgpSecretKeyRingCollection.TryRead(secretStream, out var secretCollection, out var secretError));
        Assert.Null(secretError);
        Assert.Equal(0, secretCollection.Count);
    }

    [Fact]
    public void PublicKeyRingCollection_TryRead_WrongInitialPacket_ReturnsFalse()
    {
        var bytes = WriteSinglePacket(PgpPacketTag.UserId, "orphan@example.com"u8.ToArray());

        var success = PgpPublicKeyRingCollection.TryRead(bytes, out var collection, out var error);

        Assert.False(success);
        Assert.NotNull(error);
        Assert.Equal(0, collection.Count);
    }

    [Fact]
    public void SecretKeyRingCollection_TryRead_WrongInitialPacket_ReturnsFalse()
    {
        var bytes = WriteSinglePacket(PgpPacketTag.UserId, "orphan@example.com"u8.ToArray());

        var success = PgpSecretKeyRingCollection.TryRead(bytes, out var collection, out var error);

        Assert.False(success);
        Assert.NotNull(error);
        Assert.Equal(0, collection.Count);
    }

    [Fact]
    public void PublicKeyRingCollection_TryRead_MalformedTrailingKeyPacket_ReturnsParsedRings()
    {
        var keys = GenerateKeyPairs(2);
        var malformedKeyPacket = WriteSinglePacket(PgpPacketTag.PublicKey, [0x04, 0x01]);
        var bytes = Concatenate([keys[0].PublicKeyRing.ToArray(), keys[1].PublicKeyRing.ToArray(), malformedKeyPacket]);

        var success = PgpPublicKeyRingCollection.TryRead(bytes, out var collection, out var error);

        Assert.True(success);
        Assert.Null(error);
        Assert.Equal(2, collection.Count);
        Assert.Equal(keys[0].PublicKeyRing.MasterFingerprint, collection.KeyRings[0].MasterFingerprint);
        Assert.Equal(keys[1].PublicKeyRing.MasterFingerprint, collection.KeyRings[1].MasterFingerprint);
    }

    [Fact]
    public void SecretKeyRingCollection_TryRead_MalformedTrailingKeyPacket_ReturnsParsedRings()
    {
        var keys = GenerateKeyPairs(2);
        var malformedKeyPacket = WriteSinglePacket(PgpPacketTag.SecretKey, [0x04, 0x01]);
        var bytes = Concatenate([keys[0].SecretKeyRing.ToArray(), keys[1].SecretKeyRing.ToArray(), malformedKeyPacket]);

        var success = PgpSecretKeyRingCollection.TryRead(bytes, out var collection, out var error);

        Assert.True(success);
        Assert.Null(error);
        Assert.Equal(2, collection.Count);
        Assert.Equal(keys[0].SecretKeyRing.MasterKey.ComputeFingerprint(), collection.KeyRings[0].MasterKey.ComputeFingerprint());
        Assert.Equal(keys[1].SecretKeyRing.MasterKey.ComputeFingerprint(), collection.KeyRings[1].MasterKey.ComputeFingerprint());
    }

    [Fact]
    public void PublicKeyRingCollection_TryRead_MalformedTrailingRingSubpacket_ReturnsFirstRing()
    {
        var keys = GenerateKeyPairs(2);
        var malformedSubkey = WriteSinglePacket(PgpPacketTag.PublicSubkey, [0x04, 0x01]);
        var bytes = Concatenate([
            keys[0].PublicKeyRing.ToArray(),
            WriteSinglePacket(PgpPacketTag.PublicKey, keys[1].MasterPublicKey.ToArray()),
            malformedSubkey
        ]);

        var success = PgpPublicKeyRingCollection.TryRead(bytes, out var collection, out var error);

        Assert.True(success);
        Assert.Null(error);
        Assert.Equal(1, collection.Count);
        Assert.Equal(keys[0].PublicKeyRing.MasterFingerprint, collection.KeyRings[0].MasterFingerprint);
    }

    [Fact]
    public void SecretKeyRingCollection_TryRead_MalformedTrailingRingSubpacket_ReturnsFirstRing()
    {
        var keys = GenerateKeyPairs(2);
        var malformedSubkey = WriteSinglePacket(PgpPacketTag.SecretSubkey, [0x04, 0x01]);
        var bytes = Concatenate([
            keys[0].SecretKeyRing.ToArray(),
            WriteSinglePacket(PgpPacketTag.SecretKey, keys[1].MasterSecretKey.ToArray()),
            malformedSubkey
        ]);

        var success = PgpSecretKeyRingCollection.TryRead(bytes, out var collection, out var error);

        Assert.True(success);
        Assert.Null(error);
        Assert.Equal(1, collection.Count);
        Assert.Equal(keys[0].SecretKeyRing.MasterKey.ComputeFingerprint(), collection.KeyRings[0].MasterKey.ComputeFingerprint());
    }

    private static List<PgpKeyGeneratorResult> GenerateKeyPairs(int count)
    {
        List<PgpKeyGeneratorResult> keys = [];
        for (int i = 0; i < count; i++)
        {
            keys.Add(PgpKeyGenerator.Create()
                .WithUserId($"User {i} <user{i}@example.com>")
                .GenerateEd25519WithX25519Subkey());
        }

        return keys;
    }

    private static byte[] Concatenate(IEnumerable<byte[]> chunks)
    {
        using var ms = new MemoryStream();
        foreach (var chunk in chunks)
        {
            ms.Write(chunk, 0, chunk.Length);
        }

        return ms.ToArray();
    }

    private static byte[] WriteSinglePacket(PgpPacketTag tag, byte[] body)
    {
        using var ms = new MemoryStream();
        using var writer = new PgpPacketWriter(ms, leaveOpen: true);
        writer.WritePacket(tag, body);
        return ms.ToArray();
    }

    private sealed class NonSeekableReadStream(byte[] data) : Stream
    {
        private readonly MemoryStream inner = new(data, writable: false);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
