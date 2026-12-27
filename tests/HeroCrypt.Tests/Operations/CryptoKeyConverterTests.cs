using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using HeroCrypt.Operations;
using HeroCrypt.Primitives.Common;
using HeroCrypt.Primitives.Ed25519;
using HeroCrypt.Tests.Infrastructure;

namespace HeroCrypt.Tests.Operations;

/// <summary>
/// Tests for <see cref="CryptoKeyConverter"/> ECDSA SPKI &lt;-&gt; (X, Y) coordinate helpers
/// and Ed25519 key derivation/export wrappers.
/// </summary>
[Trait("Category", TestCategories.UNIT)]
[Trait("Category", TestCategories.SECURITY)]
public class CryptoKeyConverterTests
{
    private static readonly byte[] SamplePayload = Encoding.UTF8.GetBytes("HeroSD-JWT key converter round-trip payload");

    [Theory]
    [InlineData(256, 32)]
    [InlineData(384, 48)]
    [InlineData(521, 66)]
    public void Ecdsa_SpkiAndCoordinates_RoundTripMatchesBclAndVerifiesSignature(int curveSizeBits, int expectedCoordLen)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(curveSizeBits));
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        var bclParams = ecdsa.ExportParameters(includePrivateParameters: false);

        var (x, y) = CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(spki, curveSizeBits);
        Assert.Equal(expectedCoordLen, x.Length);
        Assert.Equal(expectedCoordLen, y.Length);
        Assert.Equal(bclParams.Q.X, x);
        Assert.Equal(bclParams.Q.Y, y);

        var reencodedSpki = CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(x, y, curveSizeBits);
        Assert.Equal(spki, reencodedSpki);

        // BCL imports canonical re-encoded SPKI with exact length
        using var imported = ECDsa.Create();
        imported.ImportSubjectPublicKeyInfo(reencodedSpki, out var bytesRead);
        Assert.Equal(reencodedSpki.Length, bytesRead);

        // HeroCrypt verifies signature using re-encoded SPKI
        var sig = CryptoSignatures.SignEcdsa(pkcs8, SamplePayload, curveSizeBits);
        Assert.True(CryptoSignatures.VerifyEcdsa(reencodedSpki, SamplePayload, sig, curveSizeBits));
    }

    [Theory]
    [InlineData(256, 384)]
    [InlineData(384, 256)]
    [InlineData(521, 256)]
    [InlineData(256, 521)]
    public void ExtractEcdsaPublicKeyCoordinates_CurveMismatch_ThrowsKeyFormatException(int actualCurve, int expectedCurve)
    {
        using var ecdsa = ECDsa.Create(EccCurveSelector.GetECCurve(actualCurve));
        var spki = ecdsa.ExportSubjectPublicKeyInfo();

        var ex = Assert.Throws<KeyFormatException>(() =>
            CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(spki, expectedCurve));
        Assert.Equal(KeyValidationFailureReason.CurveMismatch, ex.FailureReason);
        Assert.IsAssignableFrom<CryptographicException>(ex);
    }

    [Theory]
    [InlineData(0x02, 33)]
    [InlineData(0x03, 33)]
    [InlineData(0x06, 65)]
    [InlineData(0x07, 65)]
    public void ExtractEcdsaPublicKeyCoordinates_CompressedOrHybridPoint_ThrowsNonCanonicalPoint(byte prefixByte, int pointLen)
    {
        var point = new byte[pointLen];
        point[0] = prefixByte;
        point[1] = 0x01;

        var spki = BuildRawEcSpki(Asn1KeyCodec.NistP256Oid, point);
        var ex = Assert.Throws<KeyFormatException>(() =>
            CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(spki, 256));
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint, ex.FailureReason);
    }

    [Fact]
    public void ExtractEcdsaPublicKeyCoordinates_StrictRejections()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = ecdsa.ExportSubjectPublicKeyInfo();

        // Trailing bytes
        byte[] trailing = [.. spki, 0x00];
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(trailing, 256)).FailureReason);

        // Empty SPKI
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates([], 256)).FailureReason);

        // Wrong coordinate length (uncompressed marker 0x04 with 63 bytes instead of 65)
        var shortPoint = new byte[63];
        shortPoint[0] = 0x04;
        var shortSpki = BuildRawEcSpki(Asn1KeyCodec.NistP256Oid, shortPoint);
        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(shortSpki, 256)).FailureReason);

        // Explicit curve parameters
        var explicitWriter = new AsnWriter(AsnEncodingRules.DER);
        using (explicitWriter.PushSequence())
        {
            using (explicitWriter.PushSequence())
            {
                explicitWriter.WriteObjectIdentifier(Asn1KeyCodec.EcPublicKeyOid);
                using (explicitWriter.PushSequence())
                {
                    explicitWriter.WriteInteger(1);
                }
            }

            var fakePoint = new byte[65];
            fakePoint[0] = 0x04;
            explicitWriter.WriteBitString(fakePoint, unusedBitCount: 0);
        }

        Assert.Equal(KeyValidationFailureReason.MalformedEncoding,
            Assert.Throws<KeyFormatException>(() =>
                CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(explicitWriter.Encode(), 256)).FailureReason);

        // Unsupported curve size
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(spki, 192));
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.ExtractEcdsaPublicKeyCoordinates(spki, 512));
    }

    [Fact]
    public void EncodeEcdsaSubjectPublicKeyInfo_InvalidLengthsOrCurve_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(new byte[31], new byte[32], 256));
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(new byte[32], new byte[33], 256));
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(new byte[47], new byte[48], 384));
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(new byte[65], new byte[66], 521));
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo([], [], 256));
        Assert.Throws<ArgumentException>(() => CryptoKeyConverter.EncodeEcdsaSubjectPublicKeyInfo(new byte[32], new byte[32], 192));
    }

    [Fact]
    public void Ed25519_Helpers_DeriveAndExportAllFormats_RoundTripAndRejectInvalid()
    {
        // RFC 8032 §7.1 Test 1 vector
        var seed = TestHelpers.HexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var expectedPub = TestHelpers.HexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

        var derivedFromSeed = CryptoKeyConverter.DeriveEd25519PublicKey(seed);
        Assert.Equal(expectedPub, derivedFromSeed);

        var pkcs8 = CryptoKeyConverter.ExportEd25519Pkcs8PrivateKey(seed);
        Assert.Equal(Ed25519Core.PKCS8_PRIVATE_KEY_SIZE, pkcs8.Length);
        Assert.Equal(expectedPub, CryptoKeyConverter.DeriveEd25519PublicKey(pkcs8));

        var expanded = CryptoKeyConverter.ExportEd25519ExpandedPrivateKey(pkcs8);
        Assert.Equal(Ed25519Core.EXPANDED_PRIVATE_KEY_SIZE, expanded.Length);
        Assert.Equal(seed, expanded[..32]);
        Assert.Equal(expectedPub, expanded[32..]);

        // Tampered suffix on 64-byte expanded key is ignored; export re-derives cleanly
        var tamperedExpanded = (byte[])expanded.Clone();
        tamperedExpanded[63] ^= 0xFF;
        Assert.Equal(expectedPub, CryptoKeyConverter.DeriveEd25519PublicKey(tamperedExpanded));
        Assert.Equal(expanded, CryptoKeyConverter.ExportEd25519ExpandedPrivateKey(tamperedExpanded));
        Assert.Equal(pkcs8, CryptoKeyConverter.ExportEd25519Pkcs8PrivateKey(tamperedExpanded));

        // SPKI export from raw 32B and 44B SPKI
        var spki = CryptoKeyConverter.ExportEd25519SubjectPublicKeyInfo(expectedPub);
        Assert.Equal(Ed25519Core.SPKI_PUBLIC_KEY_SIZE, spki.Length);
        Assert.Equal(spki, CryptoKeyConverter.ExportEd25519SubjectPublicKeyInfo(spki));

        // Sign with PKCS#8 and verify with exported SPKI
        var sig = CryptoSignatures.SignEd25519(pkcs8, SamplePayload);
        Assert.True(CryptoSignatures.VerifyEd25519(spki, SamplePayload, sig));

        // Non-canonical Ed25519 point rejected on SPKI export
        var nonCanonicalY = new byte[32];
        Array.Fill(nonCanonicalY, (byte)0xFF);
        nonCanonicalY[0] = 0xED;
        nonCanonicalY[31] = 0x7F;
        Assert.Equal(KeyValidationFailureReason.NonCanonicalPoint,
            Assert.Throws<KeyFormatException>(() =>
                CryptoKeyConverter.ExportEd25519SubjectPublicKeyInfo(nonCanonicalY)).FailureReason);

        // Trailing byte rejected on PKCS#8 and SPKI export
        byte[] pkcs8Trailing = [.. pkcs8, 0x00];
        byte[] spkiTrailing = [.. spki, 0x00];
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                CryptoKeyConverter.ExportEd25519Pkcs8PrivateKey(pkcs8Trailing)).FailureReason);
        Assert.Equal(KeyValidationFailureReason.TrailingBytes,
            Assert.Throws<KeyFormatException>(() =>
                CryptoKeyConverter.ExportEd25519SubjectPublicKeyInfo(spkiTrailing)).FailureReason);
    }

    private static byte[] BuildRawEcSpki(string curveOid, byte[] pointBytes)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(Asn1KeyCodec.EcPublicKeyOid);
                writer.WriteObjectIdentifier(curveOid);
            }

            writer.WriteBitString(pointBytes, unusedBitCount: 0);
        }

        return writer.Encode();
    }
}
