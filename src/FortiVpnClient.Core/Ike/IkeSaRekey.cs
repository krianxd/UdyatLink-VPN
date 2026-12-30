using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike;

// Renovación de la IKE SA pedida por el FortiGate (CREATE_CHILD_SA con una propuesta IKE, RFC 7296 §1.3.2 y §2.18).
// Solo decide y construye la respuesta. Exige la misma suite y el mismo grupo DH que la SA vigente.
internal static class IkeSaRekey
{
    // Keys orientada a este cliente: respondedor si la pidió el FortiGate, iniciador si fue una renovación propia (OwnIkeRekey)
    public sealed record Renewed(ulong SpiI, ulong SpiR, IkeKeyMaterial Keys);
    public sealed record Outcome(byte FirstPayload, byte[] Inner, Renewed? Sa, ushort? Refused);

    // La petición es de IKE SA si su primera propuesta es del protocolo IKE
    public static bool IsRequested(IReadOnlyList<(byte Type, byte[] Body)> request) =>
        ChildSaRekey.Body(request, PayloadType.SA) is { Length: >= 8 } sa && sa[5] == ChildSaRekey.ProtocolIke;

    public static Outcome Respond(IReadOnlyList<(byte Type, byte[] Body)> request, IkeKeyMaterial current)
    {
        try { return RespondCore(request, current); }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException)
        {
            return Refuse(ChildSaRekey.InvalidSyntax);
        }
    }

    private static Outcome RespondCore(IReadOnlyList<(byte Type, byte[] Body)> request, IkeKeyMaterial current)
    {
        var suite = current.Suite;
        byte[] sa = ChildSaRekey.Body(request, PayloadType.SA) ?? throw new InvalidDataException("SA");
        byte[] nonceI = ChildSaRekey.Body(request, PayloadType.Nonce) ?? throw new InvalidDataException("Nonce");
        if (nonceI.Length is < 16 or > 256) throw new InvalidDataException("Nonce");

        var chosen = ChildSaRekey.ParseProposals(sa).FirstOrDefault(p => Matches(p, suite));
        if (chosen is null) return Refuse(ChildSaRekey.NoProposalChosen);

        // El intercambio DH es obligatorio al renovar la IKE SA
        byte[]? ke = ChildSaRekey.Body(request, PayloadType.KE);
        if (ke is null || ke.Length < 5) throw new InvalidDataException("KE");
        if (BinaryPrimitives.ReadUInt16BigEndian(ke) != (ushort)suite.Group)
            return Refuse(ChildSaRekey.InvalidKePayload, new[] { (byte)((int)suite.Group >> 8), (byte)(int)suite.Group });

        ulong ourSpi;
        do ourSpi = IkeTransport.NewSpi(); while (ourSpi == 0);
        byte[] ourSpiBytes = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(ourSpiBytes, ourSpi);
        byte[] nonceR = IkePayloads.NewNonce();

        using var kex = new IkeKeyExchange(suite.Group);
        byte[] shared = kex.ComputeSharedSecret(ke[4..]);
        try
        {
            var keys = IkeKeyDerivation.DeriveRekeyed(current.SkD, shared, nonceI, nonceR, chosen.Spi, ourSpi, suite);
            IkeKeyDerivation.WipeAuthKeys(keys);   // una SA renovada no vuelve a autenticarse
            byte[] inner = IkePayloads.Chain(
                (PayloadType.SA, IkePayloads.BuildSaInitBody(suite, ourSpiBytes, chosen.Number)),
                (PayloadType.Nonce, nonceR),
                (PayloadType.KE, IkePayloads.BuildKeBody((ushort)suite.Group, kex.PublicKeyBytes)));
            return new Outcome(PayloadType.SA, inner, new Renewed(chosen.Spi, ourSpi, IkeKeyDerivation.ForResponder(keys)), null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    internal static bool IsExactChoice(ChildSaRekey.Proposal p, IkeSuite suite) =>
        Matches(p, suite) && p.Encr.Count == 1 && p.Prf.Count == 1 && p.Integ.Count <= 1 && p.DhGroups.Count == 1;

    private static bool Matches(ChildSaRekey.Proposal p, IkeSuite suite)
    {
        bool aead = CryptoAlgorithms.IsAead(suite.Encryption);
        return p.Protocol == ChildSaRekey.ProtocolIke && p.SpiSize == 8 && p.Spi != 0
            && p.Encr.Contains((CryptoAlgorithms.EncrId(suite.Encryption), CryptoAlgorithms.KeyBits(suite.Encryption)))
            && p.Prf.Contains(CryptoAlgorithms.PrfId(suite.Hash))
            && (aead ? p.Integ.Count == 0 || p.Integ.Contains((ushort)0) : p.Integ.Contains(CryptoAlgorithms.IntegId(suite.Hash)))
            && p.DhGroups.Contains((ushort)suite.Group)
            && p.Esn.Count == 0;
    }

    private static Outcome Refuse(ushort code, byte[]? data = null)
    {
        var o = ChildSaRekey.Refuse(code, data: data);
        return new Outcome(o.FirstPayload, o.Inner, null, code);
    }
}
