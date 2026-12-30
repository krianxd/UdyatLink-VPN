using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike;

// Renovación de la Child SA pedida por el FortiGate (CREATE_CHILD_SA con REKEY_SA, RFC 7296 §1.3.3 y §2.8), con o
// sin PFS. Solo decide y construye la respuesta: no toca la red ni la sesión.
// Nunca acepta algo más débil que el perfil: cifrado e integridad exactos, sin ESN y con el grupo PFS exigido.
internal static class ChildSaRekey
{
    public const ushort InvalidSyntax = 7, NoProposalChosen = 14, InvalidKePayload = 17, NoAdditionalSas = 35,
                        TsUnacceptable = 38, ChildSaNotFound = 44;
    internal const ushort RekeySa = 16393;
    internal const byte ProtocolIke = 1;
    private const byte ProtocolEsp = 3;

    // Keys != null: aceptada. Refused: código del Notify enviado. IsIkeSa: se pidió renovar la IKE SA (ver IkeSaRekey).
    public sealed record Outcome(byte FirstPayload, byte[] Inner, ChildSaKeys? Keys, DhGroup? Pfs, ushort? Refused, bool IsIkeSa = false);

    // knownPeerSpis: SPI del FortiGate de las Child SA vigentes. usedSpis: SPI propios ya en uso.
    public static Outcome Respond(
        IReadOnlyList<(byte Type, byte[] Body)> request, IkeKeyMaterial keys, EspSuite suite, DhGroup? requiredPfs,
        IPAddress assignedIp, IReadOnlyCollection<uint> knownPeerSpis, IReadOnlyCollection<uint> usedSpis)
    {
        try { return RespondCore(request, keys, suite, requiredPfs, assignedIp, knownPeerSpis, usedSpis); }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException)
        {
            return Refuse(InvalidSyntax);   // mensaje mal formado o valor público DH inválido
        }
    }

    private static Outcome RespondCore(
        IReadOnlyList<(byte Type, byte[] Body)> request, IkeKeyMaterial keys, EspSuite suite, DhGroup? requiredPfs,
        IPAddress assignedIp, IReadOnlyCollection<uint> knownPeerSpis, IReadOnlyCollection<uint> usedSpis)
    {
        byte[] sa = Body(request, PayloadType.SA) ?? throw new InvalidDataException("SA");
        var proposals = ParseProposals(sa);
        if (proposals.Any(p => p.Protocol == ProtocolIke))
            return Refuse(NoAdditionalSas) with { IsIkeSa = true };

        // Sin REKEY_SA sería un segundo túnel: el cliente usa una sola Child SA
        byte[]? rekey = request.Where(p => p.Type == PayloadType.Notify && p.Body.Length >= 4
            && BinaryPrimitives.ReadUInt16BigEndian(p.Body.AsSpan(2)) == RekeySa).Select(p => p.Body).FirstOrDefault();
        if (rekey is null)
            return Refuse(NoAdditionalSas);
        if (rekey.Length != 8 || rekey[0] != ProtocolEsp || rekey[1] != 4)
            throw new InvalidDataException("REKEY_SA");
        uint oldSpi = BinaryPrimitives.ReadUInt32BigEndian(rekey.AsSpan(4));
        if (!knownPeerSpis.Contains(oldSpi))
            return Refuse(ChildSaNotFound, spi: rekey[4..8]);

        byte[] nonceI = Body(request, PayloadType.Nonce) ?? throw new InvalidDataException("Nonce");
        if (nonceI.Length is < 16 or > 256) throw new InvalidDataException("Nonce");

        byte[]? ke = Body(request, PayloadType.KE);
        if (ke is not null && ke.Length < 5) throw new InvalidDataException("KE");
        int? keGroup = ke is null ? null : BinaryPrimitives.ReadUInt16BigEndian(ke);

        Proposal? chosen = null;
        DhGroup? pfs = null, wanted = null;
        foreach (var p in proposals)
        {
            if (!MatchesSuite(p, suite) || knownPeerSpis.Contains((uint)p.Spi)) continue;
            var groups = p.DhGroups.Where(g => g != 0).Select(g => (DhGroup)g).Where(Enum.IsDefined).ToList();
            if (requiredPfs is { } r) groups = groups.Where(g => g == r).ToList();
            bool withoutPfs = requiredPfs is null && p.DhGroups.All(g => g == 0);   // la propuesta no pide PFS

            if (withoutPfs) { chosen = p; break; }
            if (groups.Count == 0) continue;
            if (keGroup is { } k && groups.Contains((DhGroup)k)) { chosen = p; pfs = (DhGroup)k; break; }
            wanted ??= groups[0];   // propuesta válida, pero con el KE de otro grupo
        }
        if (chosen is null)
            return wanted is { } w ? Refuse(InvalidKePayload, data: new[] { (byte)((int)w >> 8), (byte)(int)w }) : Refuse(NoProposalChosen);

        // Selectores: TSi = redes del FortiGate, TSr = nuestro lado (debe contener la IP interna asignada)
        var tsi = Ipv4Selectors(Body(request, PayloadType.TSi) ?? throw new InvalidDataException("TSi"));
        var tsr = Ipv4Selectors(Body(request, PayloadType.TSr) ?? throw new InvalidDataException("TSr"));
        if (tsi.Count == 0 || !tsr.Any(s => Covers(s, assignedIp)))
            return Refuse(TsUnacceptable);

        uint ourSpi = NewSpi(usedSpis);
        byte[] ourSpiBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(ourSpiBytes, ourSpi);
        byte[] nonceR = IkePayloads.NewNonce();

        var reply = new List<(byte Type, byte[] Body)>
        {
            (PayloadType.SA, IkePayloads.BuildChildSaChoice(chosen.Number, ourSpiBytes, suite, pfs, chosen.HasEsn)),
            (PayloadType.Nonce, nonceR),
        };
        byte[]? shared = null;
        try
        {
            if (pfs is { } group)
            {
                using var kex = new IkeKeyExchange(group);
                shared = kex.ComputeSharedSecret(ke![4..]);
                reply.Add((PayloadType.KE, IkePayloads.BuildKeBody((ushort)group, kex.PublicKeyBytes)));
            }
            reply.Add((PayloadType.TSi, SelectorsBody(tsi)));
            reply.Add((PayloadType.TSr, SelectorsBody(tsr)));
            var child = IkeChildSa.DeriveRekeyed(keys, shared, nonceI, nonceR, (uint)chosen.Spi, ourSpi, suite, weInitiate: false);
            return new Outcome(PayloadType.SA, IkePayloads.Chain(reply.ToArray()), child, pfs, null);
        }
        finally
        {
            if (shared is not null) CryptographicOperations.ZeroMemory(shared);
        }
    }

    internal static uint NewSpi(IReadOnlyCollection<uint> used)
    {
        uint spi;
        do spi = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4));
        while (spi < 256 || used.Contains(spi));   // 0 a 255: reservados (RFC 4303)
        return spi;
    }

    internal static Outcome Refuse(ushort code, byte[]? spi = null, byte[]? data = null)
    {
        spi ??= Array.Empty<byte>();
        data ??= Array.Empty<byte>();
        var body = new byte[4 + spi.Length + data.Length];
        if (spi.Length > 0) { body[0] = ProtocolEsp; body[1] = (byte)spi.Length; }
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(2), code);
        spi.CopyTo(body, 4);
        data.CopyTo(body, 4 + spi.Length);
        return new Outcome(PayloadType.Notify, IkePayloads.Chain((PayloadType.Notify, body)), null, null, code);
    }

    internal static byte[]? Body(IReadOnlyList<(byte Type, byte[] Body)> list, byte type)
    {
        foreach (var p in list) if (p.Type == type) return p.Body;
        return null;
    }

    // ---------------------------------------------------------------- propuestas

    // Spi: 4 octetos en ESP, 8 en IKE; 0 si falta o tiene otro tamaño
    internal sealed record Proposal(byte Number, byte Protocol, int SpiSize, ulong Spi,
        IReadOnlyList<(ushort Id, int? KeyBits)> Encr, IReadOnlyList<ushort> Prf, IReadOnlyList<ushort> Integ, IReadOnlyList<ushort> DhGroups, IReadOnlyList<ushort> Esn)
    {
        public bool HasEsn => Esn.Count > 0;
    }

    private static bool MatchesSuite(Proposal p, EspSuite suite)
    {
        bool aead = CryptoAlgorithms.IsAead(suite.Encryption);
        return p.Protocol == ProtocolEsp && p.SpiSize == 4 && p.Spi != 0
            && p.Encr.Contains((CryptoAlgorithms.EncrId(suite.Encryption), CryptoAlgorithms.KeyBits(suite.Encryption)))
            && (aead ? p.Integ.Count == 0 || p.Integ.Contains((ushort)0) : p.Integ.Contains(CryptoAlgorithms.IntegId(suite.Integrity)))
            && (p.Esn.Count == 0 || p.Esn.Contains((ushort)0));   // sin números de secuencia extendidos
    }

    // Respuesta a una renovación nuestra: un solo transform de cada tipo, idéntico a lo pedido
    internal static bool IsExactChoice(Proposal p, EspSuite suite, DhGroup? pfs) =>
        MatchesSuite(p, suite) && p.Encr.Count == 1 && p.Integ.Count <= 1 && p.Esn.Count <= 1
        && (pfs is { } g ? p.DhGroups.Count == 1 && p.DhGroups[0] == (ushort)g : p.DhGroups.All(d => d == 0));

    internal static List<Proposal> ParseProposals(byte[] sa)
    {
        var result = new List<Proposal>();
        int off = 0;
        while (off < sa.Length)
        {
            if (off + 8 > sa.Length) throw new InvalidDataException("proposal");
            int len = BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(off + 2)), end = off + len;
            byte spiSize = sa[off + 6];
            if (len < 8 + spiSize || end > sa.Length) throw new InvalidDataException("proposal");
            ulong spi = spiSize switch
            {
                4 => BinaryPrimitives.ReadUInt32BigEndian(sa.AsSpan(off + 8)),
                8 => BinaryPrimitives.ReadUInt64BigEndian(sa.AsSpan(off + 8)),
                _ => 0,
            };
            bool ike = sa[off + 5] == ProtocolIke;

            var encr = new List<(ushort, int?)>();
            List<ushort> prf = new(), integ = new(), dh = new(), esn = new();
            bool unknown = false;
            int t = off + 8 + spiSize;
            for (int i = 0; i < sa[off + 7]; i++)
            {
                if (t + 8 > end) throw new InvalidDataException("transform");
                int tl = BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 2));
                if (tl < 8 || t + tl > end) throw new InvalidDataException("transform");
                ushort id = BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 6));
                int? bits = tl >= 12 && BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 8)) == 0x800E
                    ? BinaryPrimitives.ReadUInt16BigEndian(sa.AsSpan(t + 10)) : null;
                switch (sa[t + 4])
                {
                    case 1: encr.Add((id, bits)); break;
                    case 2 when ike: prf.Add(id); break;
                    case 3: integ.Add(id); break;
                    case 4: dh.Add(id); break;
                    case 5: esn.Add(id); break;
                    default: unknown = true; break;
                }
                t += tl;
            }
            // Tipo de transform desconocido: la propuesta entera se descarta (RFC 7296 §3.3.6)
            if (!unknown)
                result.Add(new Proposal(sa[off + 4], sa[off + 5], spiSize, spi, encr, prf, integ, dh, esn));
            off = end;
        }
        return result;
    }

    // ---------------------------------------------------------------- selectores de tráfico

    // Selectores IPv4 (bytes tal como llegaron); los IPv6 no se transportan y se omiten de la respuesta
    private static List<byte[]> Ipv4Selectors(byte[] ts)
    {
        var list = new List<byte[]>();
        if (ts.Length < 4) throw new InvalidDataException("TS");
        int off = 4;
        for (int i = 0; i < ts[0]; i++)
        {
            if (off + 8 > ts.Length) throw new InvalidDataException("TS");
            int len = BinaryPrimitives.ReadUInt16BigEndian(ts.AsSpan(off + 2));
            if (len < 8 || off + len > ts.Length) throw new InvalidDataException("TS");
            if (ts[off] == 7 && len == 16) list.Add(ts[off..(off + len)]);
            off += len;
        }
        return list;
    }

    private static bool Covers(byte[] selector, IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        uint v = BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        return v >= BinaryPrimitives.ReadUInt32BigEndian(selector.AsSpan(8)) && v <= BinaryPrimitives.ReadUInt32BigEndian(selector.AsSpan(12));
    }

    // Cada selector IPv4 pedido queda dentro de alguno de los concedidos (mismo protocolo y puertos, o todos)
    internal static bool CoversAll(byte[] granted, byte[] wanted)
    {
        static uint At(byte[] s, int o) => BinaryPrimitives.ReadUInt32BigEndian(s.AsSpan(o));
        var g = Ipv4Selectors(granted);
        var w = Ipv4Selectors(wanted);
        return w.Count > 0 && w.All(x => g.Any(y => At(y, 8) <= At(x, 8) && At(y, 12) >= At(x, 12)
            && (y[1] == 0 || y[1] == x[1]) && (At(y, 4) == 0x0000FFFF || At(y, 4) == At(x, 4))));
    }

    private static byte[] SelectorsBody(List<byte[]> selectors)
    {
        var body = new byte[4 + selectors.Sum(s => s.Length)];
        body[0] = (byte)selectors.Count;
        int off = 4;
        foreach (var s in selectors) { s.CopyTo(body, off); off += s.Length; }
        return body;
    }
}
