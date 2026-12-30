using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike;

// Renovaciones pedidas por el cliente (CREATE_CHILD_SA, RFC 7296 §1.3.2, §1.3.3, §2.17 y §2.18). Solo construyen la petición y
// comprueban la respuesta: el FortiGate debe elegir exactamente lo pedido.
// Complete lanza IkeNotifyException si el FortiGate rechaza, o InvalidDataException / CryptographicException si la
// respuesta no es válida.
internal abstract class OwnRekey : IDisposable
{
    protected readonly byte[] NonceI = IkePayloads.NewNonce();
    protected IkeKeyExchange? Kex;

    public byte FirstPayload { get; protected init; }
    public byte[] Inner { get; protected init; } = Array.Empty<byte>();

    public void Dispose() => Kex?.Dispose();

    protected static void ThrowIfRefused(IReadOnlyList<(byte Type, byte[] Body)> reply)
    {
        foreach (var n in reply.Where(p => p.Type == PayloadType.Notify && p.Body.Length >= 4))
        {
            ushort code = BinaryPrimitives.ReadUInt16BigEndian(n.Body.AsSpan(2));
            if (code < 16384) throw new IkeNotifyException(code);   // desde 16384 son avisos de estado
        }
    }

    protected static ChildSaRekey.Proposal SingleProposal(IReadOnlyList<(byte Type, byte[] Body)> reply)
    {
        var list = ChildSaRekey.ParseProposals(Need(reply, PayloadType.SA, 8));
        return list.Count == 1 ? list[0] : throw new InvalidDataException("SA");
    }

    protected static byte[] Need(IReadOnlyList<(byte Type, byte[] Body)> reply, byte type, int min, int max = int.MaxValue) =>
        ChildSaRekey.Body(reply, type) is { } b && b.Length >= min && b.Length <= max ? b : throw new InvalidDataException($"payload {type}");

    protected byte[] SharedSecret(IReadOnlyList<(byte Type, byte[] Body)> reply)
    {
        byte[] ke = Need(reply, PayloadType.KE, 5);
        if (BinaryPrimitives.ReadUInt16BigEndian(ke) != (ushort)Kex!.Group) throw new InvalidDataException("KE");
        return Kex.ComputeSharedSecret(ke[4..]);
    }
}

// Fase 2: reemplaza la Child SA cuyo SPI de entrada es oldSpi, con o sin PFS
internal sealed class OwnChildRekey : OwnRekey
{
    private readonly EspSuite _suite;
    private readonly byte[] _tsi, _tsr;

    public uint OldSpi { get; }
    public uint NewSpi { get; }
    public DhGroup? Pfs => Kex?.Group;

    // tsi / tsr: selectores concedidos por el FortiGate al conectar
    public OwnChildRekey(EspSuite suite, DhGroup? pfs, uint oldSpi, IReadOnlyCollection<uint> usedSpis, byte[] tsi, byte[] tsr)
    {
        (_suite, _tsi, _tsr, OldSpi) = (suite, tsi, tsr, oldSpi);
        NewSpi = ChildSaRekey.NewSpi(usedSpis);
        byte[] rekey = new byte[8], spi = new byte[4];
        rekey[0] = 3; rekey[1] = 4;   // ESP, SPI de 4 octetos
        BinaryPrimitives.WriteUInt16BigEndian(rekey.AsSpan(2), ChildSaRekey.RekeySa);
        BinaryPrimitives.WriteUInt32BigEndian(rekey.AsSpan(4), oldSpi);
        BinaryPrimitives.WriteUInt32BigEndian(spi, NewSpi);

        var list = new List<(byte Type, byte[] Body)>
        {
            (PayloadType.Notify, rekey),
            (PayloadType.SA, IkePayloads.BuildChildSaChoice(1, spi, suite, pfs, includeEsn: true)),
            (PayloadType.Nonce, NonceI),
        };
        if (pfs is { } g)
        {
            Kex = new IkeKeyExchange(g);
            list.Add((PayloadType.KE, IkePayloads.BuildKeBody((ushort)g, Kex.PublicKeyBytes)));
        }
        list.Add((PayloadType.TSi, tsi));
        list.Add((PayloadType.TSr, tsr));
        FirstPayload = PayloadType.Notify;
        Inner = IkePayloads.Chain(list.ToArray());
    }

    public ChildSaKeys Complete(IReadOnlyList<(byte Type, byte[] Body)> reply, IkeKeyMaterial keys, IReadOnlyCollection<uint> knownPeerSpis)
    {
        ThrowIfRefused(reply);
        var p = SingleProposal(reply);
        if (!ChildSaRekey.IsExactChoice(p, _suite, Pfs) || knownPeerSpis.Contains((uint)p.Spi)) throw new InvalidDataException("SA");
        byte[] nonceR = Need(reply, PayloadType.Nonce, 16, 256);
        // Un selector más estrecho dejaría redes sin servicio con el túnel aparentemente activo
        if (!ChildSaRekey.CoversAll(Need(reply, PayloadType.TSi, 4), _tsi) || !ChildSaRekey.CoversAll(Need(reply, PayloadType.TSr, 4), _tsr))
            throw new InvalidDataException("TS");

        byte[]? shared = Kex is null ? null : SharedSecret(reply);
        try { return IkeChildSa.DeriveRekeyed(keys, shared, NonceI, nonceR, (uint)p.Spi, NewSpi, _suite, weInitiate: true); }
        finally { if (shared is not null) CryptographicOperations.ZeroMemory(shared); }
    }
}

// Fase 1: misma suite y mismo grupo DH que la SA vigente. El intercambio DH siempre es nuevo.
internal sealed class OwnIkeRekey : OwnRekey
{
    private readonly IkeSuite _suite;
    private readonly ulong _spi;

    public OwnIkeRekey(IkeSuite suite)
    {
        _suite = suite;
        do _spi = IkeTransport.NewSpi(); while (_spi == 0);
        byte[] spi = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(spi, _spi);
        Kex = new IkeKeyExchange(suite.Group);
        FirstPayload = PayloadType.SA;
        Inner = IkePayloads.Chain(
            (PayloadType.SA, IkePayloads.BuildSaInitBody(suite, spi)),
            (PayloadType.Nonce, NonceI),
            (PayloadType.KE, IkePayloads.BuildKeBody((ushort)suite.Group, Kex.PublicKeyBytes)));
    }

    public IkeSaRekey.Renewed Complete(IReadOnlyList<(byte Type, byte[] Body)> reply, IkeKeyMaterial current)
    {
        ThrowIfRefused(reply);
        var p = SingleProposal(reply);
        if (!IkeSaRekey.IsExactChoice(p, _suite)) throw new InvalidDataException("SA");
        byte[] nonceR = Need(reply, PayloadType.Nonce, 16, 256);
        byte[] shared = SharedSecret(reply);
        try
        {
            var keys = IkeKeyDerivation.DeriveRekeyed(current.SkD, shared, NonceI, nonceR, _spi, p.Spi, _suite);
            IkeKeyDerivation.WipeAuthKeys(keys);
            return new IkeSaRekey.Renewed(_spi, p.Spi, keys);
        }
        finally { CryptographicOperations.ZeroMemory(shared); }
    }
}