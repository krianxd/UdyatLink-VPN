using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Ike.V1;

// Fase 2 de IKEv1 (Quick Mode, RFC 2409 §5.5), con o sin PFS. Mismas suites ESP que en IKEv2.
internal static class QuickModeSa
{
    private const ushort LifeType = 1, LifeDuration = 2, Group = 3, Encapsulation = 4, Authentication = 5, KeyLength = 6;
    private const ushort UdpTunnel = 3;   // RFC 3947: túnel ESP encapsulado en UDP

    private static ushort AuthId(IntegrityAlgorithm h) => h switch
    {
        IntegrityAlgorithm.Sha1 => 2, IntegrityAlgorithm.Sha256 => 5, IntegrityAlgorithm.Sha384 => 6, IntegrityAlgorithm.Sha512 => 7,
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };

    public static byte[] Build(EspSuite suite, DhGroup? pfs, uint spi, int seconds)
    {
        var a = new List<byte[]>
        {
            Isakmp.Tv(LifeType, 1), Isakmp.Tlv(LifeDuration, Isakmp.U32((uint)seconds)), Isakmp.Tv(Encapsulation, UdpTunnel),
            Isakmp.Tv(KeyLength, (ushort)CryptoAlgorithms.KeyBits(suite.Encryption)),
        };
        if (!CryptoAlgorithms.IsAead(suite.Encryption)) a.Add(Isakmp.Tv(Authentication, AuthId(suite.Integrity)));
        if (pfs is { } g) a.Add(Isakmp.Tv(Group, (ushort)g));
        return Isakmp.BuildSa(1, Isakmp.ProtocolEsp, Isakmp.U32(spi),
            Isakmp.BuildTransform(1, (byte)CryptoAlgorithms.EncrId(suite.Encryption), Isakmp.Concat(a.ToArray())));
    }

    // Exactamente la suite del perfil: nada más débil ni distinto. group: grupo PFS de la transformación (null = sin PFS)
    public static bool Matches(Isakmp.Transform t, EspSuite suite, out DhGroup? group)
    {
        group = null;
        if (t.Attributes.Any(a => a.Type == Group))
        {
            if (Isakmp.Number(t.Attributes, Group) is not { } g || !Enum.IsDefined((DhGroup)g)) return false;
            group = (DhGroup)g;
        }
        bool aead = CryptoAlgorithms.IsAead(suite.Encryption);
        return t.Id == CryptoAlgorithms.EncrId(suite.Encryption)
            && Isakmp.Number(t.Attributes, KeyLength) == CryptoAlgorithms.KeyBits(suite.Encryption)
            && Isakmp.Number(t.Attributes, Encapsulation) == UdpTunnel
            && (aead ? t.Attributes.All(a => a.Type != Authentication) : Isakmp.Number(t.Attributes, Authentication) == AuthId(suite.Integrity));
    }

    public static int? Seconds(Isakmp.Transform t) =>
        Isakmp.Number(t.Attributes, LifeType) == 1 && Isakmp.Number(t.Attributes, LifeDuration) is { } s and > 0 and <= int.MaxValue ? (int)s : null;

    // KEYMAT de cada sentido: depende del SPI de quien recibe, no de quién inició
    public static ChildSaKeys Derive(IsakmpSa sa, EspSuite suite, byte[]? shared, byte[] nonceI, byte[] nonceR, uint peerSpi, uint ourSpi)
    {
        int enc = CryptoAlgorithms.EncrKeyMaterialLength(suite.Encryption);
        int integ = CryptoAlgorithms.IsAead(suite.Encryption) ? 0 : CryptoAlgorithms.HashLength(suite.Integrity);
        (byte[] Enc, byte[] Integ) Direction(uint spi)
        {
            byte[] seed = Isakmp.Concat(shared ?? Array.Empty<byte>(), new[] { Isakmp.ProtocolEsp }, Isakmp.U32(spi), nonceI, nonceR);
            byte[] k = Array.Empty<byte>(), all = new byte[enc + integ];
            for (int o = 0; o < all.Length; o += k.Length)
            {
                byte[] input = Isakmp.Concat(k, seed);
                k = CryptoAlgorithms.Hmac(sa.Suite.Hash, sa.SkeyidD, input);
                CryptographicOperations.ZeroMemory(input);
                k.AsSpan(0, Math.Min(k.Length, all.Length - o)).CopyTo(all.AsSpan(o));
            }
            var r = (all[..enc], all[enc..]);
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(k);
            CryptographicOperations.ZeroMemory(all);
            return r;
        }
        var (outEnc, outInteg) = Direction(peerSpi);
        var (inEnc, inInteg) = Direction(ourSpi);
        return new ChildSaKeys(outEnc, outInteg, inEnc, inInteg, peerSpi, ourSpi) { Suite = suite };
    }

    public static uint NewSpi(IReadOnlyCollection<uint> taken)
    {
        uint spi;
        do spi = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4)); while (spi < 256 || taken.Contains(spi));
        return spi;
    }

    public static uint Spi(byte[] b) => b.Length == 4 && BinaryPrimitives.ReadUInt32BigEndian(b) is var s and >= 256 ? s : throw Isakmp.Malformed();

    public static byte[] Nonce(Opened o) => o.Need(Isakmp.PayloadNonce) is { Length: >= 8 and <= 256 } n ? n : throw Isakmp.Malformed();

    // g^xy de la Fase 2, o null sin PFS. El KE debe estar si y solo si hay grupo.
    public static byte[]? Shared(IkeKeyExchange? kex, Opened o)
    {
        byte[]? ke = o.Find(Isakmp.PayloadKe);
        if (kex is null != ke is null) throw Isakmp.Malformed();
        return kex?.ComputeSharedSecret(ke!);
    }
}

// Pedida por el cliente: al conectar y al renovar
internal sealed class OwnQuickMode : IDisposable
{
    private readonly IsakmpSa _sa;
    private readonly EspSuite _suite;
    private readonly IkeKeyExchange? _kex;
    private readonly byte[] _nonce = IkePayloads.NewNonce(), _idOurs, _idRemote, _iv;
    private readonly int _seconds;

    public uint MsgId { get; } = IsakmpSa.NewMessageId();
    public uint OurSpi { get; }
    public DhGroup? Pfs { get; }
    public byte[] Message { get; }

    public OwnQuickMode(IsakmpSa sa, EspSuite suite, DhGroup? pfs, IPAddress ourIp, Ipv4Subnet remote, int seconds, IReadOnlyCollection<uint> taken)
    {
        (_sa, _suite, Pfs, _seconds) = (sa, suite, pfs, seconds);
        OurSpi = QuickModeSa.NewSpi(taken);
        _kex = pfs is { } g ? new IkeKeyExchange(g) : null;
        _idOurs = Isakmp.IdAddress(ourIp);
        uint start = BinaryPrimitives.ReadUInt32BigEndian(remote.Start.GetAddressBytes()), end = BinaryPrimitives.ReadUInt32BigEndian(remote.End.GetAddressBytes());
        _idRemote = Isakmp.IdSubnet(start, ~(end - start));
        var items = new List<(byte, byte[])> { (Isakmp.PayloadSa, QuickModeSa.Build(suite, pfs, OurSpi, seconds)), (Isakmp.PayloadNonce, _nonce) };
        if (_kex is not null) items.Add((Isakmp.PayloadKe, _kex.PublicKeyBytes));
        items.Add((Isakmp.PayloadId, _idOurs));
        items.Add((Isakmp.PayloadId, _idRemote));
        (Message, _iv) = sa.SealHashed(Isakmp.QuickMode, MsgId, sa.FirstIv(MsgId), Isakmp.U32(MsgId), items.ToArray());
    }

    // Respuesta del FortiGate -> claves, tercer mensaje y duración que él aplica (nunca mayor que la nuestra).
    // IkeNotifyException: rechazo autenticado. Otra excepción: mensaje ajeno, dañado o inaceptable.
    public (ChildSaKeys Keys, byte[] Confirmation, int Seconds) Complete(byte[] m)
    {
        var o = _sa.OpenHashed(m, _iv, Isakmp.Concat(Isakmp.U32(MsgId), _nonce));
        int seconds = _seconds;
        foreach (var (_, body) in o.Payloads.Where(p => p.Type == Isakmp.PayloadNotify))
        {
            var n = Isakmp.ParseNotify(body);
            if (n.Type < Isakmp.FirstStatus) throw Isakmp.Error(n.Type);
            if (n.Type == Isakmp.ResponderLifetime && Isakmp.LifetimeSeconds(n.Data) is { } s) seconds = Math.Min(seconds, s);
        }
        var (proposal, transform) = Isakmp.Chosen(o.Need(Isakmp.PayloadSa));
        if (proposal.Protocol != Isakmp.ProtocolEsp || !QuickModeSa.Matches(transform, _suite, out var group) || group != Pfs) throw Isakmp.Malformed();
        if (QuickModeSa.Seconds(transform) is { } life) seconds = Math.Min(seconds, life);
        var ids = o.Payloads.Where(p => p.Type == Isakmp.PayloadId).Select(p => Isakmp.IdRange(p.Body)).ToList();
        if (ids.Count != 2 || ids[0] is null || ids[0] != Isakmp.IdRange(_idOurs) || ids[1] != Isakmp.IdRange(_idRemote)) throw Isakmp.Malformed();

        byte[] nonceR = QuickModeSa.Nonce(o);
        byte[]? shared = QuickModeSa.Shared(_kex, o);
        var keys = QuickModeSa.Derive(_sa, _suite, shared, _nonce, nonceR, QuickModeSa.Spi(proposal.Spi), OurSpi);
        if (shared is not null) CryptographicOperations.ZeroMemory(shared);
        byte[] confirmation = _sa.SealHashed(Isakmp.QuickMode, MsgId, o.NextIv,
            Isakmp.Concat(new byte[] { 0 }, Isakmp.U32(MsgId), _nonce, nonceR)).Message;
        return (keys, confirmation, seconds);
    }

    public void Dispose() => _kex?.Dispose();
}

// Pedida por el FortiGate: renovación de las claves del túnel. Las claves se usan solo tras su confirmación.
internal sealed class PeerQuickMode
{
    private readonly IsakmpSa _sa;
    private readonly byte[] _iv, _hashPrefix;

    public uint MsgId { get; }
    public ChildSaKeys Keys { get; }
    public DhGroup? Pfs { get; }
    public int? Seconds { get; }
    public byte[] Message { get; }

    // refused: código que se envía al FortiGate. required: PFS exigido por el perfil (null = lo que él proponga)
    public static PeerQuickMode? Respond(IsakmpSa sa, byte[] m, EspSuite suite, DhGroup? required, IPAddress ourIp, Ipv4Subnet remote,
        IReadOnlyCollection<uint> taken, out ushort refused)
    {
        uint id = Isakmp.MessageId(m);
        var o = sa.OpenHashed(m, sa.FirstIv(id), Isakmp.U32(id));
        refused = Isakmp.InvalidId;
        var ids = o.Payloads.Where(p => p.Type == Isakmp.PayloadId).Select(p => p.Body).ToList();
        if (ids.Count != 2 || Isakmp.IdRange(ids[0]) is not { } theirs || Isakmp.IdRange(ids[1]) is not { } ours) return null;
        uint ip = U(ourIp);
        if (theirs != (U(remote.Start), U(remote.End)) || ip < ours.Start || ip > ours.End) return null;

        refused = Isakmp.NoProposalChosen;
        bool hasKe = o.Find(Isakmp.PayloadKe) is not null;
        foreach (var p in Isakmp.ParseSa(o.Need(Isakmp.PayloadSa)).Where(p => p.Protocol == Isakmp.ProtocolEsp))
            foreach (var t in p.Transforms)
                if (QuickModeSa.Matches(t, suite, out var group) && group is not null == hasKe && (required is null || group == required))
                {
                    refused = 0;
                    return new PeerQuickMode(sa, id, o, p, t, group, suite, ids, taken);
                }
        return null;

        static uint U(IPAddress a) => BinaryPrimitives.ReadUInt32BigEndian(a.GetAddressBytes());
    }

    private PeerQuickMode(IsakmpSa sa, uint id, Opened o, Isakmp.Proposal p, Isakmp.Transform t, DhGroup? group, EspSuite suite,
        List<byte[]> ids, IReadOnlyCollection<uint> taken)
    {
        (_sa, MsgId, Pfs, Seconds) = (sa, id, group, QuickModeSa.Seconds(t));
        byte[] nonceI = QuickModeSa.Nonce(o), nonceR = IkePayloads.NewNonce();
        using var kex = group is { } g ? new IkeKeyExchange(g) : null;
        byte[]? shared = QuickModeSa.Shared(kex, o);
        uint ourSpi = QuickModeSa.NewSpi(taken);
        Keys = QuickModeSa.Derive(sa, suite, shared, nonceI, nonceR, QuickModeSa.Spi(p.Spi), ourSpi);
        if (shared is not null) CryptographicOperations.ZeroMemory(shared);

        byte[] transform = (byte[])t.Raw.Clone();
        transform[0] = 0;   // es la única de la respuesta
        var items = new List<(byte, byte[])>
        {
            (Isakmp.PayloadSa, Isakmp.BuildSa(p.Number, Isakmp.ProtocolEsp, Isakmp.U32(ourSpi), transform)), (Isakmp.PayloadNonce, nonceR)
        };
        if (kex is not null) items.Add((Isakmp.PayloadKe, kex.PublicKeyBytes));
        items.AddRange(ids.Select(i => (Isakmp.PayloadId, i)));
        (Message, _iv) = sa.SealHashed(Isakmp.QuickMode, id, o.NextIv, Isakmp.Concat(Isakmp.U32(id), nonceI), items.ToArray());
        _hashPrefix = Isakmp.Concat(new byte[] { 0 }, Isakmp.U32(id), nonceI, nonceR);
    }

    // Tercer mensaje: el FortiGate confirma. Excepción si no es auténtico.
    public void Confirm(byte[] m) => _sa.OpenHashed(m, _iv, _hashPrefix);
}
