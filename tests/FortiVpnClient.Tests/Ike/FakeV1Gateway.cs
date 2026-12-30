using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Ike.V1;

namespace FortiVpnClient.Tests.Ike;

// Gateway IKEv1 simulado. Deriva claves, HASH e IV por su cuenta, a partir del texto de la RFC 2409 y con las clases de .NET,
// para que un error del cliente no quede oculto por usar el mismo código en ambos lados. Datos ficticios, sin red.
internal sealed class FakeV1Gateway : IkeChannel
{
    public const string User = "demo", Password = "clave-de-prueba";
    public static readonly byte[] Psk = "psk-de-prueba"u8.ToArray();
    public static readonly IPAddress Assigned = IPAddress.Parse("10.0.8.10");

    // Comportamientos
    public byte[] OwnPsk = Psk;
    public int LoseFirst;                    // mensajes del cliente que se pierden en el camino
    public bool RefusePfs, SilentPfs, SecondFactor, NoXAuth, NoNatT, SendGarbage, ForgedRefusal, Push;
    public int? Phase2Life;
    public ushort? RefusePhase1;

    public List<byte[]> Sent { get; } = new();
    public List<string> Log { get; } = new();
    public string? ReceivedUser, ReceivedPassword, PeerIdText;
    public bool Confirmed;                   // llegó el tercer mensaje de la Fase 2
    public List<uint> DeletedEsp { get; } = new();
    public bool DeletedIke;
    public List<uint> DpdAcks { get; } = new();
    public ChildSaKeys? Keys;                // desde el punto de vista del cliente

    private readonly Channel<IkePacket> _out = Channel.CreateUnbounded<IkePacket>();
    private readonly IkeSuite _suite;
    private bool _port4500;

    private byte[] _ci = new byte[8];
    private readonly byte[] _cr = RandomNumberGenerator.GetBytes(8);
    private byte[] _skeyid = [], _d = [], _a = [], _key = [], _last = [], _sa = [], _keC = [], _keG = [], _idG = [];
    private uint _xauthId, _qmId;
    private byte[] _xauthIv = [], _qmIv = [], _qmNi = [], _qmNr = [];

    public FakeV1Gateway(IkeSuite suite) : base(IPAddress.Loopback) => _suite = suite;

    public override bool IsTcp => false;
    public override string Description => _port4500 ? "UDP 4500" : "UDP 500";
    public override IPEndPoint LocalEndPoint => new(IPAddress.Loopback, 40000);
    public override int PeerPort => _port4500 ? 4500 : 500;
    public override void UseNatTraversalPort() => _port4500 = true;
    public override void SendEsp(byte[] esp) { }
    public override Task SendKeepaliveAsync() => Task.CompletedTask;
    public override void Dispose() { }
    public override async Task<IkePacket> ReceiveAsync(CancellationToken ct) => await _out.Reader.ReadAsync(ct);
    private void Reply(byte[] m) => _out.Writer.TryWrite(new IkePacket(IkePacketKind.Ike, m));
    public bool TryTake(out byte[] m) { bool ok = _out.Reader.TryRead(out var p); m = p.Data; return ok; }

    // ---------------------------------------------------------------- criptografía propia

    public static byte[] C(params byte[][] p) => p.SelectMany(x => x).ToArray();
    private byte[] Prf(byte[] key, params byte[][] d) => _suite.Hash switch
    {
        IntegrityAlgorithm.Sha1 => HMACSHA1.HashData(key, C(d)),
        IntegrityAlgorithm.Sha384 => HMACSHA384.HashData(key, C(d)),
        IntegrityAlgorithm.Sha512 => HMACSHA512.HashData(key, C(d)),
        _ => HMACSHA256.HashData(key, C(d)),
    };
    private byte[] Hash(params byte[][] d) => _suite.Hash switch
    {
        IntegrityAlgorithm.Sha1 => SHA1.HashData(C(d)),
        IntegrityAlgorithm.Sha384 => SHA384.HashData(C(d)),
        IntegrityAlgorithm.Sha512 => SHA512.HashData(C(d)),
        _ => SHA256.HashData(C(d)),
    };
    private static byte[] B(uint v) => new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
    private byte[] Iv(uint id) => Hash(_last, B(id))[..16];

    private byte[] Cbc(byte[] iv, byte[] data, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Key = _key;
        return encrypt ? aes.EncryptCbc(data, iv, PaddingMode.None) : aes.DecryptCbc(data, iv, PaddingMode.None);
    }

    private byte[] Message(byte exchange, uint id, byte first, byte[] body, bool encrypted)
    {
        var h = C(_ci, _cr, new byte[] { first, 0x10, exchange, (byte)(encrypted ? 1 : 0) }, B(id), B((uint)(28 + body.Length)));
        return C(h, body);
    }

    private byte[] Seal(byte exchange, uint id, ref byte[] iv, byte first, byte[] plain)
    {
        byte[] cipher = Cbc(iv, C(plain, new byte[(16 - plain.Length % 16) % 16]), true);
        iv = cipher[^16..];
        return Message(exchange, id, first, cipher, true);
    }

    private byte[] SealHashed(byte exchange, uint id, ref byte[] iv, byte[] prefix, params (byte, byte[])[] items)
    {
        byte[] hash = Prf(_a, prefix, Isakmp.Chain(items));
        return Seal(exchange, id, ref iv, 8, Isakmp.Chain(items.Prepend(((byte)8, hash)).ToArray()));
    }

    private List<(byte Type, byte[] Body)> Open(byte[] m, ref byte[] iv, byte[]? prefix = null)
    {
        Assert.Equal(1, m[19]);
        byte[] plain = Cbc(iv, m[28..], false);
        iv = m[^16..];
        var p = Isakmp.Parse(m[16], plain, out int end);
        if (prefix is not null)
        {
            Assert.Equal(8, p[0].Type);
            Assert.Equal(Prf(_a, prefix, plain[(4 + p[0].Body.Length)..end]), p[0].Body);
        }
        return p;
    }

    private void Derive(byte[] shared, byte[] ni, byte[] nr)
    {
        _skeyid = Prf(OwnPsk, ni, nr);
        _d = Prf(_skeyid, shared, _ci, _cr, [0]);
        _a = Prf(_skeyid, _d, shared, _ci, _cr, [1]);
        byte[] e = Prf(_skeyid, _a, shared, _ci, _cr, [2]);
        int len = CryptoAlgorithms.KeyBits(_suite.Encryption) / 8;
        if (e.Length < len) { byte[] k1 = Prf(e, [0]), k2 = Prf(e, k1); e = C(k1, k2); }
        _key = e[..len];
        _last = Hash(_keC, _keG)[..16];
    }

    // ---------------------------------------------------------------- mensajes

    public override Task SendIkeAsync(byte[] message)
    {
        Sent.Add(message);
        if (LoseFirst > 0) { LoseFirst--; return Task.CompletedTask; }
        Handle(message);
        return Task.CompletedTask;
    }

    private static byte[] Get(List<(byte Type, byte[] Body)> p, byte type) => p.First(x => x.Type == type).Body;
    private readonly Dictionary<string, List<byte[]>> _done = new();

    private void Handle(byte[] m)
    {
        string key = Convert.ToHexString(SHA256.HashData(m));
        if (_done.TryGetValue(key, out var before)) { before.ForEach(Reply); return; }   // retransmisión del cliente
        var answers = _done[key] = new List<byte[]>();
        void Answer(byte[] r) { answers.Add(r); Reply(r); }

        uint id = BinaryPrimitives.ReadUInt32BigEndian(m.AsSpan(20));
        switch (m[18])
        {
            case 2: Main(m, Answer); break;
            case 4: Aggressive(m, Answer); break;
            case 5: Informational(m, id); break;
            case 6: Transaction(m, id, Answer); break;
            case 32: Quick(m, id, Answer); break;
        }
    }

    private (byte, byte[])[] Vendors => NoNatT ? [(13, Isakmp.VendorDpd)] : [(13, Isakmp.VendorNatT), (13, Isakmp.VendorDpd)];
    private IkeKeyExchange? _kex;
    private byte[] _nr = RandomNumberGenerator.GetBytes(20);
    private int _step;

    private void Main(byte[] m, Action<byte[]> answer)
    {
        if (_step == 0)
        {
            _ci = m[..8];
            Assert.Equal(new byte[8], m[8..16]);
            var p = Isakmp.Parse(m[16], m[28..], out _);
            _sa = Get(p, 1);
            _step = 1;
            if (SendGarbage) { Reply(new byte[] { 1, 2, 3 }); Reply(C(_ci, _cr, new byte[] { 1, 0x10, 2, 0 }, B(0), B(40), new byte[12])); }
            if (ForgedRefusal) Reply(Message(5, 9, 11, Isakmp.Chain((11, C(B(1), [1, 0, 0, 14]))), false));
            if (RefusePhase1 is { } code)
                answer(Message(5, 7, 11, Isakmp.Chain((11, C(B(1), [1, 0, (byte)(code >> 8), (byte)code]))), false));
            else answer(Message(2, 0, 1, Isakmp.Chain(Vendors.Prepend(((byte)1, _sa)).ToArray()), false));
        }
        else if (_step == 1)
        {
            var p = Isakmp.Parse(m[16], m[28..], out _);
            Assert.Equal(new byte[] { 4, 10, 20, 20 }, p.Select(x => x.Type));
            // Primer NAT-D: nuestra dirección y puerto. El segundo no coincide, para forzar la encapsulación UDP.
            Assert.Equal(Hash(_ci, _cr, Peer.GetAddressBytes(), [1, 0xF4]), p[2].Body);
            Assert.NotEqual(Hash(_ci, _cr, LocalEndPoint.Address.GetAddressBytes(), [0x9C, 0x40]), p[3].Body);
            Agree(p);
            _step = 2;
            answer(Message(2, 0, 4, Isakmp.Chain((4, _keG), (10, _nr), (20, RandomNumberGenerator.GetBytes(32)), (20, RandomNumberGenerator.GetBytes(32))), false));
        }
        else
        {
            Assert.True(_port4500);
            byte[] iv = _last;
            List<(byte Type, byte[] Body)> p;
            try { p = Open(m, ref iv); } catch (InvalidDataException) { return; }   // PSK distinta: silencio
            byte[] idC = Get(p, 5);
            if (!Prf(_skeyid, _keC, _keG, _ci, _cr, _sa, idC).SequenceEqual(Get(p, 8))) return;
            NoteId(idC);
            _idG = [1, 17, 0x01, 0xF4, 203, 0, 113, 10];
            answer(Seal(2, 0, ref iv, 5, Isakmp.Chain((5, _idG), (8, Prf(_skeyid, _keG, _keC, _cr, _ci, _sa, _idG)))));
            _last = iv;
            StartXAuth(answer);
        }
    }

    private void Agree(List<(byte Type, byte[] Body)> p)
    {
        _kex = new IkeKeyExchange(_suite.Group);
        (_keC, _keG) = (Get(p, 4), _kex.PublicKeyBytes);
        Derive(_kex.ComputeSharedSecret(_keC), Get(p, 10), _nr);
    }

    private void NoteId(byte[] id) => PeerIdText = id[0] == 1 ? new IPAddress(id[4..]).ToString() : $"{id[0]}:{Encoding.ASCII.GetString(id[4..])}";

    private byte[] _idC = [];
    private void Aggressive(byte[] m, Action<byte[]> answer)
    {
        if (_step == 0)
        {
            _ci = m[..8];
            var p = Isakmp.Parse(m[16], m[28..], out _);
            (_sa, _idC) = (Get(p, 1), Get(p, 5));
            NoteId(_idC);
            Agree(p);
            _step = 1;
            _idG = [1, 0, 0, 0, 203, 0, 113, 10];
            answer(Message(4, 0, 1, Isakmp.Chain(new (byte, byte[])[] { (1, _sa), (4, _keG), (10, _nr), (5, _idG), (8, Prf(_skeyid, _keG, _keC, _cr, _ci, _sa, _idG)) }
                .Concat(Vendors).ToArray()), false));
        }
        else
        {
            byte[] iv = _last;
            var p = Open(m, ref iv);
            Assert.Equal(Prf(_skeyid, _keC, _keG, _ci, _cr, _sa, _idC), Get(p, 8));
            _last = iv;
            StartXAuth(answer);
        }
    }

    private static byte[] Attr(byte kind, byte[] id, params byte[][] attributes) => C([kind, 0], id, C(attributes));
    private static readonly byte[] CfgId = [0x12, 0x34];

    private void StartXAuth(Action<byte[]> answer)
    {
        Log.Add("fase1");
        if (NoXAuth) return;
        _xauthId = 0x01020304;
        _xauthIv = Iv(_xauthId);
        answer(SealHashed(6, _xauthId, ref _xauthIv, B(_xauthId), (14, Attr(1, CfgId, [0xC0, 0x88, 0, 0], [0x40, 0x89, 0, 0], [0x40, 0x8A, 0, 0]))));
    }

    private void Transaction(byte[] m, uint id, Action<byte[]> answer)
    {
        if (id == _xauthId)
        {
            byte[] body = Get(Open(m, ref _xauthIv, B(id)), 14);
            var a = Isakmp.Attributes(body.AsSpan(4));
            if (body[0] == 4) { Log.Add("ack"); PushAddress(); return; }
            Assert.Equal(2, body[0]);
            Assert.Equal(CfgId, body[2..4]);
            ReceivedUser = Encoding.UTF8.GetString(a.Single(x => x.Type == 16521).Value);
            ReceivedPassword = Encoding.UTF8.GetString(a.Single(x => x.Type == 16522).Value);
            bool ok = ReceivedUser == User && ReceivedPassword == Password;
            _xauthId++;
            _xauthIv = Iv(_xauthId);
            answer(SealHashed(6, _xauthId, ref _xauthIv, B(_xauthId), (14, SecondFactor
                ? Attr(1, CfgId, [0x40, 0x8B, 0, 0]) : Attr(3, CfgId, [0xC0, 0x8F, 0, (byte)(ok ? 1 : 0)]))));
            return;
        }
        if (id == PushId) { Assert.Equal(4, Get(Open(m, ref _pushIv, B(id)), 14)[0]); Log.Add("ack-push"); return; }
        if (Push) return;
        byte[] iv = Iv(id);
        byte[] request = Get(Open(m, ref iv, B(id)), 14);
        Assert.Equal(1, request[0]);
        Log.Add("config");
        answer(SealHashed(6, id, ref iv, B(id), (14, Attr(2, request[2..4],
            Isakmp.Tlv(1, Assigned.GetAddressBytes()), Isakmp.Tlv(2, [255, 255, 255, 0]), Isakmp.Tlv(3, [10, 20, 0, 53]),
            Isakmp.Tlv(28674, "ejemplo.test"u8.ToArray()),
            Isakmp.Tlv(28676, [10, 20, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 10, 30, 1, 0, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0])))));
    }

    private const uint PushId = 0x0A0B0C0D;
    private byte[] _pushIv = [];
    private void PushAddress()
    {
        if (!Push) return;
        _pushIv = Iv(PushId);
        Reply(SealHashed(6, PushId, ref _pushIv, B(PushId), (14, Attr(3, CfgId, Isakmp.Tlv(1, Assigned.GetAddressBytes())))));
    }

    private void Quick(byte[] m, uint id, Action<byte[]> answer)
    {
        if (id == _peerQmId) { CompletePeerQuick(m); return; }
        if (id == _qmId)
        {
            var c = Open(m, ref _qmIv);
            Assert.Equal(Prf(_a, [0], B(id), _qmNi, _qmNr), c.Single().Body);
            Confirmed = true;
            return;
        }
        byte[] iv = Iv(id);
        var p = Open(m, ref iv, B(id));
        bool pfs = p.Any(x => x.Type == 4);
        Log.Add(pfs ? "fase2-pfs" : "fase2");
        if (pfs && SilentPfs) return;
        if (pfs && RefusePfs) { answer(Info(11, C(B(1), [3, 0, 0, 14]))); return; }

        var proposal = Isakmp.ParseSa(Get(p, 1)).Single();
        (_qmId, _qmNi, _qmNr) = (id, Get(p, 10), RandomNumberGenerator.GetBytes(24));
        byte[] spiG = [0xAA, 0xBB, 0, (byte)(Log.Count)], shared = [];
        var ids = p.Where(x => x.Type == 5).ToList();
        var items = new List<(byte, byte[])> { (1, Isakmp.BuildSa(1, 3, spiG, proposal.Transforms[0].Raw)), (10, _qmNr) };
        if (pfs)
        {
            using var kex = new IkeKeyExchange((DhGroup)Isakmp.Number(proposal.Transforms[0].Attributes, 3)!.Value);
            shared = kex.ComputeSharedSecret(Get(p, 4));
            items.Add((4, kex.PublicKeyBytes));
        }
        items.AddRange(ids);
        if (Phase2Life is { } life) items.Add((11, C(B(1), [3, 4, 0x60, 0], spiG, [0x80, 1, 0, 1, 0, 2, 0, 4], B((uint)life))));
        Keys = Child(shared, _qmNi, _qmNr, spiG, proposal.Spi);
        _qmIv = iv;
        answer(SealHashed(32, id, ref _qmIv, C(B(id), _qmNi), items.ToArray()));
    }

    public EspSuite Esp = EspSuite.Default;

    // spiG: del gateway (lo que el cliente envía); spiC: del cliente
    private ChildSaKeys Child(byte[] shared, byte[] ni, byte[] nr, byte[] spiG, byte[] spiC)
    {
        int enc = CryptoAlgorithms.EncrKeyMaterialLength(Esp.Encryption), integ = CryptoAlgorithms.IsAead(Esp.Encryption) ? 0 : CryptoAlgorithms.HashLength(Esp.Integrity);
        byte[] Mat(byte[] spi)
        {
            byte[] tail = C([3], spi, ni, nr), k1 = Prf(_d, shared, tail), k2 = Prf(_d, k1, shared, tail), k3 = Prf(_d, k2, shared, tail), k4 = Prf(_d, k3, shared, tail);
            return C(k1, k2, k3, k4)[..(enc + integ)];
        }
        byte[] o = Mat(spiG), i = Mat(spiC);
        return new ChildSaKeys(o[..enc], o[enc..], i[..enc], i[enc..], BinaryPrimitives.ReadUInt32BigEndian(spiG), BinaryPrimitives.ReadUInt32BigEndian(spiC)) { Suite = Esp };
    }

    // Las claves vistas desde el gateway, para cifrar y descifrar como él
    public static ChildSaKeys Mirror(ChildSaKeys k) => new(k.EncrRespToInit, k.IntegRespToInit, k.EncrInitToResp, k.IntegInitToResp, k.InitiatorSpi, k.ResponderSpi) { Suite = k.Suite };

    private uint _infoId = 0x7000;
    public byte[] Info(byte type, byte[] body)
    {
        uint id = _infoId++;
        byte[] iv = Iv(id);
        return SealHashed(5, id, ref iv, B(id), (type, body));
    }
    public byte[] Dpd(ushort type, uint sequence) => Info(11, C(B(1), [1, 16, (byte)(type >> 8), (byte)type], _ci, _cr, B(sequence)));
    public byte[] DeleteEsp(uint spi) => Info(12, C(B(1), [3, 4, 0, 1], B(spi)));
    public byte[] DeleteIke() => Info(12, C(B(1), [1, 16, 0, 1], _ci, _cr));

    private void Informational(byte[] m, uint id)
    {
        byte[] iv = Iv(id);
        foreach (var (type, b) in Open(m, ref iv, B(id)).Skip(1))
        {
            if (type == 12 && b[4] == 3) DeletedEsp.Add(BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(8)));
            else if (type == 12) DeletedIke = true;
            else if (b[6] == 0x8D && b[7] == 0x28) Reply(Dpd(36137, BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(24))));
            else if (b[6] == 0x8D && b[7] == 0x29) DpdAcks.Add(BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(24)));
            else Log.Add($"aviso {b[7]}");
        }
    }

    // ---------------------------------------------------------------- renovación pedida por el gateway

    private uint _peerQmId;
    private byte[] _peerIv = [], _peerNi = [];
    private IkeKeyExchange? _peerKex;
    private static readonly byte[] PeerSpi = [0xCC, 0xDD, 0, 1];

    public byte[] StartQuick(EspSuite suite, DhGroup? pfs, byte[]? remoteId = null)
    {
        _peerQmId = 0x55667788;
        _peerNi = RandomNumberGenerator.GetBytes(20);
        _peerKex = pfs is { } g ? new IkeKeyExchange(g) : null;
        _peerIv = Iv(_peerQmId);
        var items = new List<(byte, byte[])> { (1, QuickModeSa.Build(suite, pfs, 0xCCDD0001, 43200)), (10, _peerNi) };
        if (_peerKex is not null) items.Add((4, _peerKex.PublicKeyBytes));
        items.Add((5, remoteId ?? [4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        items.Add((5, C([1, 0, 0, 0], Assigned.GetAddressBytes())));
        return SealHashed(32, _peerQmId, ref _peerIv, B(_peerQmId), items.ToArray());
    }

    private void CompletePeerQuick(byte[] m)
    {
        var p = Open(m, ref _peerIv, C(B(_peerQmId), _peerNi));
        byte[] nr = Get(p, 10);
        byte[] shared = _peerKex?.ComputeSharedSecret(Get(p, 4)) ?? [];
        Keys = Child(shared, _peerNi, nr, PeerSpi, Isakmp.ParseSa(Get(p, 1)).Single().Spi);
        Reply(Seal(32, _peerQmId, ref _peerIv, 8, Isakmp.Chain((8, Prf(_a, [0], B(_peerQmId), _peerNi, nr)))));
    }
}
