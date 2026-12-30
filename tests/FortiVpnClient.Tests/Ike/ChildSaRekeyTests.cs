using System.Buffers.Binary;
using System.Net;
using System.Reflection;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Tests.Ike;

// Renovación de la Child SA pedida por el FortiGate. El otro extremo se simula aquí con su propia derivación de
// claves (RFC 7296 §2.17); no reemplaza la homologación con un equipo real.
public class ChildSaRekeyTests
{
    private const ulong SpiI = 0x1122334455667788, SpiR = 0x99AABBCCDDEEFF00;
    private const uint OldPeerSpi = 0xAAAA0001, OldOurSpi = 0xBBBB0001, NewPeerSpi = 0xAAAA0002;
    private static readonly IPAddress ClientIp = IPAddress.Parse("10.0.8.10");
    private static readonly EspSuite Cbc = new(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256);

    // Claves simétricas: lo que construye el « iniciador » lo verifica el « respondedor »
    private static IkeKeyMaterial Keys()
    {
        static byte[] K() => Enumerable.Repeat((byte)7, 32).ToArray();
        return new IkeKeyMaterial(K(), K(), K(), K(), K(), K(), K());
    }

    private static byte[] U16(int v) => new[] { (byte)(v >> 8), (byte)v };
    private static byte[] U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }
    private static byte[] Cat(params byte[][] p) => p.SelectMany(x => x).ToArray();

    private static byte[] Transform(byte type, int id, int? bits = null) =>
        Cat(new byte[] { 3, 0 }, U16(bits is null ? 8 : 12), new byte[] { type, 0 }, U16(id),
            bits is { } b ? Cat(U16(0x800E), U16(b)) : Array.Empty<byte>());

    private static byte[] Proposal(byte number, byte protocol, byte[] spi, params byte[][] transforms)
    {
        byte[] t = Cat(transforms);
        return Cat(new byte[] { 0, 0 }, U16(8 + spi.Length + t.Length),
            new byte[] { number, protocol, (byte)spi.Length, (byte)transforms.Length }, spi, t);
    }

    private static byte[] EspProposal(EspSuite s, byte number = 1, int esn = 0, params int[] groups)
    {
        var t = new List<byte[]> { Transform(1, CryptoAlgorithms.EncrId(s.Encryption), CryptoAlgorithms.KeyBits(s.Encryption)) };
        if (!CryptoAlgorithms.IsAead(s.Encryption)) t.Add(Transform(3, CryptoAlgorithms.IntegId(s.Integrity)));
        t.AddRange(groups.Select(g => Transform(4, g)));
        t.Add(Transform(5, esn));
        return Proposal(number, 3, U32(NewPeerSpi), t.ToArray());
    }

    private static byte[] Ts(string from, string to) => Cat(new byte[] { 1, 0, 0, 0, 7, 0, 0, 16, 0, 0, 0xFF, 0xFF },
        IPAddress.Parse(from).GetAddressBytes(), IPAddress.Parse(to).GetAddressBytes());

    private static readonly byte[] NonceI = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private static List<(byte Type, byte[] Body)> Request(byte[] sa, IkeKeyExchange? kex = null, uint? rekeySpi = OldPeerSpi, string client = "10.0.8.10")
    {
        var list = new List<(byte, byte[])>();
        if (rekeySpi is { } spi) list.Add((PayloadType.Notify, Cat(new byte[] { 3, 4 }, U16(16393), U32(spi))));
        list.Add((PayloadType.SA, sa));
        list.Add((PayloadType.Nonce, NonceI));
        if (kex is not null) list.Add((PayloadType.KE, IkePayloads.BuildKeBody((ushort)kex.Group, kex.PublicKeyBytes)));
        list.Add((PayloadType.TSi, Ts("0.0.0.0", "255.255.255.255")));
        list.Add((PayloadType.TSr, Ts(client, client)));
        return list;
    }

    private static ChildSaRekey.Outcome Respond(List<(byte, byte[])> request, EspSuite suite, DhGroup? required = null) =>
        ChildSaRekey.Respond(request, Keys(), suite, required, ClientIp, new[] { OldPeerSpi }, new[] { OldOurSpi });

    // Payloads internos sin cifrar: se pasan por SK para reutilizar el lector del cliente
    private static List<(byte Type, byte[] Body)> Parse(byte first, byte[] inner) =>
        IkeLogin.DecryptInner(IkeLogin.BuildSkMessage(SpiI, SpiR, Keys(), 36, IkeConstants.FlagResponse, 0, first, inner), Keys());

    // Lado FortiGate: deriva sus claves a partir de la respuesta del cliente
    private static EspSession Gateway(ChildSaRekey.Outcome o, EspSuite suite, IkeKeyExchange? kex)
    {
        var reply = Parse(o.FirstPayload, o.Inner);
        byte[] sa = reply.Single(p => p.Type == PayloadType.SA).Body, nonceR = reply.Single(p => p.Type == PayloadType.Nonce).Body;
        byte[] secret = kex is null ? Array.Empty<byte>() : kex.ComputeSharedSecret(reply.Single(p => p.Type == PayloadType.KE).Body[4..]);
        uint clientSpi = BinaryPrimitives.ReadUInt32BigEndian(sa.AsSpan(8));

        int enc = CryptoAlgorithms.EncrKeyMaterialLength(suite.Encryption);
        int integ = CryptoAlgorithms.IsAead(suite.Encryption) ? 0 : CryptoAlgorithms.HashLength(suite.Integrity);
        byte[] k = IkeKeyDerivation.PrfPlus(IntegrityAlgorithm.Sha256, Keys().SkD, Cat(secret, NonceI, nonceR), 2 * (enc + integ));
        // El FortiGate inició el intercambio: el primer par cifra lo que él envía
        return new EspSession(new ChildSaKeys(k[..enc], k[enc..(enc + integ)], k[(enc + integ)..(2 * enc + integ)], k[(2 * enc + integ)..],
            clientSpi, NewPeerSpi) { Suite = suite });
    }

    private static byte[] Ip(byte tag) { var p = new byte[40]; p[0] = 0x45; p[39] = tag; return p; }

    private static ChildSaKeys OldKeys(bool gateway)
    {
        static byte[] K(byte b) => Enumerable.Repeat(b, 32).ToArray();
        return gateway
            ? new ChildSaKeys(K(3), K(4), K(1), K(2), OldOurSpi, OldPeerSpi)
            : new ChildSaKeys(K(1), K(2), K(3), K(4), OldPeerSpi, OldOurSpi);
    }

    public static IEnumerable<object?[]> Cases() =>
        new DhGroup?[] { null, DhGroup.Modp2048, DhGroup.Ecp256, DhGroup.Ecp384, DhGroup.Ecp521, DhGroup.Curve25519, DhGroup.Curve448 }
            .SelectMany(g => new[] { EncryptionAlgorithm.Aes256Cbc, EncryptionAlgorithm.Aes256Gcm }.Select(e => new object?[] { g, e }));

    [Theory, MemberData(nameof(Cases))]
    public void Both_Ends_Derive_The_Same_Keys(DhGroup? pfs, EncryptionAlgorithm enc)
    {
        var suite = new EspSuite(enc, IntegrityAlgorithm.Sha256);
        using var kex = pfs is { } g ? new IkeKeyExchange(g) : null;
        var o = Respond(Request(EspProposal(suite, 3, 0, pfs is { } x ? new[] { (int)x } : Array.Empty<int>()), kex), suite);

        Assert.Null(o.Refused);
        Assert.Equal(pfs, o.Pfs);
        Assert.Equal(3, Parse(o.FirstPayload, o.Inner).Single(p => p.Type == PayloadType.SA).Body[4]);   // mismo número de propuesta
        var client = new EspSession(o.Keys!);
        var gateway = Gateway(o, suite, kex);
        Assert.Equal(Ip(1), gateway.Decrypt(client.Encrypt(Ip(1))));
        Assert.Equal(Ip(2), client.Decrypt(gateway.Encrypt(Ip(2))));
    }

    [Fact]
    public void Required_Pfs_Is_Never_Relaxed()
    {
        Assert.Equal(ChildSaRekey.NoProposalChosen, Respond(Request(EspProposal(Cbc)), Cbc, DhGroup.Ecp521).Refused);   // sin PFS
        using var weak = new IkeKeyExchange(DhGroup.Modp2048);
        Assert.Equal(ChildSaRekey.NoProposalChosen, Respond(Request(EspProposal(Cbc, 1, 0, 14), weak), Cbc, DhGroup.Ecp521).Refused);
        using var good = new IkeKeyExchange(DhGroup.Ecp521);
        Assert.Equal(DhGroup.Ecp521, Respond(Request(EspProposal(Cbc, 1, 0, 14, 21), good), Cbc, DhGroup.Ecp521).Pfs);
    }

    [Fact]
    public void Other_Key_Exchange_Group_Asks_For_The_Right_One()
    {
        using var kex = new IkeKeyExchange(DhGroup.Ecp256);
        var o = Respond(Request(EspProposal(Cbc, 1, 0, 19, 21), kex), Cbc, DhGroup.Ecp521);
        Assert.Equal(ChildSaRekey.InvalidKePayload, o.Refused);
        Assert.Equal(new byte[] { 0, 0, 0, 17, 0, 21 }, Parse(o.FirstPayload, o.Inner).Single().Body);
    }

    [Fact]
    public void Pfs_Proposal_Without_Key_Exchange_Is_Refused() =>
        Assert.Equal(ChildSaRekey.InvalidKePayload, Respond(Request(EspProposal(Cbc, 1, 0, 21)), Cbc).Refused);

    [Fact]
    public void Weaker_Or_Unknown_Requests_Are_Refused()
    {
        var weak = new EspSuite(EncryptionAlgorithm.Aes128Cbc, IntegrityAlgorithm.Sha1);
        Assert.Equal(ChildSaRekey.NoProposalChosen, Respond(Request(EspProposal(weak)), Cbc).Refused);
        Assert.Equal(ChildSaRekey.NoProposalChosen, Respond(Request(EspProposal(Cbc, esn: 1)), Cbc).Refused);
        Assert.Equal(ChildSaRekey.ChildSaNotFound, Respond(Request(EspProposal(Cbc), rekeySpi: 0x1234), Cbc).Refused);
        Assert.Equal(ChildSaRekey.NoAdditionalSas, Respond(Request(EspProposal(Cbc), rekeySpi: null), Cbc).Refused);
        Assert.Equal(ChildSaRekey.TsUnacceptable, Respond(Request(EspProposal(Cbc), client: "10.0.8.99"), Cbc).Refused);

        var ike = Respond(Request(Proposal(1, 1, new byte[8], Transform(1, 12, 256), Transform(2, 5), Transform(3, 12), Transform(4, 21)), rekeySpi: null), Cbc);
        Assert.True(ike.IsIkeSa);
        Assert.Equal(ChildSaRekey.NoAdditionalSas, ike.Refused);
    }

    [Fact]
    public void Malformed_Requests_Never_Throw()
    {
        using var kex = new IkeKeyExchange(DhGroup.Ecp256);
        var valid = Request(EspProposal(Cbc, 1, 0, 19), kex);
        for (int i = 0; i < valid.Count; i++)
            for (int cut = 0; cut < valid[i].Body.Length; cut++)
            {
                var broken = valid.ToList();
                broken[i] = (valid[i].Type, valid[i].Body[..cut]);
                var o = Respond(broken, Cbc);
                Assert.True(o.Refused is not null || valid[i].Type == PayloadType.Nonce);   // un nonce de 16 a 31 octetos es válido
            }
    }

    [Fact]
    public void Traffic_Moves_To_The_New_Sa_Without_Interruption()
    {
        var set = new EspSaSet(OldKeys(gateway: false));
        var oldGw = new EspSession(OldKeys(gateway: true));
        var o = Respond(Request(EspProposal(Cbc)), Cbc);
        set.Add(o.Keys!);
        var newGw = Gateway(o, Cbc, null);

        Assert.Equal(Ip(1), oldGw.Decrypt(set.Encrypt(Ip(1))));   // la salida sigue en la antigua
        Assert.Equal(Ip(2), set.Decrypt(oldGw.Encrypt(Ip(2))));   // se aceptan ambas a la entrada
        byte[] late = oldGw.Encrypt(Ip(9));
        Assert.Equal(Ip(3), set.Decrypt(newGw.Encrypt(Ip(3))));
        Assert.Equal(Ip(4), newGw.Decrypt(set.Encrypt(Ip(4))));   // confirmada: la salida cambia
        Assert.Equal(OldOurSpi, set.Remove(OldPeerSpi));
        Assert.Null(set.Decrypt(late));                           // paquete tardío: descartado, sin contar como error
        Assert.Equal(0, set.RejectedSpi);
        Assert.Null(set.Remove(NewPeerSpi));                      // la última no se quita aquí
        Assert.Equal(Ip(5), newGw.Decrypt(set.Encrypt(Ip(5))));
        set.Close();
        Assert.Throws<ObjectDisposedException>(() => set.Encrypt(Ip(6)));
    }

    // ---------------------------------------------------------------- integración con la sesión (sin red ni adaptador)

    private static (VpnSession Session, ScriptedChannel Channel, EspSaSet Esp) Connected()
    {
        var session = new VpnSession(_ => { });
        var channel = new ScriptedChannel();
        var esp = new EspSaSet(OldKeys(gateway: false));
        void Set(string field, object value) =>
            typeof(VpnSession).GetField(field, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(session, value);
        Set("_channel", channel);
        Set("_ike", new IkeSa(SpiI, SpiR, Keys(), 5));
        Set("_esp", esp);
        typeof(VpnSession).GetProperty(nameof(VpnSession.AssignedIp))!.SetValue(session, ClientIp.ToString());
        return (session, channel, esp);
    }

    private static Task Receive(VpnSession s, uint msgId, byte exchange, params (byte, byte[])[] payloads) =>
        (Task)typeof(VpnSession).GetMethod("HandleIkeAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(s, new object[]
            { IkeLogin.BuildSkMessage(SpiI, SpiR, Keys(), exchange, 0, msgId, payloads[0].Item1, IkePayloads.Chain(payloads)) })!;

    private static byte[] Delete(uint spi) => Cat(new byte[] { 3, 4, 0, 1 }, U32(spi));

    [Fact]
    public async Task Session_Renews_Keys_And_Survives_The_Old_Sa_Deletion()
    {
        var (session, channel, esp) = Connected();
        var request = Request(EspProposal(Cbc)).ToArray();
        await Receive(session, 0, 36, request);
        Assert.Equal(2, esp.Count);
        uint newOurSpi = esp.OurSpis[1];

        await Receive(session, 0, 36, request);   // retransmisión: misma respuesta, sin otra SA
        Assert.Equal(2, esp.Count);
        Assert.Equal(channel.Sent[0], channel.Sent[1]);

        await Receive(session, 1, IkeConstants.ExchangeInformational, (PayloadType.Delete, Delete(OldPeerSpi)));
        Assert.Equal(new[] { newOurSpi }, esp.OurSpis);
        Assert.Null(session.LastProblem);
        Assert.Equal(Delete(OldOurSpi), IkeLogin.DecryptInner(channel.Sent[2], Keys()).Single().Body);

        await Receive(session, 2, IkeConstants.ExchangeInformational, (PayloadType.Delete, Delete(NewPeerSpi)));
        Assert.True(session.LastProblemIsError);   // era la última: el túnel terminó
        Assert.Equal(Delete(newOurSpi), IkeLogin.DecryptInner(channel.Sent[3], Keys()).Single().Body);
    }

    // ---------------------------------------------------------------- renovación de la IKE SA

    private const ulong NewSpiI = 0x0102030405060708;

    private static List<(byte Type, byte[] Body)> IkeRequest(IkeSuite s, IkeKeyExchange? kex, byte number = 1, int spiSize = 8)
    {
        byte[] spi = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(spi, NewSpiI);
        var list = new List<(byte, byte[])> { (PayloadType.SA, IkePayloads.BuildSaInitBody(s, spi[..spiSize], number)), (PayloadType.Nonce, NonceI) };
        if (kex is not null) list.Add((PayloadType.KE, IkePayloads.BuildKeBody((ushort)kex.Group, kex.PublicKeyBytes)));
        return list;
    }

    // Lado FortiGate: SKEYSEED = prf(SK_d antigua, g^ir | Ni | Nr) y prf+, escritos aquí aparte (RFC 7296 §2.18)
    private static (ulong SpiR, IkeKeyMaterial Keys) IkeGateway(List<(byte Type, byte[] Body)> reply, IkeSuite s, IkeKeyExchange kex, byte[] oldSkD)
    {
        byte[] sa = reply.Single(p => p.Type == PayloadType.SA).Body, nr = reply.Single(p => p.Type == PayloadType.Nonce).Body;
        byte[] secret = kex.ComputeSharedSecret(reply.Single(p => p.Type == PayloadType.KE).Body[4..]);
        ulong spiR = BinaryPrimitives.ReadUInt64BigEndian(sa.AsSpan(8));
        byte[] seed = Cat(NonceI, nr, U32((uint)(NewSpiI >> 32)), U32(unchecked((uint)NewSpiI)), sa[8..16]);
        byte[] skeyseed = CryptoAlgorithms.Hmac(s.Hash, oldSkD, Cat(secret, NonceI, nr));
        int prf = CryptoAlgorithms.HashLength(s.Hash), integ = CryptoAlgorithms.IsAead(s.Encryption) ? 0 : prf, enc = CryptoAlgorithms.EncrKeyMaterialLength(s.Encryption);
        byte[] k = IkeKeyDerivation.PrfPlus(s.Hash, skeyseed, seed, 3 * prf + 2 * integ + 2 * enc);
        int o = 0;
        byte[] Take(int n) { o += n; return k[(o - n)..o]; }
        return (spiR, new IkeKeyMaterial(Take(prf), Take(integ), Take(integ), Take(enc), Take(enc), Take(prf), Take(prf)) { Suite = s });
    }

    public static IEnumerable<object[]> IkeSuites() =>
        from e in new[] { EncryptionAlgorithm.Aes128Cbc, EncryptionAlgorithm.Aes256Cbc, EncryptionAlgorithm.Aes256Gcm }
        from g in new[] { DhGroup.Modp2048, DhGroup.Ecp384, DhGroup.Curve25519 }
        from h in new[] { IntegrityAlgorithm.Sha256, IntegrityAlgorithm.Sha512 }
        select new object[] { new IkeSuite(e, h, g) };

    [Theory, MemberData(nameof(IkeSuites))]
    public void Ike_Renewal_Both_Ends_Derive_The_Same_Keys(IkeSuite suite)
    {
        var current = Keys() with { Suite = suite };
        using var kex = new IkeKeyExchange(suite.Group);
        var o = IkeSaRekey.Respond(IkeRequest(suite, kex, number: 2), current);
        Assert.Null(o.Refused);
        var reply = Parse(o.FirstPayload, o.Inner);
        Assert.Equal(2, reply.Single(p => p.Type == PayloadType.SA).Body[4]);
        var (spiR, gw) = IkeGateway(reply, suite, kex, current.SkD);
        Assert.Equal((NewSpiI, spiR), (o.Sa!.SpiI, o.Sa.SpiR));
        Assert.Equal(gw.SkD, o.Sa.Keys.SkD);

        // Cada sentido: lo que uno cifra lo abre el otro (los pares de claves del cliente van intercambiados)
        var peer = IkeKeyDerivation.ForResponder(gw);
        byte[] body = { 1, 2, 3, 4 };
        byte[] fromGw = IkeLogin.BuildSkMessage(NewSpiI, spiR, gw, 37, IkeConstants.FlagInitiator, 0, PayloadType.Notify, IkePayloads.Chain((PayloadType.Notify, body)));
        Assert.Equal(body, IkeLogin.DecryptInner(fromGw, o.Sa.Keys).Single().Body);
        byte[] fromUs = IkeLogin.BuildSkMessage(NewSpiI, spiR, o.Sa.Keys, 37, 0, 0, PayloadType.Notify, IkePayloads.Chain((PayloadType.Notify, body)));
        Assert.Equal(body, IkeLogin.DecryptInner(fromUs, gw).Single().Body);
        Assert.False(IkeLogin.IsAuthentic(fromUs, peer));
    }

    [Fact]
    public void Ike_Renewal_Never_Weakens_The_Suite()
    {
        var s = IkeSuite.Default;
        using var kex = new IkeKeyExchange(s.Group);
        using var other = new IkeKeyExchange(DhGroup.Modp2048);
        ushort? Code(List<(byte, byte[])> r) => IkeSaRekey.Respond(r, Keys()).Refused;
        Assert.Equal(ChildSaRekey.NoProposalChosen, Code(IkeRequest(s with { Encryption = EncryptionAlgorithm.Aes128Cbc }, kex)));
        Assert.Equal(ChildSaRekey.NoProposalChosen, Code(IkeRequest(s with { Hash = IntegrityAlgorithm.Sha1 }, kex)));
        Assert.Equal(ChildSaRekey.NoProposalChosen, Code(IkeRequest(s with { Group = DhGroup.Modp2048 }, other)));
        Assert.Equal(ChildSaRekey.NoProposalChosen, Code(IkeRequest(s, kex, spiSize: 4)));
        Assert.Equal(ChildSaRekey.InvalidKePayload, Code(IkeRequest(s, other)));
        Assert.Equal(ChildSaRekey.InvalidSyntax, Code(IkeRequest(s, null)));

        var valid = IkeRequest(s, kex);
        for (int i = 0; i < valid.Count; i++)
            for (int cut = 0; cut < valid[i].Body.Length; cut++)
            {
                var broken = valid.ToList();
                broken[i] = (valid[i].Type, valid[i].Body[..cut]);
                Assert.True(Code(broken) is not null || valid[i].Type == PayloadType.Nonce);
            }
    }

    private static T Field<T>(VpnSession s, string name) =>
        (T)typeof(VpnSession).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(s)!;

    private static Task Raw(VpnSession s, byte[] message) =>
        (Task)typeof(VpnSession).GetMethod("HandleIkeAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(s, new object[] { message })!;

    [Theory]
    [InlineData(true)]    // el FortiGate usa primero la SA nueva
    [InlineData(false)]   // borra directamente la antigua
    public async Task Session_Survives_An_Ike_Renewal(bool newSaFirst)
    {
        var (session, channel, esp) = Connected();
        using var kex = new IkeKeyExchange(IkeSuite.Default.Group);
        var request = IkeRequest(IkeSuite.Default, kex).ToArray();
        typeof(VpnSession).GetField("_dpdPending", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(session, 5L);

        await Receive(session, 0, 36, request);
        await Receive(session, 0, 36, request);   // respuesta perdida: se repite la misma
        Assert.Equal(channel.Sent[0], channel.Sent[1]);
        Assert.Equal(SpiI, Field<IkeSa>(session, "_ike").SpiI);   // sin confirmar: seguimos con la antigua
        var (spiR, gw) = IkeGateway(IkeLogin.DecryptInner(channel.Sent[0], Keys()), IkeSuite.Default, kex, Keys().SkD);
        byte[] FromGateway(uint id, byte exchange, params (byte, byte[])[] p) =>
            IkeLogin.BuildSkMessage(NewSpiI, spiR, gw, exchange, IkeConstants.FlagInitiator, id, p.Length > 0 ? p[0].Item1 : PayloadType.None, IkePayloads.Chain(p));

        uint next = 0;
        if (newSaFirst) await Raw(session, FromGateway(next++, 37));
        await Receive(session, 1, 37, (PayloadType.Delete, new byte[] { 1, 0, 0, 0 }));
        await Receive(session, 1, 37, (PayloadType.Delete, new byte[] { 1, 0, 0, 0 }));   // retransmisión del borrado
        Assert.Equal(channel.Sent[^2], channel.Sent[^1]);
        Assert.Null(session.LastProblem);
        Assert.Equal(1, esp.Count);
        var ike = Field<IkeSa>(session, "_ike");
        Assert.Equal((NewSpiI, spiR, 0u), (ike.SpiI, ike.SpiR, ike.NextMsgId));
        Assert.Equal(-1L, Field<long>(session, "_dpdPending"));   // la verificación de la SA antigua se descarta

        // El túnel se renueva ahora con la SK_d nueva; la respuesta lleva solo el flag R
        await Raw(session, FromGateway(next, 36, Request(EspProposal(Cbc)).ToArray()));
        Assert.Equal(2, esp.Count);
        Assert.Equal(IkeConstants.FlagResponse, channel.Sent[^1][19]);
        Assert.Contains(IkeLogin.DecryptInner(channel.Sent[^1], gw), p => p.Type == PayloadType.SA);

        int sent = channel.Sent.Count;
        await Raw(session, FromGateway(next + 5, 37));   // número inesperado en la SA nueva: sin respuesta
        Assert.Equal(sent, channel.Sent.Count);

        await Raw(session, FromGateway(next + 1, 37, (PayloadType.Delete, new byte[] { 1, 0, 0, 0 })));
        Assert.True(session.LastProblemIsError);   // borrar la SA vigente sí termina la sesión
    }

    [Fact]
    public async Task A_Replaced_Ike_Sa_Cannot_Create_New_Ones()
    {
        var (session, channel, esp) = Connected();
        using var kex = new IkeKeyExchange(IkeSuite.Default.Group);
        await Receive(session, 0, 36, IkeRequest(IkeSuite.Default, kex).ToArray());
        await Receive(session, 1, 37, (PayloadType.Delete, new byte[] { 1, 0, 0, 0 }));
        await Receive(session, 2, 36, Request(EspProposal(Cbc)).ToArray());
        Assert.Equal(new byte[] { 0, 0, 0, 43 }, IkeLogin.DecryptInner(channel.Sent[^1], Keys()).Single().Body);
        Assert.Equal(1, esp.Count);
    }

    // ---------------------------------------------------------------- identidad IKE separada del usuario EAP

    [Theory]
    [InlineData(null, "usuario.ficticio")]
    [InlineData("grupo-lab", "grupo-lab")]
    public async Task Ike_Id_On_The_Wire_Comes_From_The_Profile(string? localId, string expected)
    {
        var p = new Core.Profiles.VpnProfile { Name = "x", Server = "192.0.2.1", Identity = "usuario.ficticio", LocalId = localId };
        var channel = new ScriptedChannel();
        var saInit = new IkeSaInitResponse(SpiR, 34, 0, new byte[28], Cat(U32(0x11223344), U32(0x55667788), new byte[20]), IPAddress.Loopback, true);
        var parsed = new IkeSaInitResult(new byte[32], 20, new byte[96], Array.Empty<IkeTransform>());
        await Assert.ThrowsAnyAsync<Exception>(() =>
            IkeAuth.RunPskAsync(channel, saInit, parsed, NonceI, Keys(), new byte[] { 1 }, p.GetIkeId(), timeoutMs: 50));

        byte[] id = IkeLogin.DecryptInner(channel.Sent[0], Keys()).Single(x => x.Type == PayloadType.IDi).Body;
        Assert.Equal(11, id[0]);
        Assert.Equal(expected, System.Text.Encoding.ASCII.GetString(id, 4, id.Length - 4));
    }
}
