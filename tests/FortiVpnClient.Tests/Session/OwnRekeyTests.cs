using System.Buffers.Binary;
using System.Net;
using System.Reflection;
using System.Text.Json;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Tests.Ike;

namespace FortiVpnClient.Tests.Session;

// Renovaciones pedidas por el cliente. El FortiGate se simula con el lado respondedor ya probado aparte
// (ChildSaRekeyTests); no reemplaza la homologación con un equipo real.
public class OwnRekeyTests
{
    private const ulong SpiI = 0x1122334455667788, SpiR = 0x99AABBCCDDEEFF00;
    private const uint PeerSpi = 0xAAAA0001, OurSpi = 0xBBBB0001;
    private const byte Create = 36, Info = IkeConstants.ExchangeInformational;
    private static readonly IPAddress Client = IPAddress.Parse("10.0.8.10"), Remote = IPAddress.Parse("10.20.0.5");
    private static readonly EspSuite Cbc = new(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256);

    private static byte[] K(byte b) => Enumerable.Repeat(b, 32).ToArray();
    private static IkeKeyMaterial Keys() => new(K(7), K(7), K(7), K(7), K(7), K(7), K(7));

    private static byte[] Ts(string from, string to) => new byte[] { 1, 0, 0, 0, 7, 0, 0, 16, 0, 0, 0xFF, 0xFF }
        .Concat(IPAddress.Parse(from).GetAddressBytes()).Concat(IPAddress.Parse(to).GetAddressBytes()).ToArray();

    private static readonly byte[] TsI = Ts("10.0.8.10", "10.0.8.10"), TsR = Ts("10.20.0.0", "10.20.255.255");

    private sealed class Lab
    {
        public readonly VpnSession Session = new(_ => { });
        public readonly ScriptedChannel Channel = new();
        public readonly EspSaSet Esp = new(new ChildSaKeys(K(1), K(2), K(3), K(4), PeerSpi, OurSpi));
        public readonly long Now = Environment.TickCount64;
        public ulong I = SpiI, R = SpiR;
        public IkeKeyMaterial Gw = Keys();   // orientadas al FortiGate: SkEi cifra lo que él envía

        public Lab(int? phase1 = null, int? phase2 = null, DhGroup? pfs = null, EspSuite? suite = null, long age = 290_000)
        {
            Set("_channel", Channel);
            Set("_ike", new IkeSa(SpiI, SpiR, Keys(), 5));
            Set("_esp", Esp);
            Set("_espSuite", suite ?? Cbc);
            if (pfs is { } g) Set("_pfsGroup", g);
            typeof(VpnSession).GetProperty(nameof(VpnSession.AssignedIp))!.SetValue(Session, Client.ToString());
            Session.StartKeyClocks(new VpnProfile { Phase1Lifetime = phase1, Phase2Lifetime = phase2, PfsGroup = pfs, DhGroup = DhGroup.Ecp384 }, TsI, TsR, Now - age);
        }

        private void Set(string f, object v) => typeof(VpnSession).GetField(f, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(Session, v);
        public object? Get(string f) => typeof(VpnSession).GetField(f, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(Session);
        public Task<bool> Tick(long after = 0) => Session.MaintainKeysAsync(Now + after);

        public List<(byte Type, byte[] Body)> Last() => IkeLogin.DecryptInner(Channel.Sent[^1], Gw);
        public uint LastId => BinaryPrimitives.ReadUInt32BigEndian(Channel.Sent[^1].AsSpan(20));

        public Task Send(byte exchange, byte flags, uint id, byte first, byte[] inner) =>
            (Task)typeof(VpnSession).GetMethod("HandleIkeAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(Session,
                new object[] { IkeLogin.BuildSkMessage(I, R, Gw, exchange, flags, id, first, inner) })!;
        public Task Reply(byte exchange, byte first, byte[] inner) => Send(exchange, IkeConstants.FlagResponse, LastId, first, inner);
        public Task Refuse(ushort code) => Reply(Create, PayloadType.Notify, ChildSaRekey.Refuse(code).Inner);

        public ChildSaRekey.Outcome Gateway(EspSuite suite, DhGroup? required = null) =>
            ChildSaRekey.Respond(Last(), Gw, suite, required, Remote, new[] { OurSpi }, new[] { PeerSpi });
    }

    private static byte[] Ip(byte tag) { var p = new byte[40]; p[0] = 0x45; p[39] = tag; return p; }

    [Theory]
    [InlineData(DhGroup.Ecp384, EncryptionAlgorithm.Aes256Cbc)]
    [InlineData(DhGroup.Modp2048, EncryptionAlgorithm.Aes128Cbc)]
    [InlineData(DhGroup.Curve25519, EncryptionAlgorithm.Aes256Gcm)]
    public async Task Phase2_Is_Renewed_And_The_Old_Keys_Are_Deleted(DhGroup pfs, EncryptionAlgorithm enc)
    {
        var suite = new EspSuite(enc, IntegrityAlgorithm.Sha256);
        var lab = new Lab(phase2: 300, pfs: pfs, suite: suite);
        Assert.False(await lab.Tick());
        var o = lab.Gateway(suite, pfs);
        Assert.Null(o.Refused);
        Assert.Equal(pfs, o.Pfs);
        await lab.Reply(Create, o.FirstPayload, o.Inner);

        var gw = new EspSession(o.Keys!);
        Assert.Equal(Ip(1), gw.Decrypt(lab.Esp.Encrypt(Ip(1))));   // la salida cambia de inmediato
        Assert.Equal(Ip(2), lab.Esp.Decrypt(gw.Encrypt(Ip(2))));
        Assert.Equal(2, lab.Esp.Count);                            // la antigua aún recibe paquetes en camino
        Assert.Equal(new byte[] { 3, 4, 0, 1, 0xBB, 0xBB, 0, 1 }, lab.Last().Single().Body);
        await lab.Reply(Info, PayloadType.None, Array.Empty<byte>());
        Assert.Equal(1, lab.Esp.Count);
        Assert.False(lab.Esp.Contains(OurSpi));

        int sent = lab.Channel.Sent.Count;
        Assert.False(await lab.Tick(5000));                        // el plazo volvió a empezar
        Assert.Equal(sent, lab.Channel.Sent.Count);
        Assert.Null(lab.Session.LastProblem);
    }

    [Fact]
    public async Task Pfs_Left_To_The_FortiGate_Is_Offered_First_And_Dropped_Only_If_Refused()
    {
        var lab = new Lab(phase2: 300);
        await lab.Tick();
        Assert.Contains(lab.Last(), p => p.Type == PayloadType.KE);
        await lab.Refuse(ChildSaRekey.NoProposalChosen);
        await lab.Tick(1000);   // el reintento se agenda con el reloj real, posterior a lab.Now
        Assert.DoesNotContain(lab.Last(), p => p.Type == PayloadType.KE);
        var o = lab.Gateway(Cbc);
        await lab.Reply(Create, o.FirstPayload, o.Inner);
        Assert.Equal(2, lab.Esp.Count);
        Assert.Null(lab.Session.LastProblem);
    }

    [Fact]
    public async Task Required_Pfs_Is_Never_Dropped_And_The_Session_Ends_At_The_Limit()
    {
        var lab = new Lab(phase2: 300, pfs: DhGroup.Ecp521, age: 250_000);
        await lab.Tick();
        await lab.Refuse(ChildSaRekey.NoProposalChosen);
        Assert.False(lab.Session.LastProblemIsError);
        Assert.NotNull(lab.Session.LastProblem);
        int sent = lab.Channel.Sent.Count;
        await lab.Tick(1000);
        Assert.Equal(sent, lab.Channel.Sent.Count);        // espera antes de insistir
        await lab.Tick(31_000);
        Assert.Contains(lab.Last(), p => p.Type == PayloadType.KE);
        Assert.True(await lab.Tick(50_000));               // 300 s: las claves no se usan más
        Assert.True(lab.Session.LastProblemIsError);
        Assert.True(lab.Session.CanRetry);
    }

    [Fact]
    public async Task Phase1_Is_Renewed_And_Later_Requests_Use_The_New_Keys()
    {
        var lab = new Lab(phase1: 300);
        await lab.Tick();
        var o = IkeSaRekey.Respond(lab.Last(), lab.Gw);
        Assert.Null(o.Refused);
        await lab.Reply(Create, o.FirstPayload, o.Inner);

        // Borra la antigua por la antigua
        Assert.Equal(SpiI, BinaryPrimitives.ReadUInt64BigEndian(lab.Channel.Sent[^1]));
        Assert.Equal(new byte[] { 1, 0, 0, 0 }, lab.Last().Single().Body);
        await lab.Reply(Info, PayloadType.None, Array.Empty<byte>());

        var ike = (IkeSa)lab.Get("_ike")!;
        Assert.Equal((o.Sa!.SpiI, o.Sa.SpiR, IkeConstants.FlagInitiator, 0u), (ike.SpiI, ike.SpiR, ike.RequestFlags, ike.NextMsgId));
        (lab.I, lab.R, lab.Gw) = (o.Sa.SpiI, o.Sa.SpiR, o.Sa.Keys);
        await lab.Send(Info, 0, 0, PayloadType.None, Array.Empty<byte>());   // verificación del FortiGate en la SA nueva
        Assert.Empty(lab.Last());
        Assert.Equal(IkeConstants.FlagInitiator | IkeConstants.FlagResponse, lab.Channel.Sent[^1][19]);
        Assert.Equal(1, lab.Esp.Count);
        Assert.Null(lab.Session.LastProblem);
    }

    [Fact]
    public async Task Renewal_Requested_By_The_FortiGate_Meanwhile_Is_Postponed()
    {
        var lab = new Lab(phase2: 300);
        await lab.Tick();
        byte[] ours = lab.Channel.Sent[^1];
        var o = lab.Gateway(Cbc);
        using var theirs = new OwnChildRekey(Cbc, null, PeerSpi, new[] { PeerSpi }, TsR, TsI);
        await lab.Send(Create, 0, 0, theirs.FirstPayload, theirs.Inner);
        Assert.Equal(new byte[] { 0, 0, 0, 43 }, lab.Last().Single().Body);
        Assert.Equal(1, lab.Esp.Count);
        await lab.Send(Create, IkeConstants.FlagResponse, BinaryPrimitives.ReadUInt32BigEndian(ours.AsSpan(20)), o.FirstPayload, o.Inner);
        Assert.Equal(2, lab.Esp.Count);
    }

    [Fact]
    public async Task Unanswered_Request_Is_Repeated_Unchanged_Then_The_Connection_Is_Lost()
    {
        var lab = new Lab(phase2: 3600, age: 3_300_000);
        await lab.Tick();
        byte[] first = lab.Channel.Sent.Single();
        foreach (int s in new[] { 11, 22, 33 }) Assert.False(await lab.Tick(s * 1000));
        Assert.Equal(4, lab.Channel.Sent.Count);
        Assert.All(lab.Channel.Sent, m => Assert.Equal(first, m));
        Assert.True(await lab.Tick(44_000));
        Assert.True(lab.Session.CanRetry);
    }

    [Fact]
    public async Task Weaker_Narrower_Or_Broken_Replies_Never_Install_Keys()
    {
        // Selectores más estrechos que los concedidos al conectar
        var lab = new Lab(phase2: 300, pfs: DhGroup.Ecp256);
        await lab.Tick();
        var request = lab.Last();
        var o = lab.Gateway(Cbc);
        var good = IkeLogin.DecryptInner(IkeLogin.BuildSkMessage(1, 2, Keys(), Create, 0, 0, o.FirstPayload, o.Inner), Keys());
        byte[] Rebuild(List<(byte, byte[])> l) => IkePayloads.Chain(l.ToArray());
        var narrow = good.Select(p => p.Type == PayloadType.TSr ? (p.Type, Ts("10.20.0.0", "10.20.0.255")) : p).ToList();
        await lab.Reply(Create, PayloadType.SA, Rebuild(narrow));
        Assert.Equal(1, lab.Esp.Count);
        uint proposed = BinaryPrimitives.ReadUInt32BigEndian(request.Single(p => p.Type == PayloadType.SA).Body.AsSpan(8));
        Assert.Equal(proposed, BinaryPrimitives.ReadUInt32BigEndian(lab.Last().Single().Body.AsSpan(4)));   // se borra en el FortiGate

        // Suite distinta, sin PFS y recortes de cada payload
        using var own = new OwnChildRekey(Cbc, DhGroup.Ecp256, OurSpi, new[] { OurSpi }, TsI, TsR);
        void Bad(List<(byte Type, byte[] Body)> l) =>
            Assert.ThrowsAny<Exception>(() => own.Complete(l, Keys(), new[] { PeerSpi }));
        var spi = new byte[] { 1, 2, 3, 4 };
        List<(byte, byte[])> WithSa(byte[] sa) => good.Select(p => p.Type == PayloadType.SA ? (p.Type, sa) : p).ToList();
        Bad(WithSa(IkePayloads.BuildChildSaChoice(1, spi, new EspSuite(EncryptionAlgorithm.Aes128Cbc, IntegrityAlgorithm.Sha256), DhGroup.Ecp256, true)));
        Bad(WithSa(IkePayloads.BuildChildSaChoice(1, spi, Cbc, null, true)));
        Assert.NotNull(own.Complete(good, Keys(), new[] { PeerSpi }));
        foreach (int i in Enumerable.Range(0, good.Count))
        {
            Bad(good.Where((_, j) => j != i).ToList());
            for (int cut = 0; cut < good[i].Body.Length; cut++)
            {
                if (good[i].Type == PayloadType.Nonce && cut >= 16) break;
                var broken = good.ToList();
                broken[i] = (good[i].Type, good[i].Body[..cut]);
                Bad(broken);
            }
        }
    }

    [Fact]
    public async Task Empty_Lifetimes_Leave_Everything_To_The_FortiGate()
    {
        var lab = new Lab(age: 0);
        foreach (long t in new long[] { 0, 3_600_000, 200_000_000 }) Assert.False(await lab.Tick(t));
        Assert.Empty(lab.Channel.Sent);
    }

    [Theory]
    [InlineData(300)]
    [InlineData(43200)]
    [InlineData(172800)]
    public void Renewal_Starts_Before_The_Limit(int seconds)
    {
        for (int i = 0; i < 200; i++)
        {
            var life = new KeyLifetime(seconds);
            life.Start(1000);
            Assert.False(life.RenewDue(1000 + seconds * 800L * 9 / 10));
            Assert.True(life.RenewDue(1000 + seconds * 1000L - 60_000));
            Assert.False(life.Expired(1000 + seconds * 1000L - 1));
            Assert.True(life.Expired(1000 + seconds * 1000L));
        }
    }

    [Fact]
    public void Lifetimes_Are_Validated_And_Kept()
    {
        var p = new VpnProfile { Name = "Demo", Server = "192.0.2.1", Identity = "demo", Phase1Lifetime = 86400, Phase2Lifetime = 43200 };
        Assert.Empty(p.Validate());
        var copy = JsonSerializer.Deserialize<VpnProfile>(JsonSerializer.Serialize(p))!.Duplicate(Array.Empty<string>());
        Assert.Equal((86400, 43200), (copy.Phase1Lifetime, copy.Phase2Lifetime));
        foreach (int bad in new[] { 0, 299, 172_801 }) { p.Phase1Lifetime = bad; Assert.Single(p.Validate()); }
    }
}