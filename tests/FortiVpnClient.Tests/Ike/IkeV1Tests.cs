using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Ike.V1;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Tests.Ike;

// IKEv1 contra un gateway simulado con criptografía propia (FakeV1Gateway). No reemplaza la prueba con un FortiGate real.
public class IkeV1Tests
{
    private static VpnProfile Profile(bool aggressive = false, EncryptionAlgorithm enc = EncryptionAlgorithm.Aes256Cbc,
        IntegrityAlgorithm hash = IntegrityAlgorithm.Sha256, DhGroup dh = DhGroup.Modp2048, DhGroup? pfs = null, EspSuite? esp = null) => new()
    {
        Name = "Demo", Server = "192.0.2.1", Identity = FakeV1Gateway.User, IkeVersion = 1, AggressiveMode = aggressive ? true : null,
        IkeEncryption = enc, IkeHash = hash, DhGroup = dh, PfsGroup = pfs,
        EspEncryption = (esp ?? EspSuite.Default).Encryption, EspIntegrity = (esp ?? EspSuite.Default).Integrity,
    };

    private static byte[] Pwd(string s = FakeV1Gateway.Password) => Encoding.Unicode.GetBytes(s);
    private static byte[] Ip(byte tag) { var p = new byte[40]; p[0] = 0x45; p[39] = tag; return p; }

    private static FakeV1Gateway Gateway(VpnProfile p) => new(p.GetIkeSuite()) { Esp = p.GetEspSuite() };
    private static IkeV1Login Login(FakeV1Gateway g, VpnProfile p) => new(g, p, timeoutMs: 600, resendMs: 120);

    private static async Task<(IkeV1Login Login, IkeLoginResult Result, ChildSaKeys Keys, DhGroup? Pfs, Ipv4Subnet Remote, int Seconds)> ConnectAsync(FakeV1Gateway g, VpnProfile p)
    {
        var l = Login(g, p);
        await l.AuthenticateGatewayAsync(FakeV1Gateway.Psk);
        await l.AuthenticateUserAsync(p.Identity, Pwd(), 600);
        var t = await l.OpenTunnelAsync(p.GetSubnets());
        return (l, t.Login, t.Keys, t.Pfs, t.Remote, t.Seconds);
    }

    private static void SameTraffic(FakeV1Gateway g, ChildSaKeys client)
    {
        EspSession c = new(client), gw = new(FakeV1Gateway.Mirror(g.Keys!));
        Assert.Equal(Ip(1), gw.Decrypt(c.Encrypt(Ip(1))));
        Assert.Equal(Ip(2), c.Decrypt(gw.Encrypt(Ip(2))));
    }

    [Theory]
    [InlineData(false, EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256, DhGroup.Modp2048)]
    [InlineData(true, EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256, DhGroup.Modp2048)]
    [InlineData(false, EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha1, DhGroup.Modp1536)]   // clave ampliada (apéndice B)
    [InlineData(true, EncryptionAlgorithm.Aes128Cbc, IntegrityAlgorithm.Sha1, DhGroup.Modp1536)]
    [InlineData(false, EncryptionAlgorithm.Aes192Cbc, IntegrityAlgorithm.Sha512, DhGroup.Ecp384)]
    [InlineData(true, EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha384, DhGroup.Ecp521)]
    public async Task Connects_And_Traffic_Flows(bool aggressive, EncryptionAlgorithm enc, IntegrityAlgorithm hash, DhGroup dh)
    {
        var p = Profile(aggressive, enc, hash, dh);
        var g = Gateway(p);
        var c = await ConnectAsync(g, p);
        Assert.Equal((FakeV1Gateway.User, FakeV1Gateway.Password), (g.ReceivedUser, g.ReceivedPassword));
        Assert.Equal("10.0.8.10", c.Result.AssignedIp);
        Assert.Equal(new[] { "10.20.0.0/16", "10.30.1.0/24" }, c.Result.SplitSubnets!.Select(s => s.ToString()));
        Assert.Equal("10.20.0.53", Assert.Single(c.Result.DnsServers!).ToString());
        Assert.Equal("ejemplo.test", c.Result.DnsDomain);
        Assert.Equal(new byte[] { 1, 0, 0, 0, 203, 0, 113, 10 }, c.Login.ResponderId);
        Assert.Equal(dh, c.Pfs);
        Assert.True(g.Confirmed);
        Assert.True(c.Login.Sa!.PeerDpd);
        Assert.Equal("UDP 4500", g.Description);
        SameTraffic(g, c.Keys);
    }

    [Theory]
    [InlineData(EncryptionAlgorithm.Aes128Cbc, IntegrityAlgorithm.Sha1)]
    [InlineData(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha512)]
    [InlineData(EncryptionAlgorithm.Aes256Gcm, IntegrityAlgorithm.Sha256)]
    public async Task Tunnel_Suites(EncryptionAlgorithm enc, IntegrityAlgorithm integ)
    {
        var p = Profile(esp: new EspSuite(enc, integ));
        var g = Gateway(p);
        SameTraffic(g, (await ConnectAsync(g, p)).Keys);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Lost_And_Forged_Packets_Do_Not_Break_The_Login(bool aggressive)
    {
        var p = Profile(aggressive);
        var g = Gateway(p);
        g.LoseFirst = 1;
        g.SendGarbage = true;
        SameTraffic(g, (await ConnectAsync(g, p)).Keys);
    }

    [Fact]
    public async Task Forged_Refusal_Pushed_Address_And_Accented_User()
    {
        var p = Profile();
        p.Identity = "josé";
        var g = Gateway(p);
        g.ForgedRefusal = true;
        var l = Login(g, p);
        await l.AuthenticateGatewayAsync(FakeV1Gateway.Psk);   // el aviso falso no corta la conexión
        await Assert.ThrowsAsync<IkeCredentialsRejectedException>(() => l.AuthenticateUserAsync(p.Identity, Pwd(), 600));
        Assert.Equal("josé", g.ReceivedUser);

        p = Profile();
        g = Gateway(p);
        g.Push = true;
        var c = await ConnectAsync(g, p);
        Assert.Equal("10.0.8.10", c.Result.AssignedIp);
        Assert.Contains("ack-push", g.Log);
        SameTraffic(g, c.Keys);
    }

    [Fact]
    public async Task Renewal_With_A_Full_Set_Drops_The_Oldest_Keys()
    {
        var lab = await Lab.CreateAsync(age: 290_000);
        uint oldest = lab.Esp.CurrentInboundSpi;
        await lab.Session.MaintainKeysAsync(lab.Now);           // petición propia en curso
        for (uint i = 1; i <= 3; i++)                           // y el conjunto se llena antes de su respuesta
            lab.Esp.Add(new ChildSaKeys(new byte[32], new byte[32], new byte[32], new byte[32], 0x9000 + i, 0xA000 + i) { Suite = EspSuite.Default });
        await lab.Pump();
        Assert.Equal(EspSaSet.MaxSas, lab.Esp.Count);
        Assert.False(lab.Esp.Contains(oldest));
        Assert.Contains(oldest, lab.Gateway.DeletedEsp);
        lab.Traffic();
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Pfs_Is_Dropped_Only_If_The_Profile_Leaves_It_Open(bool refuse, bool silent)
    {
        var p = Profile();
        var g = Gateway(p);
        (g.RefusePfs, g.SilentPfs) = (refuse, silent);
        var c = await ConnectAsync(g, p);
        Assert.Null(c.Pfs);
        SameTraffic(g, c.Keys);

        p = Profile(pfs: DhGroup.Modp2048);
        g = Gateway(p);
        (g.RefusePfs, g.SilentPfs) = (refuse, silent);
        await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync(g, p));
        Assert.DoesNotContain("fase2", g.Log);
    }

    [Fact]
    public async Task Wrong_Psk_Never_Gets_The_Password()
    {
        foreach (bool aggressive in new[] { false, true })
        {
            var p = Profile(aggressive);
            var g = Gateway(p);
            g.OwnPsk = "otra"u8.ToArray();
            var ex = await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync(g, p));
            Assert.IsType(aggressive ? typeof(IkeServerAuthenticationException) : typeof(IkeV1NotConfirmedException), ex);
            Assert.Contains("PSK", ConnectionDiagnostics.Explain(ConnectStage.PskAuth, ex).Advice);
            Assert.Null(g.ReceivedPassword);
        }
    }

    [Fact]
    public async Task User_Rejection_Second_Factor_And_Missing_XAuth_Are_Explained()
    {
        var p = Profile();
        var g = Gateway(p);
        var l = Login(g, p);
        await l.AuthenticateGatewayAsync(FakeV1Gateway.Psk);
        await Assert.ThrowsAsync<IkeCredentialsRejectedException>(() => l.AuthenticateUserAsync("demo", Pwd("mala"), 600));

        g = Gateway(p); g.SecondFactor = true;
        Assert.Equal(ConnectStage.UserAuth, (await Assert.ThrowsAsync<DiagnosisException>(() => ConnectAsync(g, p))).Diagnosis.Stage);
        g = Gateway(p); g.NoXAuth = true;
        Assert.Contains("XAuth", (await Assert.ThrowsAsync<DiagnosisException>(() => ConnectAsync(g, p))).Diagnosis.Advice);
        g = Gateway(p); g.NoNatT = true;
        Assert.Equal(ConnectStage.Contact, (await Assert.ThrowsAsync<DiagnosisException>(() => ConnectAsync(g, p))).Diagnosis.Stage);
        g = Gateway(p); g.RefusePhase1 = 14;
        Assert.Equal(14, (await Assert.ThrowsAsync<IkeNotifyException>(() => ConnectAsync(g, p))).Code);
    }

    [Theory]
    [InlineData(null, "127.0.0.1")]
    [InlineData("sucursal", "2:sucursal")]
    [InlineData("ana@ejemplo.test", "3:ana@ejemplo.test")]
    public async Task Local_Id(string? id, string expected)
    {
        var p = Profile(aggressive: true);
        p.LocalId = id;
        var g = Gateway(p);
        await ConnectAsync(g, p);
        Assert.Equal(expected, g.PeerIdText);
    }

    [Fact]
    public async Task First_Message_Matches_The_Rfc_Layout()
    {
        var p = Profile();
        var g = Gateway(p);
        await ConnectAsync(g, p);
        byte[] m = g.Sent[0];
        Assert.Equal(new byte[] { 1, 0x10, 2, 0, 0, 0, 0, 0 }, m[16..24]);
        // SA: DOI IPsec, solo identidad, propuesta 1 ISAKMP, KEY_IKE; AES-CBC, SHA-256, XAUTHInitPreShared, DH 14, 256 bits, 86400 s
        Assert.Equal("0D00003C" + "00000001" + "00000001" + "0000003001010001" + "0000002801010000".Replace("00000028", "00000028") +
            "80010007" + "80020004" + "8003FDE9" + "8004000E" + "800E0100" + "800B0001" + "000C000400015180", Convert.ToHexString(m[28..88]));
    }

    // ---------------------------------------------------------------- sesión establecida

    private sealed class Lab
    {
        public readonly VpnSession Session = new(_ => { });
        public required FakeV1Gateway Gateway { get; init; }
        public required EspSaSet Esp { get; init; }
        public long Now = Environment.TickCount64;

        public static async Task<Lab> CreateAsync(DhGroup? pfs = null, int phase2 = 300, int? phase1 = null, long age = 0)
        {
            var p = Profile(pfs: pfs);
            p.Phase2Lifetime = phase2;
            p.Phase1Lifetime = phase1;
            var g = Gateway(p);
            var c = await ConnectAsync(g, p);
            var lab = new Lab { Gateway = g, Esp = new EspSaSet(c.Keys) };
            lab.Set("_channel", g);
            lab.Set("_v1", c.Login.Sa!);
            lab.Set("_esp", lab.Esp);
            lab.Set("_espSuite", p.GetEspSuite());
            lab.Set("_v1Phase2Seconds", c.Seconds);
            if (pfs is not null) lab.Set("_pfsGroup", pfs);
            typeof(VpnSession).GetProperty(nameof(VpnSession.AssignedIp))!.SetValue(lab.Session, c.Result.AssignedIp);
            lab.Session.StartV1Clocks(c.Pfs, c.Seconds, lab.Now - age);
            while (g.TryTake(out _)) { }
            return lab;
        }

        private void Set(string f, object v) => typeof(VpnSession).GetField(f, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(Session, v);
        public object? Get(string f) => typeof(VpnSession).GetField(f, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(Session);
        public Task Receive(byte[] m) => (Task)typeof(VpnSession).GetMethod("HandleIkeAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(Session, new object[] { m })!;
        public async Task Pump() { while (Gateway.TryTake(out var m)) await Receive(m); }
        public void ExpectDpd(long n) => Set("_dpdPending", n);
        public void Traffic()
        {
            var gw = new EspSession(FakeV1Gateway.Mirror(Gateway.Keys!));
            Assert.Equal(Ip(4), Esp.Decrypt(gw.Encrypt(Ip(4))));   // su primer paquete cambia la salida
            Assert.Equal(Ip(3), gw.Decrypt(Esp.Encrypt(Ip(3))));
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData(DhGroup.Ecp256)]
    public async Task Client_Renews_Phase2_And_Deletes_The_Old_Keys(DhGroup? pfs)
    {
        var lab = await Lab.CreateAsync(pfs, age: 290_000);
        uint old = lab.Esp.CurrentInboundSpi;
        Assert.False(await lab.Session.MaintainKeysAsync(lab.Now));
        await lab.Pump();
        Assert.Equal(2, lab.Esp.Count);
        Assert.True(lab.Gateway.Confirmed);
        Assert.Equal(old, lab.Esp.CurrentInboundSpi);   // la salida no cambia hasta que el FortiGate use las claves nuevas
        lab.Traffic();
        Assert.NotEqual(old, lab.Esp.CurrentInboundSpi);
        await lab.Session.MaintainKeysAsync(Environment.TickCount64 + 31_000);
        Assert.Equal(1, lab.Esp.Count);
        Assert.Equal(old, Assert.Single(lab.Gateway.DeletedEsp));
        Assert.Null(lab.Session.LastProblem);
    }

    [Fact]
    public async Task Gateway_Renews_Phase2_And_A_Replay_Adds_Nothing()
    {
        var lab = await Lab.CreateAsync();
        byte[] offer = lab.Gateway.StartQuick(EspSuite.Default, DhGroup.Modp2048);
        await lab.Receive(offer);
        Assert.Equal(1, lab.Esp.Count);          // sin confirmación, las claves no se usan
        await lab.Pump();
        Assert.Equal(2, lab.Esp.Count);
        lab.Traffic();
        for (int i = 0; i < 10; i++) await lab.Receive(lab.Gateway.Dpd(36136, (uint)i));
        await lab.Receive(offer);
        Assert.Equal(2, lab.Esp.Count);
        Assert.Equal(10, lab.Gateway.DpdAcks.Count);
    }

    [Fact]
    public async Task Gateway_Renewal_With_Another_Suite_Pfs_Or_Network_Is_Refused()
    {
        async Task Refused(string notice, EspSuite suite, DhGroup? pfs, byte[]? remote = null)
        {
            var lab = await Lab.CreateAsync(pfs: DhGroup.Modp2048);
            await lab.Receive(lab.Gateway.StartQuick(suite, pfs, remote));
            Assert.Contains(notice, lab.Gateway.Log);
            Assert.Equal(1, lab.Esp.Count);
        }
        await Refused("aviso 14", new EspSuite(EncryptionAlgorithm.Aes128Cbc, IntegrityAlgorithm.Sha1), DhGroup.Modp2048);
        await Refused("aviso 14", EspSuite.Default, null);
        await Refused("aviso 18", EspSuite.Default, DhGroup.Modp2048, new byte[] { 4, 0, 0, 0, 10, 9, 0, 0, 255, 255, 0, 0 });
    }

    [Fact]
    public async Task Presence_Check_Accepts_Only_The_Expected_Fresh_Answer()
    {
        var lab = await Lab.CreateAsync();
        lab.ExpectDpd(5);
        await lab.Receive(lab.Gateway.Dpd(36137, 4));
        Assert.Equal(5L, lab.Get("_dpdPending"));
        byte[] good = lab.Gateway.Dpd(36137, 5), forged = (byte[])good.Clone();
        forged[^1] ^= 1;
        await lab.Receive(forged);
        Assert.Equal(5L, lab.Get("_dpdPending"));
        await lab.Receive(good);
        Assert.Equal(-1L, lab.Get("_dpdPending"));
        lab.ExpectDpd(5);
        await lab.Receive(good);
        Assert.Equal(5L, lab.Get("_dpdPending"));   // repetida: no prueba presencia
    }

    [Fact]
    public async Task Close_By_The_Gateway_And_Phase1_Limit()
    {
        var lab = await Lab.CreateAsync();
        await lab.Receive(lab.Gateway.DeleteIke());
        Assert.True(lab.Session.LastProblemIsError);
        Assert.False(lab.Session.CanRetry);                 // decisión del FortiGate: no se insiste

        lab = await Lab.CreateAsync();
        await lab.Receive(lab.Gateway.DeleteEsp(lab.Gateway.Keys!.ResponderSpi));
        Assert.True(lab.Session.LastProblemIsError);

        lab = await Lab.CreateAsync(phase1: 300, age: 290_000);
        Assert.True(await lab.Session.MaintainKeysAsync(lab.Now));
        Assert.True(lab.Session.CanRetry);                  // la reconexión automática repite la autenticación
    }

    [Fact]
    public async Task Gateway_Lifetime_Is_Respected()
    {
        var p = Profile();
        var g = Gateway(p);
        g.Phase2Life = 1800;
        Assert.Equal(1800, (await ConnectAsync(g, p)).Seconds);
    }

    // ---------------------------------------------------------------- perfil

    [Fact]
    public void Profile_Keeps_IkeV2_By_Default_And_Validates_IkeV1()
    {
        var v2 = new VpnProfile { Name = "a", Server = "192.0.2.1", Identity = "u" };
        string json = JsonSerializer.Serialize(v2);
        Assert.DoesNotContain("IkeVersion", json);
        Assert.DoesNotContain("AggressiveMode", json);
        Assert.Null(JsonSerializer.Deserialize<VpnProfile>(json)!.IkeVersion);

        var p = Profile(aggressive: true, dh: DhGroup.Modp1536);
        Assert.Empty(p.Validate());
        var copy = JsonSerializer.Deserialize<VpnProfile>(JsonSerializer.Serialize(p))!.Duplicate(Array.Empty<string>());
        Assert.Equal((1, true, DhGroup.Modp1536), (copy.IkeVersion, copy.AggressiveMode, copy.DhGroup));

        p.Transport = VpnTransport.Auto; Assert.Single(p.Validate()); p.Transport = VpnTransport.Udp;
        p.IkeEncryption = EncryptionAlgorithm.Aes256Gcm; Assert.Single(p.Validate()); p.IkeEncryption = EncryptionAlgorithm.Aes256Cbc;
        p.IkeVersion = 3; Assert.NotEmpty(p.Validate());
        p.IkeVersion = null; Assert.Single(p.Validate());   // DH 5 no se admite con IKEv2
    }
}
