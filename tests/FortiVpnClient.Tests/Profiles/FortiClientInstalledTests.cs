using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// Conexiones de un FortiClient instalado y puerto UDP propio. Datos ficticios, solo loopback.
public class FortiClientInstalledTests
{
    private static StoredTunnel T(string name = "Demo", int version = 2, string server = "192.0.2.1", int auth = 1, bool sso = false,
        int transport = 2, int udp = 500, string user = "demo", int dh = 512, (int, int)[]? p1 = null, (int, int)[]? p2 = null) =>
        new(name, version, server, auth, sso, transport, udp, 443, "", user, dh,
            p1 ?? new[] { (32, 256), (128, 256) }, p2 ?? new[] { (32, 256), (128, 1024) }, new[] { ("0.0.0.0", "0.0.0.0"), ("::/0", "::/0") });

    [Fact]
    public void Settings_Are_Read_And_Secrets_Are_Left_To_The_User()
    {
        var c = Assert.Single(FortiClientInstalled.Convert(new[] { T() }).Connections);
        Assert.Empty(c.Warnings);
        var p = c.Profile;
        Assert.Equal(("Demo", "192.0.2.1", "demo", VpnTransport.Auto, 443), (p.Name, p.Server, p.Identity, p.Transport, p.TcpPort));
        Assert.Equal(new IkeSuite(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha256, DhGroup.Ecp384), p.GetIkeSuite());
        Assert.Equal(new EspSuite(EncryptionAlgorithm.Aes256Cbc, IntegrityAlgorithm.Sha512), p.GetEspSuite());
        Assert.Empty(p.Subnets);
        Assert.Null(p.UdpPort);
    }

    [Theory]
    [InlineData(8, DhGroup.Modp2048)]
    [InlineData(512, DhGroup.Ecp384)]
    [InlineData(8 | 4 | 1024, DhGroup.Ecp521)]
    public void Dh_Bits(int bits, DhGroup expected) =>
        Assert.Equal(expected, FortiClientInstalled.Convert(new[] { T(dh: bits) }).Connections.Single().Profile.DhGroup);

    [Fact]
    public void Unsupported_Or_Known_Connections_Are_Skipped_With_A_Reason()
    {
        var r = FortiClientInstalled.Convert(
            new[] { T("v3", version: 3), T("cert", auth: 2), T("saml", sso: true), T("sin servidor", server: ""), T("Repetida") },
            new[] { new VpnProfile { Name = "repetida", Server = "192.0.2.1" } });
        Assert.Empty(r.Connections);
        Assert.Equal(5, r.Skipped.Count);
    }

    [Fact]
    public void IkeV1_Is_Imported_Over_Udp_With_Its_Mode()
    {
        var r = FortiClientInstalled.Convert(new[]
        {
            T("a", version: 1, dh: 4) with { Aggressive = true }, T("b", version: 1, dh: 4 | 8), T("c", version: 1) with { XAuth = false },
            T("d") with { Aggressive = true }
        });
        var p = r.Connections.Select(c => c.Profile).ToList();
        Assert.Equal(new int?[] { 1, 1, 1, null }, p.Select(x => x.IkeVersion));
        Assert.Equal(new bool?[] { true, null, null, null }, p.Select(x => x.AggressiveMode));
        Assert.Equal(new[] { DhGroup.Modp1536, DhGroup.Modp2048, DhGroup.Ecp384, DhGroup.Ecp384 }, p.Select(x => x.DhGroup));
        Assert.Equal(new[] { VpnTransport.Udp, VpnTransport.Udp, VpnTransport.Udp, VpnTransport.Auto }, p.Select(x => x.Transport));
        Assert.Equal(new[] { 1, 0, 1, 0 }, r.Connections.Select(c => c.Warnings.Count));
        Assert.All(p, x => Assert.Empty(x.Validate()));
    }

    [Fact]
    public void Unknown_Values_Are_Reported_And_Encrypted_User_Is_Ignored()
    {
        var c = Assert.Single(FortiClientInstalled.Convert(new[] { T(user: "EncX 0011", dh: 4, p1: new[] { (2, 256) }, p2: new[] { (4096, 256) }) }).Connections);
        Assert.Equal(3, c.Warnings.Count);
        Assert.Equal("", c.Profile.Identity);

        var accent = Assert.Single(FortiClientInstalled.Convert(new[] { T(user: "jos\u00e9") }).Connections);
        Assert.Equal("", accent.Profile.Identity);
        Assert.Single(accent.Warnings);
    }

    [Fact]
    public void Udp_Port_Is_Optional_Validated_And_Kept()
    {
        var p = FortiClientInstalled.Convert(new[] { T(udp: 5000) }).Connections.Single().Profile;
        Assert.Equal(5000, p.UdpPort);
        Assert.Equal(5000, JsonSerializer.Deserialize<VpnProfile>(JsonSerializer.Serialize(p))!.UdpPort);
        Assert.Equal(5000, p.Duplicate(Array.Empty<string>()).UdpPort);
        Assert.Empty(p.Validate());
        foreach (int bad in new[] { 0, 80, 70000 }) { p.UdpPort = bad; Assert.Single(p.Validate()); }
        p.Transport = VpnTransport.Tcp;   // no se usa
        Assert.Empty(p.Validate());
    }

    [Fact]
    public async Task Custom_Udp_Port_Carries_Ike_And_Esp_Without_Moving_To_4500()
    {
        using var gateway = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)gateway.Client.LocalEndPoint!).Port;
        using var channel = new UdpIkeChannel(IPAddress.Loopback, port);
        using var cts = new CancellationTokenSource(5000);

        await channel.SendIkeAsync(new byte[] { 1, 2, 3 });
        var first = await gateway.ReceiveAsync(cts.Token);
        Assert.Equal(new byte[] { 0, 0, 0, 0, 1, 2, 3 }, first.Buffer);

        channel.UseNatTraversalPort();
        Assert.Equal(port, channel.PeerPort);
        channel.SendEsp(new byte[] { 9, 9, 9, 9, 5 });
        Assert.Equal(new byte[] { 9, 9, 9, 9, 5 }, (await gateway.ReceiveAsync(cts.Token)).Buffer);

        await gateway.SendAsync(new byte[] { 0, 0, 0, 0, 7 }, first.RemoteEndPoint, cts.Token);
        var ike = await channel.ReceiveAsync(cts.Token);
        Assert.Equal((IkePacketKind.Ike, (byte)7), (ike.Kind, ike.Data.Single()));
        await gateway.SendAsync(new byte[] { 8, 0, 0, 0, 7 }, first.RemoteEndPoint, cts.Token);
        Assert.Equal(IkePacketKind.Esp, (await channel.ReceiveAsync(cts.Token)).Kind);
    }
}