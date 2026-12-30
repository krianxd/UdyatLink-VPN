using System;
using System.Linq;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using Xunit;

namespace FortiVpnClient.Tests.Profiles;

// El XML de despliegue se relee a sí mismo: exportar un perfil y volver a importarlo conserva lo que el formato traslada.
public class FortiClientExportTests
{
    private static VpnProfile Round(VpnProfile p)
    {
        var r = FortiClientImport.Parse(FortiClientExport.ToXml(p));
        Assert.Empty(r.Skipped);
        return Assert.Single(r.Connections).Profile;
    }

    [Fact]
    public void IkeV2_Profile_Survives_Export_And_Import()
    {
        var p = new VpnProfile
        {
            Name = "Corp VPN",
            Server = "vpn.example.com",
            IkeEncryption = EncryptionAlgorithm.Aes256Cbc,
            IkeHash = IntegrityAlgorithm.Sha384,
            EspEncryption = EncryptionAlgorithm.Aes128Gcm,
            EspIntegrity = IntegrityAlgorithm.Sha256,
            DhGroup = DhGroup.Ecp384,
            Subnets = { "10.20.0.0/16", "192.168.5.0/24" },
        };
        var back = Round(p);
        Assert.Equal("Corp VPN", back.Name);
        Assert.Equal("vpn.example.com", back.Server);
        Assert.NotEqual(1, back.IkeVersion ?? 0);                     // IKEv2
        Assert.Equal(p.IkeEncryption, back.IkeEncryption);
        Assert.Equal(p.IkeHash, back.IkeHash);
        Assert.Equal(p.EspEncryption, back.EspEncryption);
        Assert.Equal(p.EspIntegrity, back.EspIntegrity);
        Assert.Equal(p.DhGroup, back.DhGroup);
        Assert.Equal(new[] { "10.20.0.0/16", "192.168.5.0/24" }, back.Subnets.OrderBy(x => x).ToArray());
    }

    [Fact]
    public void IkeV1_Aggressive_With_LocalId_Survives()
    {
        var p = new VpnProfile
        {
            Name = "Sucursal",
            Server = "203.0.113.9",
            IkeVersion = 1,
            AggressiveMode = true,
            LocalId = "sucursal01",
            DhGroup = DhGroup.Modp2048,
        };
        var back = Round(p);
        Assert.Equal(1, back.IkeVersion);
        Assert.True(back.AggressiveMode);
        Assert.Equal("sucursal01", back.LocalId);
        Assert.Equal(DhGroup.Modp2048, back.DhGroup);
    }

    [Fact]
    public void Full_Tunnel_Round_Trips_As_Empty_Subnets()
    {
        var back = Round(new VpnProfile { Name = "Todo", Server = "198.51.100.4" });
        Assert.Empty(back.Subnets);
    }

    [Fact]
    public void Export_Carries_No_Secrets()
    {
        string xml = FortiClientExport.ToXml(new VpnProfile { Name = "X", Server = "198.51.100.1", IkeVersion = 1, LocalId = "id1" });
        Assert.DoesNotContain("preshared_key", xml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("password", xml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("username", xml, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Several_Profiles_Export_To_One_File()
    {
        var r = FortiClientImport.Parse(FortiClientExport.ToXml(new[]
        {
            new VpnProfile { Name = "A", Server = "198.51.100.1" },
            new VpnProfile { Name = "B", Server = "198.51.100.2", IkeVersion = 1 },
        }));
        Assert.Empty(r.Skipped);
        Assert.Equal(2, r.Connections.Count);
        Assert.Equal(new[] { "A", "B" }, r.Connections.Select(c => c.Profile.Name).OrderBy(x => x).ToArray());
    }
}
