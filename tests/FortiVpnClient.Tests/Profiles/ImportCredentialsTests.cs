using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// Credenciales escritas una vez al importar. Datos ficticios; las pruebas del almacén están en ProfileStoreTests.
public class ImportCredentialsTests
{
    private static VpnProfile P(string server, string user = "") => new() { Name = server, Server = server, Identity = user };

    [Fact]
    public void Only_Chosen_Connections_Receive_The_Credentials()
    {
        VpnProfile a = P("192.0.2.1", "ana"), b = P("192.0.2.2", "beto");
        var c = new ImportCredentials { Targets = new HashSet<Guid> { a.Id }, Identity = "demo", Psk = new byte[] { 1 }, PasswordUtf16 = new byte[] { 2, 0 } };
        Assert.Equal((c.Psk, c.PasswordUtf16), c.ApplyTo(a));
        Assert.Equal(((byte[]?)null, (byte[]?)null), c.ApplyTo(b));
        Assert.Equal(("demo", "beto"), (a.Identity, b.Identity));
        c.Wipe();
        Assert.All(c.Psk!.Concat(c.PasswordUtf16!), x => Assert.Equal(0, x));
    }

    [Fact]
    public void An_Empty_Username_Keeps_Each_One()
    {
        var a = P("192.0.2.1", "ana");
        new ImportCredentials { Targets = new HashSet<Guid> { a.Id }, Psk = new byte[] { 1 } }.ApplyTo(a);
        Assert.Equal("ana", a.Identity);
    }

    [Fact]
    public void Preselection_And_Common_Username()
    {
        Assert.True(ImportCredentials.PreselectAll(new[] { P("VPN.example.com"), P("vpn.example.com") }));
        Assert.False(ImportCredentials.PreselectAll(new[] { P("192.0.2.1"), P("192.0.2.2") }));
        Assert.Equal("ana", ImportCredentials.CommonIdentity(new[] { P("192.0.2.1", "ana"), P("192.0.2.2", "ana") }));
        Assert.Equal("", ImportCredentials.CommonIdentity(new[] { P("192.0.2.1", "ana"), P("192.0.2.2") }));
    }

    [Fact]
    public void Problems_Are_Reported_Before_Importing()
    {
        VpnProfile a = P("192.0.2.1", "ana"), b = P("192.0.2.2");   // b sin usuario
        var all = new[] { a, b };
        HashSet<Guid> none = new(), first = new() { a.Id }, both = new() { a.Id, b.Id };
        Assert.Empty(ImportCredentials.Problems(all, none, "", hasPassword: false, hasPsk: false));   // importar sin credenciales
        Assert.Single(ImportCredentials.Problems(all, none, "", hasPassword: true, hasPsk: false));   // ¿para cuál?
        Assert.Empty(ImportCredentials.Problems(all, first, "", hasPassword: true, hasPsk: false));   // a tiene usuario
        Assert.Single(ImportCredentials.Problems(all, both, "", hasPassword: true, hasPsk: false));   // a b le falta el usuario
        Assert.Empty(ImportCredentials.Problems(all, both, "", hasPassword: false, hasPsk: true));    // la PSK sola no necesita usuario
        Assert.Empty(ImportCredentials.Problems(all, both, "demo", hasPassword: true, hasPsk: true));
        Assert.Single(ImportCredentials.Problems(all, both, "josé", hasPassword: true, hasPsk: true)); // no admitido por el perfil
    }

    [Fact]
    public void Username_And_Password_Can_Be_Skipped()
    {
        var a = P("192.0.2.1");   // sin usuario
        var targets = new HashSet<Guid> { a.Id };
        Assert.Empty(ImportCredentials.Problems(new[] { a }, targets, "", hasPassword: false, hasPsk: false));   // nada: se importa sin secretos
        Assert.Empty(ImportCredentials.Problems(new[] { a }, targets, "", hasPassword: false, hasPsk: true));    // solo PSK: usuario y contraseña omitidos
        var c = new ImportCredentials { Targets = targets, Psk = new byte[] { 9 } };
        var (psk, pwd) = c.ApplyTo(a);
        Assert.Equal(new byte[] { 9 }, psk);
        Assert.Null(pwd);
        Assert.Equal("", a.Identity);   // queda pendiente: se pedirá al conectar
    }

    [Theory]
    [InlineData("usuario.demo", "usuario.demo", 0)]
    [InlineData("EncX 99887766554433221100", "", 0)]
    [InlineData("josé", "", 1)]
    public void Username_Is_Read_From_The_File_Only_If_Not_Encrypted(string stored, string expected, int warnings)
    {
        var r = FortiClientImport.Parse($@"<forticlient_configuration><vpn><ipsecvpn><connections><connection><name>A</name><ike_settings>
            <version>2</version><server>192.0.2.1</server><authentication_method>Preshared Key</authentication_method><mode_config>1</mode_config>
            <dhgroup>20</dhgroup><auth_data><preshared_key>EncX 00</preshared_key></auth_data><xauth><username>{stored}</username><password>EncX 11</password></xauth>
            <proposals><proposal>AES256|SHA256</proposal></proposals></ike_settings></connection></connections></ipsecvpn></vpn></forticlient_configuration>");
        var c = Assert.Single(r.Connections);
        Assert.Equal(expected, c.Profile.Identity);
        Assert.Equal(warnings, c.Warnings.Count);
    }
}
