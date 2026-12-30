using FortiVpnClient.App.Settings;
using FortiVpnClient.Core.Theming;
using FortiVpnClient.Core.Updates;

namespace FortiVpnClient.Tests.Branding;

public class BrandTests
{
    public static TheoryData<string> Palettes => new() { "dark", "light" };
    private static CustomPalette Palette(string name) => name == "dark" ? CustomPalette.BrandDark : CustomPalette.BrandLight;

    // ---------------------------------------------------------------- actualizaciones del proyecto de origen

    [Fact]
    public async Task Las_actualizaciones_del_proyecto_de_origen_estan_bloqueadas()
    {
        Assert.False(UpdateChecker.ChannelEnabled);
        Assert.Null(await UpdateChecker.CheckAsync());
        var update = new UpdateInfo(new Version(99, 0, 0), "https://example.com", IsNewer: true, Tag: "v99.0.0", Assets: []);
        await Assert.ThrowsAsync<UpdateInstallException>(() => UpdateInstaller.PrepareAsync(update, null, CancellationToken.None));
    }

    // ---------------------------------------------------------------- paletas de marca

    [Theory, MemberData(nameof(Palettes))]
    public void La_paleta_define_todos_los_colores(string name) =>
        Assert.Equal(CustomPalette.BrushKeys.Order(), Palette(name).Brushes.Keys.Order());

    // WCAG 2.1 AA: 4,5:1 para texto normal, 3:1 para iconos e indicadores
    [Theory, MemberData(nameof(Palettes))]
    public void El_texto_y_los_estados_tienen_contraste(string name)
    {
        var p = Palette(name);
        foreach (var fondo in new[] { "Blush", "Sidebar", "Card", "Surface" })
        {
            foreach (var texto in new[] { "Ink", "InkSoft", "RoseDeep" })
                Assert.True(ThemeColor.Contrast(p[texto], p[fondo]) >= 4.5, $"{texto} sobre {fondo}: {ThemeColor.Contrast(p[texto], p[fondo]):0.00}");
            Assert.True(ThemeColor.Contrast(p["Accent2"], p[fondo]) >= 3, $"Accent2 sobre {fondo}");
        }
        foreach (var fondo in new[] { p.GradientFrom, p.GradientTo, p["Rose"] })
            Assert.True(ThemeColor.Contrast(p["OnAccent"], fondo) >= 4.5, $"OnAccent sobre {fondo}");
        // Icono #0B0F14 dentro del círculo de estado
        foreach (var estado in new[] { "StateOn", "StateBusy", "StateOff", "ErrorBorder" })
            Assert.True(ThemeColor.Contrast(ThemeColor.Parse("#0B0F14"), p[estado]) >= 3, $"icono sobre {estado}");
    }

    // ---------------------------------------------------------------- ajustes existentes

    [Theory]
    [InlineData("Pink", AppTheme.Dark)]
    [InlineData("Madras", AppTheme.Dark)]
    [InlineData("Light", AppTheme.Light)]
    [InlineData("Custom", AppTheme.Custom)]
    [InlineData("System", AppTheme.System)]
    public void Un_archivo_de_ajustes_anterior_se_conserva(string saved, AppTheme expected)
    {
        // « Carnival » ya no existe: se ignora sin perder lo demás
        var s = UserSettings.Parse($$"""{"Language":"fr","Theme":"{{saved}}","CustomAccent":"#123456","CustomDarkBase":true,"Carnival":"On"}""");
        Assert.NotNull(s);
        Assert.Equal(expected, s.Theme);
        Assert.Equal("fr", s.Language);
        Assert.Equal("#123456", s.CustomAccent);
        Assert.True(s.CustomDarkBase);
    }

    [Fact]
    public void El_tema_del_sistema_sigue_la_preferencia()
    {
        var s = new UserSettings { Theme = AppTheme.System };
        Assert.True(s.BuildPalette(systemDark: true).IsDark);
        Assert.False(s.BuildPalette(systemDark: false).IsDark);
        Assert.Same(CustomPalette.BrandDark, new UserSettings().BuildPalette(systemDark: false));
    }

    // Cambiar estos nombres dejaría sin perfiles ni secretos a quien ya usa la aplicación
    [Theory]
    [InlineData("ProfilePrefix", "FortiVpnClient:profil:")]
    [InlineData("PskPrefix", "FortiVpnClient:psk:")]
    [InlineData("EapPrefix", "FortiVpnClient:eap:")]
    [InlineData("VaultUser", "FortiVpnClient")]
    public void Los_identificadores_con_datos_no_cambian(string field, string expected) =>
        Assert.Equal(expected, typeof(Core.Profiles.ProfileStore)
            .GetField(field, System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.GetRawConstantValue());
}
