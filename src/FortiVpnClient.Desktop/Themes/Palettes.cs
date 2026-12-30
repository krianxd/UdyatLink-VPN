using Avalonia;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Styling;
using FortiVpnClient.App.Settings;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.Desktop.Themes;

// Aplica la paleta activa. Los colores se definen una sola vez, en CustomPalette (núcleo), para Windows y Avalonia.
// Son recursos con nombre (DynamicResource): al reemplazarlos cambia toda la interfaz sin volver a crearla.
public static class Palettes
{
    public static bool SystemUsesDark(Application app) =>
        app.PlatformSettings?.GetColorValues().ThemeVariant == PlatformThemeVariant.Dark;

    public static void Apply(Application app, UserSettings settings) => Apply(app, settings.BuildPalette(SystemUsesDark(app)));

    public static void Apply(Application app, CustomPalette p)
    {
        var r = app.Resources;
        foreach (var key in CustomPalette.BrushKeys)
            r[key] = new SolidColorBrush(ToColor(p[key]));
        r["RoseGradient"] = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops = { new GradientStop(ToColor(p.GradientFrom), 0), new GradientStop(ToColor(p.GradientTo), 1) }
        };
        byte alpha = (byte)Math.Round(Math.Clamp(p.ShadowOpacity, 0, 1) * 255);
        r["SoftShadow"] = new BoxShadows(new BoxShadow
        {
            OffsetX = 0, OffsetY = 2, Blur = 18, Spread = 0,
            Color = Color.FromArgb(alpha, p.ShadowColor.R, p.ShadowColor.G, p.ShadowColor.B)
        });
        // Controles estándar (campos, menús) en la misma variante
        app.RequestedThemeVariant = p.IsDark ? ThemeVariant.Dark : ThemeVariant.Light;
    }

    public static Color ToColor(ThemeColor c) => Color.FromRgb(c.R, c.G, c.B);
}
