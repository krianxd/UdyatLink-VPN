using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics.Drawables;
using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Mobile;

// Base de las pantallas: idioma del teléfono, carpeta privada de perfiles, colores de marca y vistas por código.
// La UI se arma en código (sin layouts XML) y se adapta al ancho del teléfono con pesos y ScrollView.
public abstract class ScreenActivity : Activity
{
    internal const ConfigChanges Rotation = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.SmallestScreenSize
        | ConfigChanges.ScreenLayout | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden;

    private static bool _ready;

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        Tr.I.Language = Java.Util.Locale.Default?.Language switch { "fr" => UiLanguage.Fr, "en" => UiLanguage.En, _ => UiLanguage.Es };
        ApplyTheme(ThemePref.Read(this));   // aplica el tema guardado al abrir (idempotente: no recrea si ya coincide)
        if (_ready) return;
        FileVault.UseAppDirectory(System.IO.Path.Combine(FilesDir!.AbsolutePath, "vault"));
        _ready = true;
    }

    // Aplica el tema elegido en la app sin tocar el del teléfono. Android 12+ (API 31) tiene modo noche por
    // aplicación: el sistema recrea la pantalla y recuerda la elección. En versiones anteriores sigue al sistema.
    // Es idempotente: ponerlo al mismo valor no recrea. Se llama al arrancar (para que persista) y al tocar.
    //   0 = sistema · 1 = claro · 2 = oscuro
    protected void ApplyTheme(int mode)
    {
        if (OperatingSystem.IsAndroidVersionAtLeast(31)
            && GetSystemService(Context.UiModeService) is UiModeManager uim)
        {
            var night = mode switch
            {
                1 => UiNightMode.No,
                2 => UiNightMode.Yes,
                _ => UiNightMode.Auto,
            };
            uim.SetApplicationNightMode((int)night);
        }
    }

    protected int Dp(int value) => (int)Math.Round(value * Resources!.DisplayMetrics!.Density);

    protected Android.Graphics.Color Col(int resId) => new(GetColor(resId));

    // Android 15 dibuja bajo las barras del sistema: la raíz deja ese espacio libre
    protected LinearLayout Root()
    {
        var root = Column();
        root.SetFitsSystemWindows(true);
        root.SetBackgroundColor(Col(Resource.Color.fondo));
        SetContentView(root);
        return root;
    }

    protected LinearLayout Column() => new(this) { Orientation = Android.Widget.Orientation.Vertical };

    // Tarjeta de marca: fondo, borde fino y esquinas redondeadas
    protected LinearLayout Card()
    {
        var c = Column();
        var bg = new GradientDrawable();
        bg.SetColor(GetColor(Resource.Color.tarjeta));
        bg.SetStroke(Dp(1), Col(Resource.Color.borde));
        bg.SetCornerRadius(Dp(14));
        c.Background = bg;
        c.SetPadding(Dp(16), Dp(14), Dp(16), Dp(14));
        return c;
    }

    protected TextView Label(string text, float size = 14, bool bold = false, int top = 12, int colorRes = 0)
    {
        var v = new TextView(this) { Text = text };
        v.SetTextSize(Android.Util.ComplexUnitType.Sp, size);
        if (bold) v.SetTypeface(v.Typeface, Android.Graphics.TypefaceStyle.Bold);
        // Por defecto: tinta normal; los textos de ayuda (pequeños, sin negrita) van en tinta suave
        int color = colorRes != 0 ? colorRes : (size <= 12 && !bold ? Resource.Color.texto_suave : Resource.Color.texto);
        v.SetTextColor(Col(color));
        v.SetPadding(0, Dp(top), 0, Dp(2));
        return v;
    }

    // Botón principal: relleno oro, texto oscuro, esquinas redondeadas
    protected Button PrimaryButton(string text, Action onClick) => StyledButton(text, onClick,
        fill: Resource.Color.acento, textColor: Resource.Color.sobre_acento, stroke: 0, bold: true);

    // Botón secundario: contorno teal sobre fondo transparente
    protected Button SecondaryButton(string text, Action onClick) => StyledButton(text, onClick,
        fill: 0, textColor: Resource.Color.teal, stroke: Resource.Color.teal, bold: false);

    private Button StyledButton(string text, Action onClick, int fill, int textColor, int stroke, bool bold)
    {
        var b = new Button(this) { Text = text };
        b.SetAllCaps(false);
        b.SetTextColor(Col(textColor));
        if (bold) b.SetTypeface(b.Typeface, Android.Graphics.TypefaceStyle.Bold);
        var bg = new GradientDrawable();
        bg.SetColor(fill != 0 ? GetColor(fill) : Android.Graphics.Color.Transparent.ToArgb());
        if (stroke != 0) bg.SetStroke(Dp(1), Col(stroke));
        bg.SetCornerRadius(Dp(14));
        b.Background = bg;
        b.SetMinimumHeight(Dp(48));
        b.Click += (_, _) => onClick();
        return b;
    }

    protected Button MakeButton(string text, Action onClick)
    {
        var b = new Button(this) { Text = text };
        b.SetAllCaps(false);
        b.Click += (_, _) => onClick();
        return b;
    }

    protected void Message(string title, string text) =>
        new AlertDialog.Builder(this).SetTitle(title)!.SetMessage(text)!.SetPositiveButton(Android.Resource.String.Ok, (_, _) => { })!.Show();
}
