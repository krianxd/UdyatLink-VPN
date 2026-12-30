using Android.Content;

namespace FortiVpnClient.Mobile;

// Preferencia de tema de la app, guardada en el teléfono. No toca el tema del sistema.
//   0 = seguir el sistema · 1 = claro · 2 = oscuro
internal static class ThemePref
{
    private const string Prefs = "udyat", Key = "theme";

    public static int Read(Context ctx)
    {
        try { return ctx.GetSharedPreferences(Prefs, FileCreationMode.Private)!.GetInt(Key, 0); }
        catch { return 0; }
    }

    public static void Save(Context ctx, int mode)
    {
        try { ctx.GetSharedPreferences(Prefs, FileCreationMode.Private)!.Edit()!.PutInt(Key, mode)!.Apply(); }
        catch { /* sin preferencias: se queda con el tema del sistema */ }
    }

    public static int Next(int mode) => (mode + 1) % 3;
}
