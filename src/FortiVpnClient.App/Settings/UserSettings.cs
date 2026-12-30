using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.App.Settings;

// Custom : couleurs choisies par l'utilisateur (CustomAccent, CustomDarkBase, CustomTint)
// Pink y Madras son temas del proyecto de origen: se conservan para poder leer ajustes antiguos (ver Load).
public enum AppTheme { Pink, Dark, Light, Custom, Madras, System }

// Préférences de l'utilisateur (langue, thème, mises à jour). Aucun secret ni aucune donnée de connexion :
// fichier simple dans %AppData%\FortiVpnClient\settings.json.
public sealed class UserSettings
{
    public string Language { get; set; } = "es";
    public AppTheme Theme { get; set; } = AppTheme.Dark;

    // Thème « Personnalisé » (absents d'un ancien fichier : accent violet, base claire, pas de teinte).
    // Couleurs en « #RRGGBB » ; une valeur invalide est remplacée par la valeur par défaut à l'affichage.
    public string CustomAccent { get; set; } = CustomPalette.DefaultAccent;
    public bool CustomDarkBase { get; set; }
    public string? CustomTint { get; set; }

    public CustomPalette BuildCustomPalette() => CustomPalette.FromSettings(CustomAccent, CustomDarkBase, CustomTint);

    // Paleta que corresponde al tema elegido; systemDark: preferencia actual del sistema operativo
    public CustomPalette BuildPalette(bool systemDark) => Theme switch
    {
        AppTheme.Custom => BuildCustomPalette(),
        AppTheme.Light => CustomPalette.BrandLight,
        AppTheme.System when !systemDark => CustomPalette.BrandLight,
        _ => CustomPalette.BrandDark
    };

    // Vérification automatique des mises à jour. Desactivada en el piloto: el canal es el del proyecto de origen y su
    // instalador reemplazaría esta versión adaptada.
    public bool CheckForUpdates { get; set; }

    // Dernière version déjà signalée par une notification (« 1.3.0 ») : pas de rappel toutes les 24 h
    public string? LastNotifiedVersion { get; set; }

    // Thème écrit en toutes lettres (« Dark ») : fichier lisible et modifiable à la main
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FortiVpnClient", "settings.json");

    public static UserSettings Load()
    {
        try
        {
            if (File.Exists(FilePath) && Parse(File.ReadAllText(FilePath)) is { } s) return s;
        }
        catch (Exception) { /* fichier illisible : valeurs par défaut */ }
        return new UserSettings();
    }

    // null: contenido sin ajustes válidos. Los temas del proyecto de origen pasan al oscuro de UdyatLink.
    internal static UserSettings? Parse(string json)
    {
        var s = JsonSerializer.Deserialize<UserSettings>(json, Json);
        if (s is null || !Enum.IsDefined(s.Theme)) return null;
        if (s.Theme is AppTheme.Pink or AppTheme.Madras) s.Theme = AppTheme.Dark;
        return s;
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Json));
        }
        catch (Exception) { /* préférence non enregistrée : sans gravité */ }
    }
}
