using System;
using System.Collections.Generic;
using System.Linq;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Profiles;

// Credenciales que el usuario escribe una vez al importar, para las conexiones que eligió. FortiClient guarda las suyas
// cifradas y no se intentan leer. Lo que quede vacío no se guarda: la aplicación lo pide al conectar.
public sealed class ImportCredentials
{
    public required IReadOnlySet<Guid> Targets { get; init; }
    public string Identity { get; init; } = "";          // vacío: cada conexión conserva el suyo
    public byte[]? Psk { get; init; }                    // UTF-8
    public byte[]? PasswordUtf16 { get; init; }

    public bool HasSecrets => Psk is not null || PasswordUtf16 is not null;
    public bool AppliesTo(VpnProfile p) => Targets.Contains(p.Id);

    // Escribe el usuario en el perfil y devuelve los secretos que le corresponden
    public (byte[]? Psk, byte[]? PasswordUtf16) ApplyTo(VpnProfile p)
    {
        if (!AppliesTo(p)) return (null, null);
        if (Identity.Length > 0) p.Identity = Identity;
        return (Psk, PasswordUtf16);
    }

    public void Wipe()
    {
        if (Psk is not null) Array.Clear(Psk);
        if (PasswordUtf16 is not null) Array.Clear(PasswordUtf16);
    }

    // Marcadas de entrada solo si todas van al mismo servidor: una contraseña no debe llegar a otro por descuido
    public static bool PreselectAll(IReadOnlyCollection<VpnProfile> profiles) =>
        profiles.Select(p => p.Server.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1;

    // Usuario común a todas las conexiones, o vacío
    public static string CommonIdentity(IReadOnlyCollection<VpnProfile> profiles) =>
        profiles.Select(p => p.Identity.Trim()).Distinct().ToList() is { Count: 1 } one ? one[0] : "";

    // Todo es opcional: lo que quede vacío (usuario, contraseña o PSK) se pide al conectar. Una contraseña XAuth sí
    // necesita usuario; una PSK sola, no. Así, quien no recuerde usuario y contraseña puede importar igual.
    public static List<string> Problems(IEnumerable<VpnProfile> profiles, IReadOnlySet<Guid> targets, string identity, bool hasPassword, bool hasPsk)
    {
        var errors = new List<string>();
        if (targets.Count == 0)
        {
            if (hasPassword || hasPsk || identity.Length > 0)
                errors.Add(Loc.T("Choisis au moins une connexion pour ces identifiants.", "Choose at least one connection for these credentials.",
                                 "Seleccionar al menos una conexión para estas credenciales."));
            return errors;
        }
        if (identity.Length > 0)
            errors.AddRange(new VpnProfile { Name = "x", Server = "192.0.2.1", Identity = identity }.Validate());
        else if (hasPassword && profiles.Any(p => targets.Contains(p.Id) && string.IsNullOrWhiteSpace(p.Identity)))
            errors.Add(Loc.T("Le mot de passe XAuth a besoin d'un identifiant : une des connexions choisies n'en a pas.", "The XAuth password needs a username: one of the chosen connections has none.",
                             "La contraseña (XAuth) necesita un usuario: alguna de las conexiones seleccionadas no lo tiene."));
        return errors;
    }
}
