using System;
using System.Collections.Generic;

namespace FortiVpnClient.Core.Security;

// Almacén propio instalable (p.ej. Android Keystore), que reemplaza el backend por sistema.
// Mismo contrato que CredentialVault: una entrada por nombre (target), secreto en bytes.
public interface ICredentialStore
{
    void Write(string target, string userName, ReadOnlySpan<byte> secret);
    byte[]? Read(string target);
    bool Exists(string target);
    void Delete(string target);
    List<string> ListTargets(string prefix);
    string DisplayName { get; }
}

// Coffre des profils et des secrets, selon le système :
//  - Windows : Gestionnaire d'identification (chiffré par Windows pour le compte courant) ;
//  - Linux : fichiers réservés à root dans /etc/fortivpnclient/vault (comme /etc/wireguard) ;
//  - un almacén instalado con Use() (Android: Keystore) tiene prioridad sobre lo anterior.
public static class CredentialVault
{
    public const int MaxBlobSize = 5 * 512;   // limite Windows, appliquée partout pour garder le même comportement

    private static ICredentialStore? _store;

    // Instala un almacén propio. Llamar una sola vez al iniciar, antes de cualquier acceso al coffre.
    public static void Use(ICredentialStore store) => _store = store ?? throw new ArgumentNullException(nameof(store));

    public static void Write(string target, string userName, ReadOnlySpan<byte> secret)
    {
        if (_store is not null) _store.Write(target, userName, secret);
        else if (OperatingSystem.IsWindows()) WindowsCredentialVault.Write(target, userName, secret);
        else FileVault.Machine.Write(target, secret);
    }

    public static byte[]? Read(string target) =>
        _store is not null ? _store.Read(target)
        : OperatingSystem.IsWindows() ? WindowsCredentialVault.Read(target) : FileVault.Machine.Read(target);

    public static bool Exists(string target) =>
        _store is not null ? _store.Exists(target)
        : OperatingSystem.IsWindows() ? WindowsCredentialVault.Exists(target) : FileVault.Machine.Exists(target);

    public static void Delete(string target)
    {
        if (_store is not null) _store.Delete(target);
        else if (OperatingSystem.IsWindows()) WindowsCredentialVault.Delete(target);
        else FileVault.Machine.Delete(target);
    }

    public static List<string> ListTargets(string prefix) =>
        _store is not null ? _store.ListTargets(prefix)
        : OperatingSystem.IsWindows() ? WindowsCredentialVault.ListTargets(prefix) : FileVault.Machine.ListTargets(prefix);

    // Nom du coffre pour les messages
    public static string DisplayName =>
        _store is not null ? _store.DisplayName
        : OperatingSystem.IsWindows()
            ? Localization.Loc.T("coffre Windows", "Windows vault")
            : FileVault.SystemDirectory;
}
