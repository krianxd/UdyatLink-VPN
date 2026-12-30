using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Android.Security.Keystore;
using FortiVpnClient.Core.Security;
using Java.Security;
using Javax.Crypto;
using Javax.Crypto.Spec;

namespace FortiVpnClient.Mobile;

// Almacén de secretos para Android. Cada entrada es un archivo en la carpeta privada de la app (que otras
// apps no pueden leer) y su contenido va cifrado con una clave AES-256-GCM guardada en el Android Keystore:
// la clave no sale del almacén de claves del sistema (respaldado por hardware cuando el equipo lo tiene).
// Formato del archivo: [12 bytes IV][texto cifrado + etiqueta GCM].
//
// Mismo contrato que el coffre de escritorio (ICredentialStore), así ProfileStore funciona igual en el móvil.
public sealed class KeystoreVault : ICredentialStore
{
    private const string Provider = "AndroidKeyStore";
    private const string Alias = "udyatlink.vault.v1";
    private const string Transformation = "AES/GCM/NoPadding";
    private const string Extension = ".secret";
    private const int IvSize = 12;    // GCM
    private const int TagBits = 128;

    private readonly string _dir;
    private readonly object _lock = new();

    public KeystoreVault(string directory)
    {
        _dir = directory;
        Directory.CreateDirectory(_dir);
    }

    public string DisplayName => Core.Localization.Loc.T("coffre Android (Keystore)", "Android vault (Keystore)", "almacén de Android (Keystore)");

    public void Write(string target, string userName, ReadOnlySpan<byte> secret)
    {
        if (secret.Length > CredentialVault.MaxBlobSize)
            throw new ArgumentException(Core.Localization.Loc.T(
                $"Donnée trop grande pour le coffre ({secret.Length} > {CredentialVault.MaxBlobSize} octets).",
                $"Data too large for the vault ({secret.Length} > {CredentialVault.MaxBlobSize} bytes).",
                $"Dato demasiado grande para el almacén ({secret.Length} > {CredentialVault.MaxBlobSize} bytes)."));

        byte[] plain = secret.ToArray();
        try
        {
            lock (_lock)
            {
                var cipher = Cipher.GetInstance(Transformation);
                cipher.Init(CipherMode.EncryptMode, GetOrCreateKey());
                byte[] iv = cipher.GetIV()!;
                byte[] ct = cipher.DoFinal(plain)!;

                byte[] file = new byte[iv.Length + ct.Length];
                Buffer.BlockCopy(iv, 0, file, 0, iv.Length);
                Buffer.BlockCopy(ct, 0, file, iv.Length, ct.Length);

                string path = PathFor(target);
                string temp = path + ".tmp";
                File.WriteAllBytes(temp, file);
                File.Move(temp, path, overwrite: true);
            }
        }
        finally { Array.Clear(plain); }
    }

    public byte[]? Read(string target)
    {
        string path = PathFor(target);
        if (!File.Exists(path)) return null;
        byte[] file = File.ReadAllBytes(path);
        if (file.Length <= IvSize) return null;

        byte[] iv = new byte[IvSize];
        Buffer.BlockCopy(file, 0, iv, 0, IvSize);
        byte[] ct = new byte[file.Length - IvSize];
        Buffer.BlockCopy(file, IvSize, ct, 0, ct.Length);

        lock (_lock)
        {
            var cipher = Cipher.GetInstance(Transformation);
            cipher.Init(CipherMode.DecryptMode, GetOrCreateKey(), new GCMParameterSpec(TagBits, iv));
            return cipher.DoFinal(ct);
        }
    }

    public bool Exists(string target) => File.Exists(PathFor(target));

    public void Delete(string target)
    {
        string path = PathFor(target);
        if (File.Exists(path)) File.Delete(path);
    }

    public List<string> ListTargets(string prefix)
    {
        if (!Directory.Exists(_dir)) return new List<string>();
        return Directory.EnumerateFiles(_dir, "*" + Extension)
            .Select(f => Uri.UnescapeDataString(Path.GetFileNameWithoutExtension(f)))
            .Where(t => t.StartsWith(prefix, StringComparison.Ordinal))
            .OrderBy(t => t, StringComparer.Ordinal)
            .ToList();
    }

    // Nombre de archivo reversible y sin separadores, como el coffre de escritorio.
    private string PathFor(string target)
    {
        if (string.IsNullOrEmpty(target)) throw new ArgumentException("Entrada de almacén vacía.");
        string name = Uri.EscapeDataString(target);
        if (name.Contains('/') || name.Contains('\\') || name is "." or "..")
            throw new ArgumentException("Nombre de entrada inválido.");
        return Path.Combine(_dir, name + Extension);
    }

    // Clave AES-256-GCM del Android Keystore; se crea la primera vez y queda en el almacén de claves del sistema.
    private static IKey GetOrCreateKey()
    {
        var ks = KeyStore.GetInstance(Provider)!;
        ks.Load(null);
        if (ks.ContainsAlias(Alias))
            return ks.GetKey(Alias, null)!;

        var generator = KeyGenerator.GetInstance(KeyProperties.KeyAlgorithmAes, Provider)!;
        var spec = new KeyGenParameterSpec.Builder(Alias, KeyStorePurpose.Encrypt | KeyStorePurpose.Decrypt)
            .SetBlockModes(KeyProperties.BlockModeGcm)!
            .SetEncryptionPaddings(KeyProperties.EncryptionPaddingNone)!
            .SetKeySize(256)!
            .Build();
        generator.Init(spec);
        return generator.GenerateKey()!;
    }
}
