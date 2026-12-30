using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.Versioning;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using Microsoft.Win32;

namespace FortiVpnClient.Core.Profiles;

// Túnel IPsec tal como lo guarda FortiClient en el registro de Windows. Nunca incluye secretos: AuthKey (PSK) y Pass no
// se leen.
public sealed record StoredTunnel(string Name, int IkeVersion, string Server, int AuthMethod, bool Sso, int Transport,
    int UdpPort, int TcpPort, string LocalId, string User, int DhGroups,
    IReadOnlyList<(int Enc, int Auth)> Phase1, IReadOnlyList<(int Enc, int Auth)> Phase2, IReadOnlyList<(string Addr, string Mask)> Networks,
    bool Aggressive = false, bool XAuth = true);

// Conexiones guardadas en el FortiClient instalado en este equipo (solo lectura, sin elevación).
public static class FortiClientInstalled
{
    private const string TunnelsKey = @"SOFTWARE\Fortinet\FortiClient\IPSec\Tunnels";

    [SupportedOSPlatform("windows")]
    public static IReadOnlyList<StoredTunnel> Read()
    {
        var list = new List<StoredTunnel>();
        using var root = Registry.LocalMachine.OpenSubKey(TunnelsKey);
        if (root is null) return list;
        foreach (string name in root.GetSubKeyNames())
        {
            using var p1 = root.OpenSubKey(name + @"\P1");
            using var p2 = root.OpenSubKey(name + @"\P2");
            if (p1 is null) continue;
            using var mine = Registry.CurrentUser.OpenSubKey($@"{TunnelsKey}\{name}\P1");   // usuario de esta cuenta de Windows
            list.Add(new StoredTunnel(name, Int(p1, "ikeversion"), Text(p1, "RemoteGW"), Int(p1, "AuthMethod"), Int(p1, "sso_enabled") != 0,
                Int(p1, "transport_mode"), Int(p1, "udp_port"), Int(p1, "tcp_port"), Text(p1, "LocalID"),
                mine is null ? "" : Text(mine, "User"), Int(p1, "DHGroup"), Proposals(p1), Proposals(p2), Networks(p2),
                Int(p1, "Aggressive") != 0, Int(p1, "XAuth") != 0));
        }
        return list;
    }

    [SupportedOSPlatform("windows")]
    private static int Int(RegistryKey k, string name) => k.GetValue(name) is int v ? v : 0;

    [SupportedOSPlatform("windows")]
    private static string Text(RegistryKey k, string name) => (k.GetValue(name) as string ?? "").Trim();

    [SupportedOSPlatform("windows")]
    private static List<(int, int)> Proposals(RegistryKey? phase)
    {
        var list = new List<(int, int)>();
        using var root = phase?.OpenSubKey("Proposals");
        foreach (string n in root?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            using var p = root!.OpenSubKey(n);
            if (p is not null) list.Add((Int(p, "Enc"), Int(p, "Auth")));
        }
        return list;
    }

    [SupportedOSPlatform("windows")]
    private static List<(string, string)> Networks(RegistryKey? p2)
    {
        var list = new List<(string, string)>();
        for (int i = 0; p2 is not null && p2.GetValue(i == 0 ? "DIP" : $"DIP{i}") is string addr; i++)
            list.Add((addr.Trim(), Text(p2, i == 0 ? "DMASK" : $"DMASK{i}")));
        return list;
    }

    // Mismo resultado que la importación desde archivo. existing: perfiles ya guardados (mismo nombre y servidor: se omiten).
    public static ImportResult Convert(IEnumerable<StoredTunnel> tunnels, IEnumerable<VpnProfile>? existing = null)
    {
        var known = (existing ?? Enumerable.Empty<VpnProfile>())
            .Select(p => (p.Name.Trim().ToUpperInvariant(), p.Server.Trim().ToUpperInvariant())).ToHashSet();
        var imported = new List<ImportedConnection>();
        var skipped = new List<string>();
        foreach (var t in tunnels)
        {
            string name = FortiClientImport.Trim(t.Name);
            // Varios servidores separados por « ; »: el cliente usa uno solo
            var servers = t.Server.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            string server = servers.FirstOrDefault() ?? "";
            string? reason =
                t.IkeVersion is not (1 or 2) ? Loc.T("version IKE non gérée", "IKE version not supported", "versión de IKE no compatible")
                : t.AuthMethod != 1 ? Loc.T("certificat non géré", "certificate not supported", "certificado no compatible")
                : t.Sso ? Loc.T("SSO / SAML non géré", "SSO / SAML not supported", "SSO / SAML no compatible")
                : known.Contains((name.ToUpperInvariant(), server.ToUpperInvariant())) ? Loc.T("déjà présente", "already present", "ya existe")
                : null;
            if (reason is not null) { skipped.Add($"{name} ({reason})"); continue; }

            var warnings = new List<string>();
            // Solo el usuario legible: FortiClient también puede guardarlo cifrado (« Enc… »)
            string user = t.User.StartsWith("Enc", StringComparison.OrdinalIgnoreCase) ? "" : t.User;
            // Usuario que este cliente no admite: se importa el resto y se pide al conectar
            if (user.Length > VpnProfile.MaxIdentityLength || user.Any(ch => ch > 127 || char.IsControl(ch)))
            {
                user = "";
                warnings.Add(Loc.T("identifiant non repris (caractères non gérés) : à saisir", "username not reused (unsupported characters): enter it", "usuario no importado (caracteres no admitidos): se debe ingresar"));
            }
            var profile = new VpnProfile
            {
                Name = name, Server = server, Identity = user,
                LocalId = t.LocalId.Length == 0 ? null : t.LocalId,
                Transport = t.Transport switch { 1 => VpnTransport.Tcp, 2 => VpnTransport.Auto, _ => VpnTransport.Udp },
                Subnets = FortiClientImport.RemoteNetworks(t.Networks, warnings),
            };
            if (t.IkeVersion == 1)
            {
                (profile.IkeVersion, profile.Transport) = (1, VpnTransport.Udp);
                if (t.Aggressive) profile.AggressiveMode = true;
                if (!t.XAuth) warnings.Add(FortiClientImport.XAuthOff);
            }
            if (t.TcpPort is > 0 and <= 65535) profile.TcpPort = t.TcpPort;
            if (t.UdpPort is not (0 or VpnProfile.DefaultUdpPort)) profile.UdpPort = t.UdpPort;
            if (servers.Length > 1)
                warnings.Add(Loc.T("plusieurs serveurs : seul le premier est repris", "several servers: only the first is used", "varios servidores: solo se usa el primero"));

            if (Pick(t.Phase1) is { } ike) (profile.IkeEncryption, profile.IkeHash) = ike;
            else warnings.Add(NotRecognized("Phase 1", "Fase 1"));
            if (Pick(t.Phase2) is { } esp) (profile.EspEncryption, profile.EspIntegrity) = esp;
            else warnings.Add(NotRecognized("Phase 2", "Fase 2"));
            if (Group(t.DhGroups) is { } dh) profile.DhGroup = dh;
            else if (t.IkeVersion == 1 && (t.DhGroups & 4) != 0)
            {
                profile.DhGroup = DhGroup.Modp1536;
                warnings.Add(FortiClientImport.WeakGroup);
            }
            else warnings.Add(NotRecognized("DH", "DH"));

            var problems = profile.Validate(requireIdentity: false);
            if (problems.Count > 0) { skipped.Add($"{name} ({string.Join(" ", problems)})"); continue; }
            imported.Add(new ImportedConnection(profile, warnings, user.Length > 0));
        }
        return new ImportResult(imported, skipped);
    }

    private static string NotRecognized(string what, string es) =>
        Loc.T($"réglage {what} de FortiClient non reconnu : valeur par défaut gardée, à vérifier", $"FortiClient {what} setting not recognized: default kept, please check",
              $"ajuste de {es} de FortiClient no reconocido: se mantuvo el valor predeterminado, conviene revisarlo");

    // FortiClient guarda cada algoritmo como un bit. Tabla deducida de una instalación real (7.4.3): 512 = DH 20 confirmado
    // contra un FortiGate. Un valor fuera de la tabla no se interpreta: queda una advertencia.
    private static (EncryptionAlgorithm, IntegrityAlgorithm)? Pick(IReadOnlyList<(int Enc, int Auth)> proposals)
    {
        // La propuesta más fuerte de las ofrecidas: el FortiGate acepta alguna de ellas, pero no se sabe cuál
        return proposals.Select(p => (Enc: Encryption(p.Enc), Hash: Hash(p.Auth))).Where(p => p.Enc is not null && p.Hash is not null)
            .OrderByDescending(p => CryptoAlgorithms.KeyBits(p.Enc!.Value)).ThenByDescending(p => CryptoAlgorithms.HashLength(p.Hash!.Value))
            .Select(p => ((EncryptionAlgorithm, IntegrityAlgorithm)?)(p.Enc!.Value, p.Hash!.Value)).FirstOrDefault();
    }

    private static EncryptionAlgorithm? Encryption(int bit) => bit switch
    {
        32 => EncryptionAlgorithm.Aes128Cbc, 64 => EncryptionAlgorithm.Aes192Cbc, 128 => EncryptionAlgorithm.Aes256Cbc, _ => null
    };

    private static IntegrityAlgorithm? Hash(int bit) => bit switch
    {
        16 => IntegrityAlgorithm.Sha1, 256 => IntegrityAlgorithm.Sha256, 512 => IntegrityAlgorithm.Sha384, 1024 => IntegrityAlgorithm.Sha512, _ => null
    };

    // 1, 2 y 4: DH 1, 2 y 5 (los dos primeros no son compatibles; DH 5, solo con IKEv1); desde 8, DH 14 a 21 en orden. Preferencia: 21, 20 y luego el mayor.
    private static DhGroup? Group(int bits)
    {
        var groups = Enumerable.Range(0, 8).Where(i => (bits & (8 << i)) != 0).Select(i => (DhGroup)(14 + i)).Where(Enum.IsDefined).ToList();
        return groups.Count == 0 ? null : groups.Max();
    }
}