using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Xml.Linq;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Profiles;

// Une connexion lue dans un export FortiClient : le profil prérempli, et ce qu'il faut savoir.
// Les secrets (PSK, mot de passe) ne sont PAS repris : FortiClient les chiffre avec une clé qu'il garde pour lui,
// et ce programme n'essaie pas de les lire. L'utilisateur les saisit (voir ImportCredentials). L'identifiant est
// repris seulement s'il n'est pas chiffré. Tout le reste — serveur, chiffrement, réseaux — est repris automatiquement.
public sealed record ImportedConnection(VpnProfile Profile, IReadOnlyList<string> Warnings, bool HadUsername);

public sealed record ImportResult(IReadOnlyList<ImportedConnection> Connections, IReadOnlyList<string> Skipped);

// Ce qui manque à une connexion pour pouvoir se connecter (après import : souvent les trois)
public sealed record MissingSecrets(bool Identity, bool Psk, bool Password)
{
    public bool Any => Identity || Psk || Password;
}

// Lecture d'un fichier de configuration FortiClient (.conf / XML) : connexions IPsec IKEv2 et IKEv1.
public static class FortiClientImport
{
    public static ImportResult Parse(string xml)
    {
        XDocument doc;
        try { doc = XDocument.Parse(xml); }
        catch (Exception ex)
        {
            throw new FormatException(Loc.T($"Fichier illisible (XML invalide) : {ex.Message}", $"Unreadable file (invalid XML): {ex.Message}"));
        }

        var root = doc.Root;
        if (root is null || root.Name.LocalName != "forticlient_configuration")
            throw new FormatException(Loc.T("Ce n'est pas un export de configuration FortiClient.", "This is not a FortiClient configuration export."));

        // Connexions IPsec : <forticlient_configuration><vpn><ipsecvpn><connections><connection>
        var connections = doc.Descendants("ipsecvpn").Descendants("connection").ToList();

        var imported = new List<ImportedConnection>();
        var skipped = new List<string>();

        // Connexions SSL-VPN : non gérées (ce client fait de l'IPsec). On les signale sans les importer.
        foreach (var ssl in doc.Descendants("sslvpn").Descendants("connection"))
        {
            string n = Trim((string?)ssl.Element("name") ?? "");
            if (n.Length > 0) skipped.Add($"{n} ({Loc.T("SSL-VPN, non géré", "SSL-VPN, not supported")})");
        }

        if (connections.Count == 0)
            throw new FormatException(skipped.Count > 0
                ? Loc.T($"Ce fichier ne contient que des connexions SSL-VPN ({skipped.Count}), non gérées par ce client (IPsec uniquement).",
                        $"This file only contains SSL-VPN connections ({skipped.Count}), not supported by this client (IPsec only).")
                : Loc.T("Aucune connexion IPsec dans ce fichier.", "No IPsec connection in this file."));

        foreach (var c in connections)
        {
            string name = (string?)c.Element("name") ?? "";
            var ike = c.Element("ike_settings");
            if (ike is null) { skipped.Add($"{Trim(name)} ({Loc.T("sans paramètres IKE", "no IKE settings")})"); continue; }

            // Sin versión: FortiClient usa IKEv1 (guía de referencia XML)
            string version = ((string?)ike.Element("version") ?? "").Trim() is { Length: > 0 } v ? v : "1";
            if (version is not ("1" or "2"))
            {
                skipped.Add($"{Trim(name)} (IKEv{version} {Loc.T("non géré", "not supported")})");
                continue;
            }

            string server = ((string?)ike.Element("server") ?? "").Trim();
            string authMethod = ((string?)ike.Element("authentication_method") ?? "").Trim();

            var warnings = new List<string>();
            var profile = new VpnProfile
            {
                Name = Trim(name),
                Server = server,
                Identity = ReadUser(ike, warnings),
                Subnets = ReadRemoteNetworks(c, warnings)
            };

            if (version == "1")
            {
                profile.IkeVersion = 1;
                // <mode>: aggressive o main. Sin valor reconocible queda Main, el más seguro, y se avisa
                string mode = ((string?)ike.Element("mode") ?? "").Trim();
                if (mode.Equals("aggressive", StringComparison.OrdinalIgnoreCase)) profile.AggressiveMode = true;
                else if (!mode.Equals("main", StringComparison.OrdinalIgnoreCase)) warnings.Add(ModeNotFound);
                if (((string?)ike.Element("xauth")?.Element("enabled") ?? "").Trim() == "0") warnings.Add(XAuthOff);
                string localId = ((string?)ike.Element("localid") ?? "").Trim();
                if (localId.Length > 0) profile.LocalId = localId;
            }

            // Authentification : notre client fait PSK + identifiant/mot de passe (EAP)
            if (!authMethod.Equals("Preshared Key", StringComparison.OrdinalIgnoreCase) && authMethod.Length > 0)
                warnings.Add(Loc.T($"méthode d'authentification « {authMethod} » : ce client utilise une clé pré-partagée (PSK) + identifiant/mot de passe",
                                   $"authentication method \"{authMethod}\": this client uses a pre-shared key (PSK) + username/password"));

            // Chiffrement : repris du fichier quand ce client sait le faire (sinon valeurs par défaut)
            ApplyProposals(profile, ike, c, warnings);
            ApplyDhGroup(profile, ike, warnings);

            if (((string?)ike.Element("mode_config") ?? "").Trim() == "0")
                warnings.Add(Loc.T("le « Config Mode » n'était pas activé : ce client en a besoin (adresse IP fournie par le FortiGate)",
                                   "\"Config Mode\" was not enabled: this client needs it (IP address provided by the FortiGate)"));

            // Encapsulation : ce fichier n'indique pas de TCP ; UDP par défaut. Si la connexion ne passe pas,
            // l'utilisateur peut basculer en TCP dans la fiche.
            profile.Transport = VpnTransport.Udp;

            bool hadUsername = ike.Element("xauth")?.Element("username")?.Value.StartsWith("EncX", StringComparison.OrdinalIgnoreCase) == true;

            var problems = profile.Validate();
            if (problems.Any(p => p.Contains("serveur", StringComparison.OrdinalIgnoreCase) || p.Contains("server", StringComparison.OrdinalIgnoreCase)
                || p.Contains("servidor", StringComparison.OrdinalIgnoreCase)))
            {
                skipped.Add($"{Trim(name)} ({Loc.T("serveur absent ou invalide", "server missing or invalid")})");
                continue;
            }
            imported.Add(new ImportedConnection(profile, warnings, hadUsername));
        }

        return new ImportResult(imported, skipped);
    }

    // <xauth><username> : souvent chiffré (« Enc... »), donc laissé vide
    private static string ReadUser(XElement ike, List<string> warnings)
    {
        string user = ((string?)ike.Element("xauth")?.Element("username") ?? "").Trim();
        if (user.Length == 0 || user.StartsWith("Enc", StringComparison.OrdinalIgnoreCase)) return "";
        if (user.Length <= VpnProfile.MaxIdentityLength && !user.Any(ch => ch > 127 || char.IsControl(ch))) return user;
        warnings.Add(Loc.T("identifiant non repris (caractères non gérés) : à saisir", "username not reused (unsupported characters): enter it", "usuario no importado (caracteres no admitidos): se debe ingresar"));
        return "";
    }

    private static string ModeNotFound => Loc.T("mode IKEv1 absent du fichier : mode principal gardé, à vérifier", "IKEv1 mode missing from the file: main mode kept, please check",
                                                "el archivo no indica el modo IKEv1: se dejó el modo principal, conviene revisarlo");
    internal static string XAuthOff => Loc.T("XAuth n'était pas activé : ce client en a besoin en IKEv1", "XAuth was not enabled: this client needs it with IKEv1",
                                             "XAuth no estaba habilitado: este cliente lo necesita en IKEv1");
    internal static string WeakGroup => Loc.T("groupe DH 5 repris (faible) : passe le FortiGate au groupe 14 ou plus dès que possible", "DH group 5 kept (weak): move the FortiGate to group 14 or higher as soon as possible",
                                              "se mantuvo el grupo DH 5 (débil): conviene cambiar el FortiGate al grupo 14 o superior");

    // <ipsec_settings><remote_networks><network><addr>/<mask>. 0.0.0.0/0 = tout → automatique (liste vide).
    // IPv6 ignoré. Les réseaux précis deviennent des routes (notation CIDR).
    private static List<string> ReadRemoteNetworks(XElement connection, List<string> warnings) =>
        RemoteNetworks((connection.Element("ipsec_settings")?.Element("remote_networks")?.Elements("network") ?? Enumerable.Empty<XElement>())
            .Select(net => (((string?)net.Element("addr") ?? "").Trim(), ((string?)net.Element("mask") ?? "").Trim())), warnings);

    internal static List<string> RemoteNetworks(IEnumerable<(string Addr, string Mask)> networks, List<string> warnings)
    {
        var subnets = new List<string>();
        foreach (var (addr, mask) in networks)
        {
            if (addr.Contains(':') || mask.Contains(':')) continue;   // IPv6 : non transporté
            if (!IPAddress.TryParse(addr, out var a) || a.AddressFamily != AddressFamily.InterNetwork) continue;
            if (!TryMaskToPrefix(mask, out int prefix)) { warnings.Add(Loc.T($"réseau {addr}/{mask} ignoré (masque non géré)", $"network {addr}/{mask} ignored (unsupported mask)")); continue; }
            if (addr == "0.0.0.0" && prefix == 0) continue;   // tout le trafic → automatique
            if (Ipv4Subnet.TryParse($"{addr}/{prefix}", out var s, out _)) subnets.Add(s.ToString());
        }
        return subnets;
    }

    private static bool TryMaskToPrefix(string mask, out int prefix)
    {
        prefix = 0;
        if (!IPAddress.TryParse(mask, out var m) || m.AddressFamily != AddressFamily.InterNetwork) return false;
        uint bits = BitConverter.ToUInt32(m.GetAddressBytes().Reverse().ToArray());
        // Masque contigu uniquement (255.255.255.0...)
        uint z = ~bits;
        if ((z & (z + 1)) != 0) return false;
        prefix = System.Numerics.BitOperations.PopCount(bits);
        return true;
    }

    // Propositions FortiClient « AES256|SHA256 », « AES128GCM|PRFSHA384 »... (ordre = préférence).
    // Phase 1 (<ike>) et Phase 2 (<ipsec_settings>) : la première proposition que ce client sait faire
    // est reprise dans le profil. Avertit si aucune ne convient (valeurs par défaut gardées).
    private static void ApplyProposals(VpnProfile profile, XElement ike, XElement connection, List<string> warnings)
    {
        static List<string> Read(XElement? parent) =>
            parent?.Element("proposals")?.Elements("proposal").Select(p => p.Value.Trim()).Where(p => p.Length > 0).ToList()
            ?? new List<string>();

        var phase1 = Read(ike);
        if (phase1.Count > 0)
        {
            var match = phase1.Select(ParseProposal).FirstOrDefault(p => p is not null);
            if (match is { } m) { profile.IkeEncryption = m.Enc; profile.IkeHash = m.Hash; }
            else warnings.Add(Loc.T($"chiffrement Phase 1 du FortiGate ({string.Join(", ", phase1)}) non géré : AES-256 / SHA-256 gardés",
                                    $"FortiGate Phase 1 encryption ({string.Join(", ", phase1)}) not supported: AES-256 / SHA-256 kept"));
        }

        var phase2 = Read(connection.Element("ipsec_settings"));
        if (phase2.Count > 0)
        {
            var match = phase2.Select(ParseProposal).FirstOrDefault(p => p is not null);
            if (match is { } m) { profile.EspEncryption = m.Enc; profile.EspIntegrity = m.Hash; }
            else warnings.Add(Loc.T($"chiffrement Phase 2 du FortiGate ({string.Join(", ", phase2)}) non géré : AES-256 / SHA-256 gardés",
                                    $"FortiGate Phase 2 encryption ({string.Join(", ", phase2)}) not supported: AES-256 / SHA-256 kept"));
        }
    }

    internal static (EncryptionAlgorithm Enc, IntegrityAlgorithm Hash)? ParseProposal(string proposal)
    {
        var parts = proposal.ToUpperInvariant().Replace("-", "").Split('|', StringSplitOptions.TrimEntries);
        if (parts.Length < 1) return null;
        EncryptionAlgorithm? enc = parts[0] switch
        {
            "AES128" => EncryptionAlgorithm.Aes128Cbc,
            "AES192" => EncryptionAlgorithm.Aes192Cbc,
            "AES256" => EncryptionAlgorithm.Aes256Cbc,
            "AES128GCM" => EncryptionAlgorithm.Aes128Gcm,
            "AES256GCM" => EncryptionAlgorithm.Aes256Gcm,
            _ => null,
        };
        if (enc is null) return null;
        string h = parts.Length > 1 ? parts[1] : "";
        if (h.StartsWith("PRF")) h = h[3..];
        IntegrityAlgorithm? hash = h switch
        {
            "SHA1" => IntegrityAlgorithm.Sha1,
            "SHA256" => IntegrityAlgorithm.Sha256,
            "SHA384" => IntegrityAlgorithm.Sha384,
            "SHA512" => IntegrityAlgorithm.Sha512,
            "" when CryptoAlgorithms.IsAead(enc.Value) => IntegrityAlgorithm.Sha256,
            _ => null,
        };
        return hash is null ? null : (enc.Value, hash.Value);
    }

    // DH group FortiClient « 20;21; » ou « 20 » : 21 s'il y est, sinon 20, sinon le premier groupe géré
    private static void ApplyDhGroup(VpnProfile profile, XElement ike, List<string> warnings)
    {
        var groups = (((string?)ike.Element("dhgroup")) ?? "")
            .Split(new[] { ';', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        if (groups.Count == 0) return;
        var supported = groups
            .Select(g => int.TryParse(g, NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : -1)
            .Where(n => Enum.IsDefined(typeof(DhGroup), n)).Select(n => (DhGroup)n)
            .Where(g => g != DhGroup.Modp1536).ToList();
        if (supported.Count == 0 && profile.IkeVersion == 1 && groups.Contains("5"))   // el más débil, solo si no hay otro
        {
            profile.DhGroup = DhGroup.Modp1536;
            warnings.Add(WeakGroup);
            return;
        }
        if (supported.Count == 0)
            warnings.Add(Loc.T($"groupe DH du FortiGate ({string.Join(", ", groups)}) non géré : groupe 21 gardé",
                               $"FortiGate DH group ({string.Join(", ", groups)}) not supported: group 21 kept"));
        else
            profile.DhGroup = supported.Contains(DhGroup.Ecp521) ? DhGroup.Ecp521
                : supported.Contains(DhGroup.Ecp384) ? DhGroup.Ecp384 : supported[0];
    }

    // Nom repris du fichier : caractères de contrôle ou d'inversion d'écriture retirés (refusés par VpnProfile.Validate)
    internal static string Trim(string name)
    {
        name = new string(name.Where(c => !VpnProfile.IsUnsafeNameChar(c)).ToArray()).Trim();
        return name.Length > VpnProfile.MaxNameLength ? name[..VpnProfile.MaxNameLength] : name;
    }
}
