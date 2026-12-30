using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Xml.Linq;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Core.Profiles;

// Génère un fichier de configuration FortiClient (<forticlient_configuration>) à partir de profils UdyatLink, SANS secrets.
// Pensé pour un déploiement : on l'envoie aux utilisateurs, qui l'importent dans UdyatLink ou dans FortiClient, puis
// chacun saisit sa PSK et son mot de passe. Ni PSK, ni mot de passe, ni identifiant ne figurent dans le fichier.
//
// Repris : serveur, version IKE, mode (v1), ID local (v1), chiffrement Phase 1 et Phase 2, groupe DH, réseaux distants.
// NON repris (l'import FortiClient ne les lit pas) : PFS, durées de vie, transport TCP et ports personnalisés. Les valeurs
// par défaut d'UdyatLink s'appliqueront à l'import. Ce que produit ToXml se relit à l'identique via FortiClientImport.
public static class FortiClientExport
{
    // FortiClient attend .conf (XML). UdyatLink lit aussi ce format.
    public const string FileExtension = ".conf";

    public static string ToXml(VpnProfile profile) => ToXml(new[] { profile });

    public static string ToXml(IEnumerable<VpnProfile> profiles)
    {
        var doc = new XDocument(
            new XDeclaration("1.0", "UTF-8", null),
            new XElement("forticlient_configuration",
                new XElement("vpn",
                    new XElement("ipsecvpn",
                        new XElement("connections", profiles.Select(Connection))))));
        return doc.Declaration + Environment.NewLine + doc;
    }

    private static XElement Connection(VpnProfile p)
    {
        bool v1 = p.IkeVersion == 1;
        var ike = new XElement("ike_settings",
            new XElement("server", p.Server),
            new XElement("authentication_method", "Preshared Key"),
            new XElement("mode_config", "1"),
            new XElement("version", v1 ? "1" : "2"),
            new XElement("dhgroup", ((int)p.DhGroup).ToString(CultureInfo.InvariantCulture)),
            // L'utilisateur s'authentifie (XAuth en v1, EAP en v2) : activé, sans identifiant (chacun saisit le sien).
            new XElement("xauth", new XElement("enabled", "1")),
            Proposals(p.IkeEncryption, p.IkeHash));
        if (v1)
        {
            ike.Add(new XElement("mode", p.AggressiveMode == true ? "aggressive" : "main"));
            if (!string.IsNullOrWhiteSpace(p.LocalId)) ike.Add(new XElement("localid", p.LocalId!.Trim()));
        }

        var ipsec = new XElement("ipsec_settings",
            Proposals(p.EspEncryption, p.EspIntegrity),
            new XElement("remote_networks", Networks(p)));

        return new XElement("connection", new XElement("name", p.Name), ike, ipsec);
    }

    // Une proposition « AES256|SHA256 », relue par FortiClientImport.ParseProposal.
    private static XElement Proposals(EncryptionAlgorithm enc, IntegrityAlgorithm hash) =>
        new("proposals", new XElement("proposal", $"{EncName(enc)}|{HashName(hash)}"));

    private static string EncName(EncryptionAlgorithm e) => e switch
    {
        EncryptionAlgorithm.Aes128Cbc => "AES128",
        EncryptionAlgorithm.Aes192Cbc => "AES192",
        EncryptionAlgorithm.Aes256Cbc => "AES256",
        EncryptionAlgorithm.Aes128Gcm => "AES128GCM",
        EncryptionAlgorithm.Aes256Gcm => "AES256GCM",
        _ => "AES256",
    };

    private static string HashName(IntegrityAlgorithm h) => h switch
    {
        IntegrityAlgorithm.Sha1 => "SHA1",
        IntegrityAlgorithm.Sha256 => "SHA256",
        IntegrityAlgorithm.Sha384 => "SHA384",
        IntegrityAlgorithm.Sha512 => "SHA512",
        _ => "SHA256",
    };

    // <remote_networks> : chaque sous-réseau en <addr>/<mask>. Aucun = tout le trafic (0.0.0.0/0), relu comme « automatique ».
    private static IEnumerable<XElement> Networks(VpnProfile p)
    {
        if (p.Subnets.Count == 0)
            return new[] { Network("0.0.0.0", "0.0.0.0") };
        var nets = new List<XElement>();
        foreach (var cidr in p.Subnets)
        {
            if (!Ipv4Subnet.TryParse(cidr, out var s, out _)) continue;
            var text = s.ToString();                       // « addr/prefix » normalisé
            int slash = text.IndexOf('/');
            string addr = slash >= 0 ? text[..slash] : text;
            int prefix = slash >= 0 && int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : 32;
            nets.Add(Network(addr, Mask(prefix)));
        }
        return nets.Count > 0 ? nets : new List<XElement> { Network("0.0.0.0", "0.0.0.0") };
    }

    private static XElement Network(string addr, string mask) =>
        new("network", new XElement("addr", addr), new XElement("mask", mask));

    // Préfixe CIDR → masque pointé (24 → 255.255.255.0).
    private static string Mask(int prefix)
    {
        prefix = Math.Clamp(prefix, 0, 32);
        uint bits = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
        return new IPAddress(new[] { (byte)(bits >> 24), (byte)(bits >> 16), (byte)(bits >> 8), (byte)bits }).ToString();
    }
}
