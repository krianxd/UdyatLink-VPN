using FortiVpnClient.Core.Localization;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Core.Profiles;

public enum VpnTransport { Udp = 0, Tcp = 1, Auto = 2 }

// Profil de connexion. Ne contient AUCUN secret : la PSK et le mot de passe sont dans des entrées
// séparées du coffre Windows. Le profil lui-même (serveur compris) est aussi stocké dans le coffre.
public sealed class VpnProfile : IJsonOnDeserializing
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Server { get; set; } = "";       // IP ou nom DNS du FortiGate
    public string Identity { get; set; } = "";     // identifiant IKE et EAP
    public List<string> Subnets { get; set; } = new();   // réseaux distants, notation CIDR. Vide = automatique

    // Identidad IKE (IDi, « peerid » del FortiGate) cuando difiere del usuario EAP. null = se usa Identity,
    // como en los perfiles anteriores (ausente del JSON).
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LocalId { get; set; }

    public string GetIkeId() => string.IsNullOrWhiteSpace(LocalId) ? Identity : LocalId.Trim();

    // Versión de IKE: null = IKEv2, como en los perfiles anteriores. 1 = IKEv1 con PSK y XAuth, solo por UDP.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? IkeVersion { get; set; }
    // Solo IKEv1. null o false = Main Mode; true = Aggressive Mode (el hash de la PSK viaja sin cifrar)
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? AggressiveMode { get; set; }

    // Encapsulation : UDP 500/4500 (classique), TCP (« IPsec over TCP » du FortiGate), ou Auto (UDP puis TCP)
    public VpnTransport Transport { get; set; } = VpnTransport.Udp;
    public int TcpPort { get; set; } = DefaultTcpPort;   // doit correspondre à « ike-tcp-port » du FortiGate
    public const int DefaultTcpPort = 443;

    // Puerto UDP propio (« ike-port » del FortiGate, 1024 a 65535). null = 500 y luego 4500, como en los perfiles anteriores.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? UdpPort { get; set; }
    public const int DefaultUdpPort = 500;

    // Algorithmes (doivent correspondre à la Phase 1 / Phase 2 du FortiGate). Par défaut : AES-256-CBC /
    // SHA-256, tunnel AES-256-CBC / SHA-256, et DH 21 pour une nouvelle connexion (voir DefaultDhGroup).
    public EncryptionAlgorithm IkeEncryption { get; set; } = IkeSuite.Default.Encryption;
    public IntegrityAlgorithm IkeHash { get; set; } = IkeSuite.Default.Hash;
    public DhGroup DhGroup { get; set; } = DefaultDhGroup;

    // Nouvelles connexions : DH 21 (ECP-521). Un profil enregistré avant le choix des algorithmes (champ
    // DhGroup absent du JSON : coffre, export .fvpn, ancienne application) garde DH 20, le seul groupe utilisé
    // jusque-là : sa connexion continue de marcher sans rien changer au FortiGate.
    public const DhGroup DefaultDhGroup = DhGroup.Ecp521;
    void IJsonOnDeserializing.OnDeserializing() => DhGroup = IkeSuite.Default.Group;

    public EncryptionAlgorithm EspEncryption { get; set; } = EspSuite.Default.Encryption;
    public IntegrityAlgorithm EspIntegrity { get; set; } = EspSuite.Default.Integrity;

    // PFS al renovar la fase 2. null = lo que proponga el FortiGate; un grupo = se exige ese grupo y se rechaza
    // cualquier renovación sin él.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DhGroup? PfsGroup { get; set; }

    // Duración de las claves en segundos (« keylife » y « keylifeseconds » del FortiGate). null = decide el FortiGate; un valor
    // = el cliente renueva antes de ese límite y nunca usa las claves después.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Phase1Lifetime { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Phase2Lifetime { get; set; }

    public IkeSuite GetIkeSuite() => new(IkeEncryption, IkeHash, DhGroup);
    public EspSuite GetEspSuite() => new(EspEncryption, EspIntegrity);

    // Linux (coffre du service) : compte propriétaire, fixé par le service à la création ou à l'import
    // (« uid:1000 »). null = connexion partagée (créée avant cette règle, ou en root par la commande fortivpn) :
    // tout membre du groupe peut s'y connecter, seul root peut la modifier, l'exporter ou la supprimer.
    // Jamais pris dans un message de l'application ni dans un fichier importé. Absent du JSON si null
    // (anciens profils inchangés).
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Owner { get; set; }

    // Méthode (et non propriété) : ne doit pas être sérialisée dans le coffre
    public IReadOnlyList<Ipv4Subnet> GetSubnets() => Subnets.Select(Ipv4Subnet.Parse).ToList();

    public override string ToString() => Name;

    // Copie (export .fvpn : sans propriétaire, propre à cet ordinateur)
    public VpnProfile CopyWithoutOwner() => new()
    {
        Id = Id, Name = Name, Server = Server, Identity = Identity, Subnets = Subnets.ToList(),
        Transport = Transport, TcpPort = TcpPort, UdpPort = UdpPort, Owner = null,
        IkeEncryption = IkeEncryption, IkeHash = IkeHash, DhGroup = DhGroup,
        EspEncryption = EspEncryption, EspIntegrity = EspIntegrity, LocalId = LocalId, PfsGroup = PfsGroup,
        Phase1Lifetime = Phase1Lifetime, Phase2Lifetime = Phase2Lifetime, IkeVersion = IkeVersion, AggressiveMode = AggressiveMode
    };

    // Copia para « Duplicar »: mismos ajustes técnicos, otro Id, nombre libre y lista de redes propia. Sin propietario
    // ni usuario. Los secretos y la huella del gateway se guardan por Id, así que la copia tampoco los hereda.
    public VpnProfile Duplicate(IEnumerable<string> existingNames)
    {
        var copy = CopyWithoutOwner();
        copy.Id = Guid.NewGuid();
        copy.Identity = "";
        var taken = new HashSet<string>(existingNames.Select(n => n.Trim()), StringComparer.CurrentCultureIgnoreCase) { Name.Trim() };
        string word = Loc.T("copie", "copy", "copia");
        for (int i = 1; ; i++)
        {
            string suffix = i == 1 ? $" ({word})" : $" ({word} {i})";
            string stem = Name.Trim();
            if (stem.Length + suffix.Length > MaxNameLength) stem = stem[..(MaxNameLength - suffix.Length)].TrimEnd();
            if (stem.Length > 0 && char.IsHighSurrogate(stem[^1])) stem = stem[..^1];   // no cortar un emoji
            copy.Name = stem + suffix;
            if (!taken.Contains(copy.Name)) return copy;
        }
    }

    // Serveur ou identifiant différents : la PSK et le mot de passe enregistrés ne doivent pas suivre
    // (ils partiraient vers un autre serveur, ou serviraient à un autre compte)
    public static bool SecretsTargetChanged(VpnProfile before, VpnProfile after) =>
        !string.Equals(before.Server.Trim(), after.Server.Trim(), StringComparison.OrdinalIgnoreCase)
        || !string.Equals(before.Identity.Trim(), after.Identity.Trim(), StringComparison.OrdinalIgnoreCase);

    public const int MaxNameLength = 64;
    public const int MaxIdentityLength = 128;   // même limite que l'identifiant saisi pour une seule connexion (VpnHost)
    public const int MaxServerLength = 253;     // nom DNS complet
    public const int MaxSubnets = 128;

    // Caractère de contrôle (C0, DEL, C1 : ESC des séquences ANSI, retours à la ligne...) ou de mise en forme
    // bidirectionnelle (U+200E/F, U+202A–U+202E, U+2066–U+2069)
    public static bool IsUnsafeNameChar(char c) =>
        char.IsControl(c) || c is '\u200E' or '\u200F' or (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069');

    // Vérifie le profil avant enregistrement. Renvoie la liste des problèmes (vide si tout va bien).
    // requireIdentity = false : import d'une connexion à compléter (identifiant saisi plus tard).
    public List<string> Validate(bool requireIdentity = true)
    {
        var errors = new List<string>();
        // Nom : affiché dans le journal, le terminal (fortivpn list) et les fenêtres. Pas de caractère de contrôle
        // (séquences d'échappement ANSI, retours à la ligne qui imitent une autre ligne de journal) ni d'inversion
        // du sens d'écriture (nom affiché différent du nom réel).
        if (string.IsNullOrWhiteSpace(Name)) errors.Add(Loc.T("Le nom est obligatoire.", "The name is required.", "El nombre es obligatorio."));
        else if (Name.Length > MaxNameLength) errors.Add(Loc.T($"Le nom ne doit pas dépasser {MaxNameLength} caractères.", $"The name must not exceed {MaxNameLength} characters.", $"El nombre no debe superar {MaxNameLength} caracteres."));
        else if (Name.Any(IsUnsafeNameChar))
            errors.Add(Loc.T("Le nom contient un caractère invisible ou de contrôle.", "The name contains an invisible or control character.", "El nombre contiene un carácter invisible o de control."));

        if (string.IsNullOrWhiteSpace(Server)) errors.Add(Loc.T("Le serveur est obligatoire.", "The server is required.", "El servidor (gateway) es obligatorio."));
        else if (Server.Trim().Length > MaxServerLength || Uri.CheckHostName(Server.Trim()) is not (UriHostNameType.IPv4 or UriHostNameType.Dns))
            errors.Add(Loc.T("Serveur invalide : IP v4 ou nom DNS attendu.", "Invalid server: IPv4 address or DNS name expected.", "Servidor (gateway) inválido: se espera una dirección IPv4 o un nombre DNS."));

        if (string.IsNullOrWhiteSpace(Identity))
        {
            if (requireIdentity) errors.Add(Loc.T("L'identifiant est obligatoire.", "The username is required.", "El usuario es obligatorio."));
        }
        else if (Identity.Any(c => c > 127 || char.IsControl(c)))
            errors.Add(Loc.T("L'identifiant ne doit contenir que des caractères ASCII simples.", "The username must only contain plain ASCII characters.", "El usuario solo puede contener caracteres ASCII simples."));
        else if (Identity.Trim().Length > MaxIdentityLength)
            errors.Add(Loc.T($"L'identifiant ne doit pas dépasser {MaxIdentityLength} caractères.", $"The username must not exceed {MaxIdentityLength} characters.", $"El usuario no debe superar {MaxIdentityLength} caracteres."));

        if (LocalId is not null && (LocalId.Any(c => c > 127 || char.IsControl(c)) || LocalId.Trim().Length > MaxIdentityLength))
            errors.Add(Loc.T($"ID local IKE invalide : {MaxIdentityLength} caractères ASCII au plus.", $"Invalid IKE local ID: at most {MaxIdentityLength} ASCII characters.",
                             $"ID local IKE inválido: máximo {MaxIdentityLength} caracteres ASCII."));

        if (Subnets.Count > MaxSubnets)
            errors.Add(Loc.T($"{MaxSubnets} sous-réseaux au plus.", $"At most {MaxSubnets} networks.", $"Máximo {MaxSubnets} redes."));

        if (!Enum.IsDefined(Transport))
            errors.Add(Loc.T("Encapsulation inconnue.", "Unknown encapsulation.", "Transporte desconocido."));
        if (Transport != VpnTransport.Udp && TcpPort is < 1 or > 65535)
            errors.Add(Loc.T("Port TCP invalide (1 à 65535).", "Invalid TCP port (1 to 65535).", "Puerto TCP inválido (1 a 65535)."));

        if (Transport != VpnTransport.Tcp && UdpPort is { } udp && udp is < 1024 or > 65535)
            errors.Add(Loc.T("Port UDP invalide : 500, ou de 1024 à 65535.", "Invalid UDP port: 500, or 1024 to 65535.", "Puerto UDP inválido: 500, o de 1024 a 65535."));

        if (!Enum.IsDefined(IkeEncryption) || !Enum.IsDefined(IkeHash) || !Enum.IsDefined(DhGroup)
            || !Enum.IsDefined(EspEncryption) || !Enum.IsDefined(EspIntegrity)
            || (PfsGroup is { } pfs && !Enum.IsDefined(pfs)))
            errors.Add(Loc.T("Algorithme de chiffrement inconnu.", "Unknown encryption algorithm.", "Algoritmo de cifrado desconocido."));

        if (IkeVersion is not (null or 1 or 2))
            errors.Add(Loc.T("Version IKE inconnue.", "Unknown IKE version.", "Versión de IKE desconocida."));
        if (IkeVersion == 1)
        {
            if (Transport != VpnTransport.Udp)
                errors.Add(Loc.T("IKEv1 n'est disponible qu'en UDP.", "IKEv1 is only available over UDP.", "IKEv1 solo está disponible por UDP."));
            if (CryptoAlgorithms.IsAead(IkeEncryption))
                errors.Add(Loc.T("AES-GCM n'existe pas en Phase 1 IKEv1 : choisis AES-CBC.", "AES-GCM does not exist in IKEv1 Phase 1: choose AES-CBC.", "AES-GCM no existe en la Fase 1 de IKEv1: elegir AES-CBC."));
        }
        else if (DhGroup == DhGroup.Modp1536 || PfsGroup == DhGroup.Modp1536)
            errors.Add(Loc.T("Le groupe DH 5 n'est accepté qu'en IKEv1.", "DH group 5 is only accepted with IKEv1.", "El grupo DH 5 solo se admite con IKEv1."));

        foreach (var (life, phase) in new[] { (Phase1Lifetime, 1), (Phase2Lifetime, 2) })
            if (life is < Session.KeyLifetime.MinSeconds or > Session.KeyLifetime.MaxSeconds)
                errors.Add(Loc.T($"Durée de la Phase {phase} invalide : de {Session.KeyLifetime.MinSeconds} à {Session.KeyLifetime.MaxSeconds} secondes, ou vide.",
                                 $"Invalid Phase {phase} lifetime: {Session.KeyLifetime.MinSeconds} to {Session.KeyLifetime.MaxSeconds} seconds, or empty.",
                                 $"Duración de Fase {phase} inválida: de {Session.KeyLifetime.MinSeconds} a {Session.KeyLifetime.MaxSeconds} segundos, o vacía."));

        // Aucun sous-réseau = automatique (réseaux fournis par le FortiGate)
        var parsed = new List<Ipv4Subnet>();
        foreach (var s in Subnets)
        {
            if (Ipv4Subnet.TryParse(s, out var subnet, out var error)) parsed.Add(subnet);
            else errors.Add(Loc.T($"Sous-réseau invalide : {error}.", $"Invalid network: {error}.", $"Red inválida: {error}."));
        }
        for (int i = 0; i < parsed.Count; i++)
            for (int j = i + 1; j < parsed.Count; j++)
                if (parsed[i].Overlaps(parsed[j]))
                    errors.Add(Loc.T($"Les sous-réseaux {parsed[i]} et {parsed[j]} se chevauchent.", $"Networks {parsed[i]} and {parsed[j]} overlap.", $"Las redes {parsed[i]} y {parsed[j]} se superponen."));

        return errors;
    }
}
