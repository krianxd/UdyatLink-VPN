using System;
using System.ComponentModel;
using System.Net.Sockets;
using System.Security.Cryptography;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Session;

// Étapes de la connexion, dans l'ordre
public enum ConnectStage
{
    Profile,        // vérification du profil et des secrets
    Contact,        // IKE_SA_INIT : joindre le FortiGate
    PskAuth,        // IKE_AUTH avec la PSK
    UserAuth,       // EAP-MSCHAPv2 : identifiant et mot de passe
    Tunnel,         // Child SA, réseaux accordés
    Adapter,        // adaptateur WinTun et configuration Windows
    Session         // pendant la connexion
}

// Diagnostic lisible : ce qui s'est passé, et quoi faire
public sealed record Diagnosis(ConnectStage Stage, string Cause, string Advice)
{
    public string StageLabel => ConnectionDiagnostics.Label(Stage);
    public override string ToString() => Loc.T($"{StageLabel} : {Cause}. {Advice}", $"{StageLabel}: {Cause}. {Advice}");
}

// Traduit une erreur technique en cause probable et en conseil, selon l'étape où elle survient.
// Textes en français et en anglais (Loc.T), selon la langue choisie dans l'application.
public static class ConnectionDiagnostics
{
    private static string T(string fr, string en, string? es = null) => Loc.T(fr, en, es);

    public static string Label(ConnectStage stage) => stage switch
    {
        ConnectStage.Profile => T("Profil", "Profile", "Perfil"),
        ConnectStage.Contact => T("Contact du serveur", "Reaching the server", "Contacto con el servidor"),
        ConnectStage.PskAuth => T("Authentification du site (PSK)", "Site authentication (PSK)", "Autenticación del sitio (PSK)"),
        ConnectStage.UserAuth => T("Identifiant et mot de passe", "Username and password", "Usuario y contraseña"),
        ConnectStage.Tunnel => T("Ouverture du tunnel", "Opening the tunnel", "Apertura del túnel"),
        ConnectStage.Adapter => T("Configuration de Windows", "Windows configuration", "Configuración de Windows"),
        _ => T("Session", "Session", "Sesión")
    };

    public static string Progress(ConnectStage stage) => stage switch
    {
        ConnectStage.Profile => T("vérification du profil", "checking the profile", "verificando el perfil"),
        ConnectStage.Contact => T("contact du FortiGate", "reaching the FortiGate", "contactando al FortiGate"),
        ConnectStage.PskAuth => T("authentification du site", "authenticating the site", "autenticando el sitio"),
        ConnectStage.UserAuth => T("vérification de l'identifiant et du mot de passe", "checking username and password", "verificando usuario y contraseña"),
        ConnectStage.Tunnel => T("ouverture du tunnel", "opening the tunnel", "abriendo el túnel"),
        ConnectStage.Adapter => T("configuration de Windows", "configuring Windows", "configurando Windows"),
        _ => T("connecté", "connected", "conectado")
    };

    public static Diagnosis Explain(ConnectStage stage, Exception ex) => ex switch
    {
        DiagnosisException d => d.Diagnosis,

        IkeNotifyException n => ExplainNotify(stage, n),

        IkeCredentialsRejectedException => new(stage,
            T("le FortiGate refuse l'identifiant ou le mot de passe", "the FortiGate rejects the username or password", "el FortiGate rechaza el usuario o la contraseña"),
            T("Vérifie l'identifiant et le mot de passe du profil (Modifier). Le compte est peut-être aussi désactivé ou verrouillé côté FortiGate.",
              "Check the profile's username and password (Edit). The account may also be disabled or locked on the FortiGate.", "Revisar el usuario y la contraseña del perfil (Editar). La cuenta también puede estar deshabilitada o bloqueada en el FortiGate.")),

        IkeServerAuthenticationException => new(stage,
            T("le serveur n'a pas pu prouver qu'il est bien ton FortiGate", "the server could not prove it is your FortiGate", "el servidor no pudo demostrar que es el FortiGate esperado"),
            stage == ConnectStage.PskAuth
                ? T("La PSK du profil ne correspond pas à celle du FortiGate : ressaisis-la (Modifier). Si elle est juste, le serveur joint n'est pas le bon.",
                    "The profile's PSK does not match the FortiGate's: re-enter it (Edit). If it is correct, you reached the wrong server.", "La PSK del perfil no coincide con la del FortiGate: ingresarla nuevamente (Editar). Si es correcta, el servidor contactado no es el esperado.")
                : T("Connexion arrêtée par sécurité. Si ça se répète, vérifie l'adresse du serveur : ce n'est peut-être pas ton FortiGate.",
                    "Connection stopped for safety. If it happens again, check the server address: it may not be your FortiGate.", "Conexión detenida por seguridad. Si se repite, revisar la dirección del servidor: podría no ser el FortiGate esperado.")),

        SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain } => new(stage,
            T("le nom du serveur est introuvable (DNS)", "the server name cannot be found (DNS)", "no se encuentra el nombre del servidor (DNS)"),
            T("Vérifie l'orthographe du serveur dans le profil, ou utilise son adresse IP. Vérifie aussi ta connexion Internet.",
              "Check the server spelling in the profile, or use its IP address. Also check your Internet connection.", "Revisar el nombre del servidor en el perfil o usar su dirección IP. Verificar también la conexión a Internet.")),

        SocketException { SocketErrorCode: SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.NetworkDown } => new(stage,
            T("pas d'accès au réseau", "no network access", "sin acceso a la red"),
            T("Vérifie ta connexion Internet (Wi-Fi, câble).", "Check your Internet connection (Wi-Fi, cable).", "Verificar la conexión a Internet (Wi-Fi, cable).")),

        SocketException { SocketErrorCode: SocketError.ConnectionRefused or SocketError.ConnectionReset } when stage == ConnectStage.Contact => new(stage,
            T("le FortiGate refuse la connexion TCP sur ce port", "the FortiGate refuses the TCP connection on this port", "el FortiGate rechaza la conexión TCP en este puerto"),
            T("Vérifie le port TCP du profil (Modifier) : il doit être celui du FortiGate (« ike-tcp-port »), et le tunnel doit accepter l'encapsulation TCP.",
              "Check the profile's TCP port (Edit): it must match the FortiGate's (\"ike-tcp-port\"), and the tunnel must accept TCP encapsulation.", "Revisar el puerto TCP del perfil (Editar): debe coincidir con el del FortiGate (ike-tcp-port) y el túnel debe aceptar encapsulación TCP.")),

        TimeoutException when stage == ConnectStage.Contact => new(stage,
            T("le FortiGate ne répond pas", "the FortiGate does not respond", "el FortiGate no responde"),
            T("Vérifie l'adresse du serveur et ta connexion Internet. Le réseau où tu es (Wi-Fi public, entreprise, hôtel) bloque peut-être le VPN (UDP 500). Si ce FortiGate est réglé en « IPsec over TCP », choisis l'encapsulation TCP dans le profil. Un FortiGate peut aussi rester muet si le chiffrement ou le groupe DH ne correspondent pas à sa Phase 1.",
              "Check the server address and your Internet connection. The network you are on (public Wi-Fi, company, hotel) may block VPNs (UDP 500). If this FortiGate is set to \"IPsec over TCP\", choose TCP encapsulation in the profile. A FortiGate may also stay silent when the encryption or DH group does not match its Phase 1.", "Comparar el cifrado y el grupo DH del perfil con la Fase 1 del FortiGate: si no coinciden, puede no responder. Revisar también la dirección del servidor y la conexión a Internet. La red actual (Wi-Fi público, empresa, hotel) puede bloquear la VPN (UDP 500). Si el FortiGate usa «IPsec over TCP», elegir transporte TCP en el perfil.")),

        Ike.V1.IkeV1NotConfirmedException => new(stage,
            T("le FortiGate n'a pas confirmé l'authentification IKEv1", "the FortiGate did not confirm the IKEv1 authentication", "el FortiGate no confirmó la autenticación IKEv1"),
            T("Cause la plus fréquente : PSK différente. Vérifie aussi l'ID local, le mode (principal ou agressif) et que le réseau laisse passer UDP 4500.",
              "Most common cause: a different PSK. Also check the local ID, the mode (main or aggressive) and that the network allows UDP 4500.",
              "Causa más frecuente: la PSK es distinta. Revisar también el ID local, el modo (principal o agresivo) y que la red permita UDP 4500.")),

        TimeoutException => new(stage,
            T("le FortiGate a cessé de répondre en cours de connexion", "the FortiGate stopped responding during the connection", "el FortiGate dejó de responder durante la conexión"),
            T("Le réseau où tu es bloque peut-être le VPN (UDP 4500). Réessaie, essaie l'encapsulation TCP, ou teste depuis un autre réseau (partage de connexion du téléphone).",
              "The network you are on may block the VPN (UDP 4500). Try again, try TCP encapsulation, or test from another network (phone hotspot).", "La red actual puede bloquear la VPN (UDP 4500). Reintentar, probar el transporte TCP o usar otra red.")),

        CryptographicException => new(stage,
            T("réponse du FortiGate impossible à vérifier", "the FortiGate's response could not be verified", "no se pudo verificar la respuesta del FortiGate"),
            stage == ConnectStage.PskAuth
                ? T("La PSK est probablement fausse : ressaisis-la (Modifier).", "The PSK is probably wrong: re-enter it (Edit).", "Es probable que la PSK sea incorrecta: ingresarla nuevamente (Editar).")
                : T("Réessaie. Si ça se répète, envoie le journal.", "Try again. If it happens again, send the log.", "Reintentar. Si se repite, enviar el registro.")),

        DllNotFoundException => new(ConnectStage.Adapter,
            T("wintun.dll est introuvable", "wintun.dll is missing", "falta wintun.dll"),
            T("Réinstalle l'application : wintun.dll doit être à côté de l'exécutable.",
              "Reinstall the application: wintun.dll must be next to the executable.", "Reinstalar la aplicación: wintun.dll debe estar junto al ejecutable.")),

        Win32Exception w when stage == ConnectStage.Profile => new(stage,
            T("le coffre-fort Windows est inaccessible", "the Windows credential vault is not accessible", "no se puede acceder al Administrador de credenciales de Windows"),
            T($"Windows a répondu : {w.Message}", $"Windows replied: {w.Message}", $"Respuesta de Windows: {w.Message}")),

        _ when stage == ConnectStage.Adapter && (ex.Message.Contains("administrateur") || ex.Message.Contains("administrator") || ex.Message.Contains("administrador")) => new(stage,
            T("impossible de créer l'adaptateur réseau", "the network adapter cannot be created", "no se puede crear el adaptador de red"),
            T("Lance l'application en administrateur (clic droit → Exécuter en tant qu'administrateur).",
              "Run the application as administrator (right-click → Run as administrator).", "Ejecutar la aplicación como administrador (clic derecho → Ejecutar como administrador).")),

        _ => new(stage, ex.Message.TrimEnd('.'),
            T("Réessaie. Si ça se répète, envoie le journal (sans les adresses IP).",
              "Try again. If it happens again, send the log (without IP addresses).", "Reintentar. Si se repite, enviar el registro (sin direcciones IP)."))
    };

    private static Diagnosis ExplainNotify(ConnectStage stage, IkeNotifyException n) => n.Code switch
    {
        24 when stage == ConnectStage.UserAuth => new(stage,
            T("le FortiGate refuse l'identifiant ou le mot de passe", "the FortiGate rejects the username or password", "el FortiGate rechaza el usuario o la contraseña"),
            T("Vérifie l'identifiant et le mot de passe du profil (Modifier).", "Check the profile's username and password (Edit).", "Revisar el usuario y la contraseña del perfil (Editar).")),
        24 => new(stage,
            T("le FortiGate refuse l'authentification du site", "the FortiGate rejects the site authentication", "el FortiGate rechaza la autenticación del sitio"),
            T("Vérifie la PSK et l'identifiant du profil (Modifier) : l'un des deux ne correspond pas à la configuration du FortiGate.",
              "Check the profile's PSK and username (Edit): one of them does not match the FortiGate configuration.", "Revisar la PSK, el usuario y el ID local del perfil (Editar): alguno no coincide con la configuración del FortiGate.")),
        14 => new(stage,
            T("le FortiGate refuse les algorithmes de chiffrement proposés (NO_PROPOSAL_CHOSEN)",
              "the FortiGate rejects the proposed encryption algorithms (NO_PROPOSAL_CHOSEN)", "el FortiGate rechaza los algoritmos propuestos (NO_PROPOSAL_CHOSEN)"),
            T("Choisis dans le profil (Modifier, carte « Chiffrement ») les mêmes algorithmes que la Phase 1 et la Phase 2 du FortiGate.",
              "In the profile (Edit, \"Encryption\" card), pick the same algorithms as the FortiGate's Phase 1 and Phase 2.", "Elegir en el perfil (Editar, sección Cifrado) los mismos algoritmos de la Fase 1 y la Fase 2 del FortiGate.")),
        17 => new(stage,
            T("le FortiGate attend un autre groupe Diffie-Hellman (INVALID_KE_PAYLOAD)",
              "the FortiGate expects another Diffie-Hellman group (INVALID_KE_PAYLOAD)", "el FortiGate espera otro grupo Diffie-Hellman (INVALID_KE_PAYLOAD)"),
            T("Choisis dans le profil (Modifier, carte « Chiffrement ») un groupe DH autorisé dans la Phase 1 du FortiGate.",
              "In the profile (Edit, \"Encryption\" card), pick a DH group allowed in the FortiGate's Phase 1.", "Elegir en el perfil (Editar, sección Cifrado) un grupo DH permitido en la Fase 1 del FortiGate.")),
        38 => new(stage,
            T("le FortiGate refuse les réseaux demandés (TS_UNACCEPTABLE)", "the FortiGate rejects the requested networks (TS_UNACCEPTABLE)", "el FortiGate rechaza las redes solicitadas (TS_UNACCEPTABLE)"),
            T("Vide « Réseaux distants » dans le profil (mode automatique), ou corrige-les.",
              "Clear \"Remote networks\" in the profile (automatic mode), or fix them.", "Dejar vacío «Redes remotas» en el perfil (modo automático) o corregirlas.")),
        36 => new(stage,
            T("le FortiGate n'a plus d'adresse IP interne disponible (INTERNAL_ADDRESS_FAILURE)",
              "the FortiGate has no internal IP address left (INTERNAL_ADDRESS_FAILURE)", "el FortiGate no tiene direcciones IP internas disponibles (INTERNAL_ADDRESS_FAILURE)"),
            T("La plage d'adresses du VPN est pleine, ou d'anciennes sessions l'occupent encore. Réessaie dans quelques minutes.",
              "The VPN address pool is full, or old sessions still use it. Try again in a few minutes.", "El rango de direcciones de la VPN está agotado o lo ocupan sesiones anteriores. Reintentar en unos minutos.")),
        37 => new(stage,
            T("le FortiGate exige le Config Mode (FAILED_CP_REQUIRED)", "the FortiGate requires Config Mode (FAILED_CP_REQUIRED)", "el FortiGate exige Config Mode (FAILED_CP_REQUIRED)"),
            T("Configuration inattendue côté FortiGate : envoie le journal.", "Unexpected FortiGate configuration: send the log.", "Configuración inesperada en el FortiGate: enviar el registro.")),
        5 => new(stage,
            T("le serveur n'accepte pas la version IKE du profil (INVALID_MAJOR_VERSION)", "the server does not accept the profile's IKE version (INVALID_MAJOR_VERSION)", "el servidor no acepta la versión de IKE del perfil (INVALID_MAJOR_VERSION)"),
            T("Choisis dans le profil la même version IKE que la Phase 1 du FortiGate.", "In the profile, choose the same IKE version as the FortiGate's Phase 1.", "Elegir en el perfil la misma versión de IKE que la Fase 1 del FortiGate.")),
        _ => new(stage,
            T($"le FortiGate a renvoyé l'erreur {n.NotifyName} ({n.Code})", $"the FortiGate returned error {n.NotifyName} ({n.Code})", $"el FortiGate devolvió el error {n.NotifyName} ({n.Code})"),
            T("Envoie le journal pour analyse.", "Send the log for analysis.", "Enviar el registro para su análisis."))
    };
}

// Erreur dont le diagnostic est déjà connu au moment où on la lève
public sealed class DiagnosisException : Exception
{
    public Diagnosis Diagnosis { get; }
    public DiagnosisException(ConnectStage stage, string cause, string advice)
        : base(cause) => Diagnosis = new Diagnosis(stage, cause, advice);
}
