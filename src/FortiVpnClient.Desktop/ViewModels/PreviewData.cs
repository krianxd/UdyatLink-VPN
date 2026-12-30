using FortiVpnClient.Core.Ipc;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Desktop.ViewModels;

// Données factices pour l'aperçu de développement (--preview) : noms inventés, adresses de documentation
// (RFC 5737), aucune donnée réelle.
internal static class PreviewData
{
    public static DesktopViewModel ViewModel()
    {
        var a = new VpnProfile { Name = "Oficina central", Server = "vpn.example.com", Identity = "usuario.demo" };
        var b = new VpnProfile { Name = "Sucursal norte", Server = "192.0.2.10", Identity = "usuario.demo", Transport = VpnTransport.Tcp };
        var c = new VpnProfile { Name = "Laboratorio", Server = "198.51.100.7", Identity = "admin" };
        // Connexion importée, pas encore complétée (repère ambre « ! »)
        var d = new VpnProfile { Name = "Conexión importada", Server = "203.0.113.42", Identity = "" };

        var vm = new DesktopViewModel(preview: true);
        var status = new IpcStatus
        {
            Sessions =
            {
                new IpcSessionStatus
                {
                    ProfileId = a.Id, State = "Connected", ProfileName = a.Name, AssignedIp = "10.0.8.10", Server = "203.0.113.42", Channel = "UDP 4500",
                    IkeCipher = "AES-256-CBC / SHA-256 / DH 20 (ECP-384)", EspCipher = "AES-256-CBC / SHA-256",
                    Device = "fortivpn0", ConnectedSince = DateTime.Now.AddMinutes(-42).AddSeconds(-17),
                    BytesSent = 3_481_000, BytesReceived = 18_734_000,
                    Description = "Connecté à « Oficina central »"
                },
                new IpcSessionStatus
                {
                    ProfileId = b.Id, State = "Connecting", ProfileName = b.Name, Description = "Connexion à « Sucursal norte »…"
                }
            }
        };
        vm.LoadPreview(new[] { a, b, c, d }, status, incomplete: new[] { d.Id }, log: new[]
        {
            "09:43:40  [Sucursal norte] 🛡 No es el FortiGate habitual (cambió su dirección): conexión bloqueada antes de enviar la contraseña",
            "09:43:10  [Sucursal norte] ✖ Falla en la etapa de contacto: el FortiGate no responde.",
            "09:42:30  [Oficina central] ⚠ La red 192.0.2.0/24 coincide con la red local.",
            "09:42:00  Estado: conectado a Oficina central",
            "09:42:00     Enviados 182 KB, recibidos 1240 KB, IP 10.0.8.10",
            "09:41:02  [Oficina central] ✔ Conectado: rutas 10.20.0.0/16 (split tunnel del FortiGate)",
            "09:41:01  [Oficina central] DNS de la VPN: 10.20.0.5",
            "09:41:00  [Oficina central] Interfaz de red: fortivpn0",
            "09:40:59  [Oficina central] Autenticado. IP interna 10.0.8.10",
            "09:40:58  [Oficina central] Canal: UDP 4500",
        });
        vm.SelectProfile(a.Id);
        return vm;
    }
}
