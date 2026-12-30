using System.Collections.Generic;
using System.Net;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Tunnel;

// Datos negociados que una plataforma necesita para montar el túnel: la IP interna asignada por el FortiGate,
// las rutas a enviar por el túnel, los DNS del Config Mode, si es túnel completo y la IP del gateway.
public sealed record TunnelSetup(
    IPAddress AssignedIp,
    IReadOnlyList<Ipv4Subnet> Routes,
    IReadOnlyList<IPAddress> DnsServers,
    bool FullTunnel,
    IPAddress Gateway);

// Plataforma del túnel. En Android la implementa el VpnService: crea el TUN YA configurado (IP, rutas, DNS y MTU
// los fija el sistema al abrir la interfaz), por lo que el motor NO usa NetworkConfigurator ni toca el DNS del
// sistema. En escritorio no se instala ninguna (Platform = null): se abre wintun/Linux y se configura aparte.
public interface ITunnelPlatform
{
    // Crea y devuelve el dispositivo TUN listo para usar, con la configuración ya aplicada por la plataforma.
    ITunDevice CreateTunnel(TunnelSetup setup);
}
