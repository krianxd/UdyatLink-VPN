namespace FortiVpnClient.Core.Branding;

// Identidad del producto, compartida por Windows, Avalonia, Android y la línea de comandos.
// Los identificadores donde viven los datos del usuario (almacén de credenciales, carpeta de ajustes, huellas de
// servidores, formato .fvpn) conservan el nombre del proyecto de origen: cambiarlos haría perder perfiles y secretos.
public static class Brand
{
    public const string Name = "UDYATLINK";
    public const string ShortName = "UdyatLink";
    public const string AppName = "UdyatLink VPN";
    public const string Slogan = "Protección en cada conexión.";

    // Atribución exigida por la licencia MIT del código reutilizado
    public const string Origin = "Basado en FortiVpnClient (licencia MIT)";
    public const string OriginUrl = "https://github.com/ikev2-tools/ikev2-fortigate-client";

    // Ojo de Horus con trazas de circuito, cuadrícula 64 x 64. Mismas formas que assets/marca/generar.ps1.
    public const string EyeLines = "M8 20 C20 9 42 8 57 17 M6 31 C17 18 41 17 58 29 C44 41 20 43 6 31 Z M25 40 L25 53";
    public const string EyeTrace = "M35 40 L45 50 L52 50";
    public const string EyeNodes = "M26 30 A6 6 0 1 0 38 30 A6 6 0 1 0 26 30 Z M21.8 55 A3.2 3.2 0 1 0 28.2 55 A3.2 3.2 0 1 0 21.8 55 Z "
                                 + "M51.8 50 A3.2 3.2 0 1 0 58.2 50 A3.2 3.2 0 1 0 51.8 50 Z";
}
