<p align="center"><img src="assets/marca/png/horizontal-fondo-claro.png" alt="UdyatLink VPN" width="420"></p>

# UdyatLink VPN

**Protección en cada conexión.** Cliente VPN gráfico IPsec (IKEv2 e IKEv1) de la marca UDYATLINK, escrito en C# y .NET 10.

La versión 1.0.0 es compatible con gateways **FortiGate**: PSK del gateway más usuario y contraseña (EAP-MSCHAPv2), sin instalar FortiClient. Es una versión piloto: no se declara compatibilidad de producción hasta completar la homologación.

> UdyatLink es independiente de los fabricantes de red. No está afiliado a Fortinet. FortiGate y FortiClient son marcas de Fortinet, Inc.

![Pantalla de inicio](docs/capturas/inicio-oscuro.png)

*Vista de desarrollo con datos ficticios. Más capturas en [docs/capturas](docs/capturas).*

## Funciones

- Varios perfiles, cada uno con su propia configuración de Fase 1 y Fase 2: AES-128/192/256-CBC o AES-128/256-GCM, SHA-1/256/384/512, grupos DH 14 a 21, 31 y 32, PFS y vigencias.
- IKEv2 por defecto. IKEv1 por perfil, con PSK y XAuth, en modo principal o agresivo, solo por UDP. Probado con un gateway simulado; falta un FortiGate real.
- NAT traversal (UDP 500 y 4500), puerto IKE propio por perfil y encapsulación TCP (RFC 9329).
- Túnel dividido según las redes que entrega el gateway, DNS de la VPN, detección de caída, renovación de claves y reconexión automática.
- Varias conexiones simultáneas, con detección de conflictos de rutas.
- Importación de archivos `.conf` de FortiClient y de las conexiones de un FortiClient instalado (sin leer sus claves ni contraseñas, que se ingresan una sola vez al importar). Exportación e importación cifrada en formato `.fvpn`.
- Panel con estado, gateway, IP asignada, duración, tráfico, protocolo y cifrado negociado. Diagnóstico y registros por conexión.
- Tema oscuro, claro, del sistema o personalizado. Interfaz en español, inglés y francés.

## Plataformas

| | Windows 10/11 | Linux x86-64 | Android 10+ |
|---|---|---|---|
| Estado | Destino principal, conexión real probada | Compila, sin ejecutar | APK de prueba, túnel VPN probado en teléfono |
| Interfaz | WPF e icono de bandeja | Avalonia e icono de bandeja | Nativa |
| Motor | Servicio de Windows o modo portable | Demonio `fortivpnd` (systemd) | `VpnService` en primer plano |
| Interfaz de red | [Wintun](https://www.wintun.net/) | TUN e `iproute2` | `VpnService` (TUN) |

macOS e iOS tienen los recursos gráficos preparados, sin aplicación.

## Requisitos del FortiGate

- IKE versión 2, autenticación por PSK con EAP (grupo de usuarios) y mode-config.
- Los algoritmos de Fase 1 y Fase 2 elegidos en el perfil (por defecto AES-256, SHA-256 y DH 21).
- Opcional: `ike-tcp-port` si la red bloquea UDP (solo IKEv2).
- Con IKEv1: PSK, XAuth, mode-config y NAT traversal habilitados. Fase 1 con AES-CBC. No admite segundo factor (token).

## Rutas

Después de conectar, las rutas se eligen en este orden:

1. Las redes que entrega el FortiGate en la Fase 2 (TSr), si son precisas.
2. La lista de túnel dividido del FortiGate (Config Mode).
3. Las «Redes remotas» del perfil.
4. **Túnel completo**: todo el tráfico IPv4 pasa por la VPN (rutas `0.0.0.0/1` y `128.0.0.0/1`; la ruta por defecto no se toca). El gateway conserva una ruta `/32` por la conexión actual, que se quita al desconectar. Las redes locales siguen accesibles. IPv6 no pasa por el túnel. Se rechaza si hay otra conexión activa.

## Compilar

Requiere el [SDK .NET 10](https://dotnet.microsoft.com/download/dotnet/10.0). La aplicación de Windows se compila en Windows.

```powershell
dotnet build FortiVpnClient.sln -c Release
dotnet test tests/FortiVpnClient.Tests -c Release
powershell -ExecutionPolicy Bypass -File .\publicar-portable.ps1   # dist\portable\UdyatLink.exe
powershell -ExecutionPolicy Bypass -File .\publicar-android.ps1    # dist\android\UdyatLink-prueba.apk
```

`publish.ps1` ejecuta las pruebas y genera los paquetes de Windows y Linux en `dist`.

```
src/FortiVpnClient.Core      IKEv2, IKEv1, ESP, túnel, perfiles, secretos, IPC, marca y paletas (compartido)
src/FortiVpnClient.App       interfaz de Windows (WPF)
src/FortiVpnClient.Service   servicio de Windows
src/FortiVpnClient.Desktop   interfaz de Linux (Avalonia)
src/FortiVpnClient.Cli       línea de comandos y demonio de Linux
src/FortiVpnClient.Mobile    aplicación Android (fuera de la solución)
tests/FortiVpnClient.Tests   pruebas unitarias
assets/marca                 logotipo e iconos; generar.ps1 los vuelve a crear
```

## Identidad y nombres internos

El logotipo es un ojo de Horus geométrico con trazos de circuito. Colores y formas se definen una sola vez: `Core/Branding/Brand.cs`, `Core/Theming/CustomPalette.cs` y `assets/marca/generar.ps1`.

Los proyectos, namespaces, comandos de Linux y almacenes de datos conservan el nombre `FortiVpnClient`. Cambiarlos dejaría sin perfiles ni credenciales a los equipos que ya usan la aplicación.

## Seguridad

- La PSK y las contraseñas no se guardan en claro: Administrador de credenciales de Windows o almacén exclusivo de root en Linux. No aparecen en los registros.
- En Linux la interfaz nunca ve los secretos: el demonio los administra y se comunica por un socket Unix restringido a un grupo.
- Las exportaciones `.fvpn` contienen secretos cifrados (AES-256-GCM, PBKDF2-SHA256 con 600 000 iteraciones) y piden una frase de al menos 12 caracteres.
- Cada conexión pertenece a la cuenta que la creó. Cambiar el servidor o la identidad borra sus secretos guardados.
- La huella del gateway se recuerda después de la primera conexión completa. Si cambia, la conexión se bloquea antes de enviar datos derivados de la contraseña. Las huellas están en `%ProgramData%\FortiVpnClient` (solo administradores) o `/etc/fortivpnclient` (solo root).
- **Límite de PSK con EAP-MSCHAPv2**: quien conozca la PSK y logre responder en la dirección real del gateway recibe la respuesta MSCHAPv2, que puede atacarse sin conexión. Solo la autenticación del gateway con certificado cierra esa brecha. Usar contraseñas robustas.
- **Límites de IKEv1**: usar IKEv2 siempre que el FortiGate lo permita. XAuth entrega la contraseña dentro del canal cifrado, por lo que quien conozca la PSK y suplante al gateway puede leerla; la huella del gateway se comprueba antes de enviarla. En modo agresivo el hash de la PSK viaja sin cifrar y puede atacarse sin conexión. DH 5 se admite solo en IKEv1, marcado como no recomendado. Al vencer la Fase 1 (86400 s por defecto) la conexión se corta y la reconexión automática la restablece.
- `wintun.dll` debe tener la firma válida de WireGuard LLC: se comprueba al instalar y antes de cada carga.

### Actualizaciones

Están **bloqueadas en el código** (`UpdateChecker.ChannelEnabled`). El canal heredado es del proyecto de origen y su instalador reemplazaría UdyatLink. Para habilitarlas hace falta un repositorio propio y una clave de firma propia.

## Origen y licencia

UdyatLink VPN se basa en [FortiVpnClient v1.5.9](https://github.com/ikev2-tools/ikev2-fortigate-client/tree/v1.5.9), publicado con licencia MIT. Se conservan su aviso de copyright y las licencias de terceros en [LICENSE](LICENSE). `wintun.dll` se redistribuye con su propia licencia.
