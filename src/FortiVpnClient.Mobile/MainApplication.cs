using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using Android.App;
using Android.Runtime;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Mobile;

// Punto de arranque de la app: instala el almacén de secretos (Keystore) antes de abrir cualquier pantalla,
// para que ProfileStore guarde y lea PSK/contraseña cifradas en la carpeta privada de la app.
[Application]
public class MainApplication : Application
{
    public MainApplication(IntPtr handle, JniHandleOwnership ownership) : base(handle, ownership) { }

    public override void OnCreate()
    {
        base.OnCreate();
        string dir = Path.Combine(FilesDir!.AbsolutePath, "vault");
        CredentialVault.Use(new KeystoreVault(dir));

        // El resolver administrado de .NET falla en Android (HostNotFound) con nombres que sí resuelven.
        // Usamos el resolver nativo de Android, que respeta los DNS de la red.
        IkeTransport.ResolveOverride = static host => Task.Run(() =>
        {
            foreach (var a in Java.Net.InetAddress.GetAllByName(host))
                if (a?.HostAddress is { } s && IPAddress.TryParse(s, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                    return ip;
            throw new SocketException((int)SocketError.HostNotFound);
        });
    }
}
