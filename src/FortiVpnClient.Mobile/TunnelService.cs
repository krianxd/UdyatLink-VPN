using System;
using System.Linq;
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.OS;
using Android.Util;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;
using FortiVpnClient.Core.Tunnel;
using VpnState = FortiVpnClient.Core.Session.VpnState;   // desambigua con Android.Net.VpnState

namespace FortiVpnClient.Mobile;

// VpnService de Android: corre UNA conexión reutilizando el motor de Core. Implementa ITunnelPlatform para que
// VpnSession cree el TUN con la IP/rutas/DNS negociadas (VpnService.Builder) y protege el socket IKE/ESP.
// Primer corte: StartForeground es «best-effort» (si el tipo de servicio de Android 14+ falla, la conexión
// igual corre con la app en primer plano, que es como se prueba). Endurecer luego el servicio en primer plano.
[Service(Exported = false, Permission = "android.permission.BIND_VPN_SERVICE",
         ForegroundServiceType = ForegroundService.TypeSpecialUse)]
[IntentFilter(new[] { "android.net.VpnService" })]
public sealed class TunnelService : VpnService, ITunnelPlatform
{
    public const string ActionConnect = "udyat.connect";
    public const string ActionDisconnect = "udyat.disconnect";
    public const string ExtraProfileId = "profile_id";
    private const int NotifId = 42;
    private const string ChannelId = "udyat.vpn";
    private const string Tag = "UdyatVpn";

    // Estado para que la lista refleje conectando/conectado. Simple: estático + evento (una conexión a la vez).
    public static VpnState State { get; private set; } = VpnState.Disconnected;
    public static string? ActiveProfileId { get; private set; }
    public static string? LastError { get; set; }
    public static event Action? Changed;

    private VpnSession? _session;

    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        Log.Info(Tag, $"OnStartCommand action={intent?.Action} id={intent?.GetStringExtra(ExtraProfileId)}");
        if (intent?.Action == ActionDisconnect) { _ = StopTunnelAsync(); return StartCommandResult.NotSticky; }

        string? id = intent?.GetStringExtra(ExtraProfileId);
        if (!Guid.TryParse(id, out var pid)) { Log.Warn(Tag, "sin id de perfil"); StopSelf(); return StartCommandResult.NotSticky; }

        TryStartForeground(Loc.T("Connexion…", "Connecting…", "Conectando…"));
        _ = Task.Run(() => RunAsync(pid));   // fuera del hilo principal: Android prohíbe red ahí
        return StartCommandResult.Sticky;
    }

    private async Task RunAsync(Guid id)
    {
        var profile = ProfileStore.LoadAll().FirstOrDefault(p => p.Id == id);
        if (profile is null) { Fail(Loc.T("Profil introuvable.", "Profile not found.", "Perfil no encontrado.")); return; }

        LastError = null;
        ActiveProfileId = id.ToString();
        IkeChannel.ProtectSocket = sock => Protect(sock.Handle.ToInt32());
        VpnSession.Platform = this;

        _session = new VpnSession(m => Log.Info(Tag, m));
        _session.StateChanged += OnSessionState;
        SetState(VpnState.Connecting);
        Log.Info(Tag, $"ConnectAsync perfil={profile.Name} ike=v{profile.IkeVersion} server={(profile.Server.Length > 0 ? "set" : "vacío")}");
        try
        {
            await _session.ConnectAsync(profile);   // lee PSK/contraseña del almacén Keystore
        }
        catch (Exception ex)
        {
            Log.Error(Tag, "ConnectAsync falló: " + ex);
            Fail(ex.Message.Length > 140 ? ex.Message[..140] : ex.Message);
        }
    }

    private void OnSessionState()
    {
        var s = _session?.State ?? VpnState.Disconnected;
        if (s == VpnState.Connected) { SetState(s); Notify(Loc.T("Connecté", "Connected", "Conectado")); return; }
        if (s == VpnState.Disconnected)
        {
            // La sesión maneja el fallo internamente (no lanza): su error queda en LastProblem.
            if (LastError is null && _session?.LastProblem is { } p)
                LastError = $"{p.Cause}. {p.Advice}";
            _ = StopTunnelAsync();
            return;
        }
        SetState(s);   // Conectando
    }

    // ITunnelPlatform: crea el TUN ya configurado por el sistema (IP, rutas, DNS, MTU).
    public ITunDevice CreateTunnel(TunnelSetup setup)
    {
        var builder = new Builder(this);
        builder.SetSession(Core.Branding.Brand.AppName);
        builder.AddAddress(setup.AssignedIp.ToString(), 32);
        builder.SetMtu(1400);
        foreach (var r in setup.Routes)
        {
            var (ip, prefix) = ToRoute(r);
            builder.AddRoute(ip, prefix);
        }
        foreach (var dns in setup.DnsServers)
            builder.AddDnsServer(dns.ToString());

        Log.Info(Tag, $"Establish ip={setup.AssignedIp} rutas={setup.Routes.Count} dns={setup.DnsServers.Count} full={setup.FullTunnel}");
        var pfd = builder.Establish()
            ?? throw new InvalidOperationException(Loc.T("VpnService n'a pas pu établir l'interface (permission VPN refusée ?).",
                                                         "VpnService could not establish the interface (VPN permission revoked?).",
                                                         "VpnService no pudo establecer la interfaz (¿permiso de VPN revocado?)."));
        return new AndroidTun(pfd, "udyat-tun");
    }

    // Ipv4Subnet guarda la red como uint; VpnService.Builder.AddRoute pide dirección + prefijo.
    private static (string Address, int Prefix) ToRoute(Ipv4Subnet s)
    {
        uint n = s.Network;
        var bytes = new byte[] { (byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n };
        return (new System.Net.IPAddress(bytes).ToString(), s.PrefixLength);
    }

    public async Task StopTunnelAsync()
    {
        var session = _session;
        _session = null;
        if (session is not null)
        {
            session.StateChanged -= OnSessionState;
            try { await session.DisconnectAsync(Loc.T("arrêt demandé", "stop requested", "detención solicitada"), sendDelete: true); }
            catch (Exception) { }
        }
        IkeChannel.ProtectSocket = null;
        VpnSession.Platform = null;
        ActiveProfileId = null;
        SetState(VpnState.Disconnected);
        try { StopForeground(StopForegroundFlags.Remove); } catch (Exception) { }
        StopSelf();
    }

    private void Fail(string message)
    {
        LastError = message;
        Notify(message);
        _ = StopTunnelAsync();
    }

    private void SetState(VpnState s) { State = s; Changed?.Invoke(); }

    public override void OnDestroy()
    {
        IkeChannel.ProtectSocket = null;
        VpnSession.Platform = null;
        base.OnDestroy();
    }

    // ---- Notificación / primer plano (best-effort: no debe tumbar la conexión) ----

    private void EnsureChannel()
    {
        if (Build.VERSION.SdkInt < BuildVersionCodes.O) return;
        var mgr = (NotificationManager?)GetSystemService(NotificationService);
        if (mgr?.GetNotificationChannel(ChannelId) is null)
            mgr?.CreateNotificationChannel(new NotificationChannel(ChannelId, Core.Branding.Brand.AppName, NotificationImportance.Low));
    }

    private Notification BuildNotification(string text)
    {
        EnsureChannel();
        var open = PendingIntent.GetActivity(this, 0, new Intent(this, typeof(MainActivity)), PendingIntentFlags.Immutable);
        var b = Build.VERSION.SdkInt >= BuildVersionCodes.O
            ? new Notification.Builder(this, ChannelId)
            : new Notification.Builder(this);
        return b.SetContentTitle(Core.Branding.Brand.AppName)
                .SetContentText(text)
                .SetSmallIcon(Resource.Mipmap.ic_launcher)
                .SetContentIntent(open)
                .SetOngoing(true)
                .Build();
    }

    private void TryStartForeground(string text)
    {
        try { StartForeground(NotifId, BuildNotification(text)); }
        catch (Exception) { /* Android 14+ puede exigir tipo/permiso de FGS: se endurece luego */ }
    }

    private void Notify(string text)
    {
        try { ((NotificationManager?)GetSystemService(NotificationService))?.Notify(NotifId, BuildNotification(text)); }
        catch (Exception) { }
    }
}
