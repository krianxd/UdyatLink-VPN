using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Ike.V1;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.Core.Session;

// Sesión con IKEv1. Comparte con IKEv2 el túnel, las rutas, el DNS, los contadores y la verificación de presencia.
//  - Fase 2: la renuevan el cliente o el FortiGate (Quick Mode), sin cortar el túnel.
//  - Fase 1: IKEv1 exige repetir la autenticación completa, y los secretos ya se borraron. Al acercarse el límite, la conexión
//    se cierra y la reconexión automática la abre de nuevo.
public sealed partial class VpnSession
{
    private const int OldChildKeepMs = 30_000;   // la SA reemplazada aún recibe los paquetes en camino

    private IsakmpSa? _v1;
    private Ipv4Subnet _v1Remote = Ipv4Subnet.Everything;
    private (OwnQuickMode Request, long SentTick, int Attempts)? _v1Own;   // protegido por _ikeLock
    private PeerQuickMode? _v1Peer;                                        // solo el bucle de recepción
    private readonly HashSet<uint> _v1Seen = new();                        // intercambios del FortiGate ya atendidos: detecta repeticiones
    private readonly List<(uint Spi, long Due)> _v1Retiring = new();       // protegido por _ikeLock
    private uint _v1DpdSequence;
    private int _v1Phase2Seconds;

    private async Task<(IPAddress Gateway, ServerPin Observed, PinCheck Pin)> ConnectV1Async(
        VpnProfile profile, byte[] psk, byte[] password, IReadOnlyList<Ipv4Subnet> subnets, Action<ConnectStage> step)
    {
        var channel = new UdpIkeChannel(await IkeTransport.ResolveAsync(profile.Server), profile.UdpPort);
        _channel = channel;
        if (_abortRequested) channel.Dispose();
        if (profile.AggressiveMode == true)
            _log(Loc.T("⚠ IKEv1 en mode agressif : l'empreinte de la PSK circule sans chiffrement, utilise une PSK longue et aléatoire",
                       "⚠ IKEv1 aggressive mode: the PSK hash travels unencrypted, use a long random PSK",
                       "⚠ IKEv1 en modo agresivo: el hash de la PSK viaja sin cifrar, usar una PSK larga y aleatoria"));

        var login = new IkeV1Login(channel, profile);
        try { await login.AuthenticateGatewayAsync(psk, onKeysAgreed: () => step(ConnectStage.PskAuth)); }
        finally { _v1 = login.Sa; }
        _log(Loc.T($"Canal : {channel.Description}", $"Channel: {channel.Description}", $"Canal: {channel.Description}"));

        // Antes de enviar la contraseña: en XAuth viaja completa dentro del canal cifrado
        var observed = ServerPinGuard.Observe(profile.Server, channel.Peer, login.ResponderId);
        var (_, pin) = await ServerPinGuard.SendPasswordAsync(Pins, profile.Id, observed, ConnectStage.PskAuth, _log,
            async () =>
            {
                step(ConnectStage.UserAuth);
                await login.AuthenticateUserAsync(profile.Identity, password);
                return true;
            },
            onBlocked: () => ServerIdentityChanged = true);

        step(ConnectStage.Tunnel);
        var tunnel = await login.OpenTunnelAsync(subnets);
        (_login, _v1Remote, _ownPfs, _v1Phase2Seconds) = (tunnel.Login, tunnel.Remote, tunnel.Pfs, tunnel.Seconds);
        _esp = new EspSaSet(tunnel.Keys);
        return (channel.Peer, observed, pin);
    }

    // Después de StartKeyClocks: en IKEv1 el FortiGate no siempre avisa del límite, así que el cliente lo respeta siempre
    internal void StartV1Clocks(DhGroup? pfs, int phase2Seconds, long now)
    {
        if (_v1 is not { } sa) return;
        (_ikeLife, _espLife, _ownPfs) = (new KeyLifetime(sa.Lifetime), new KeyLifetime(phase2Seconds), pfs);
        _ikeLife.Start(now);
        _espLife.Start(now);
    }

    private void CloseV1()
    {
        lock (_ikeLock)
        {
            _v1Own?.Request.Dispose();
            _v1Own = null;
            _v1Retiring.Clear();
        }
        if (_v1Peer is { } peer) IkeChildSa.Wipe(peer.Keys);
        _v1Peer = null;
        _v1Seen.Clear();
        _v1?.Wipe();
        _v1 = null;
    }

    // Borrado del túnel y de la sesión. IKEv1 no los confirma.
    private async Task SendV1DeleteAsync(IkeChannel channel, IsakmpSa sa)
    {
        if (_esp is { } esp) await channel.SendIkeAsync(sa.BuildDeleteEsp(esp.CurrentInboundSpi));
        await channel.SendIkeAsync(sa.BuildDeleteSelf());
        _log(Loc.T("Fermeture IKE envoyée", "IKE shutdown sent", "Cierre IKE enviado"));
    }

    // ---------------------------------------------------------------- mantenimiento

    private async Task<bool> MaintainV1Async(IsakmpSa sa, long now)
    {
        if (_ikeLife.RenewDue(now) || _espLife.Expired(now))
        {
            int phase = _ikeLife.RenewDue(now) ? 1 : 2;
            DisconnectInBackground(new Diagnosis(ConnectStage.Session,
                phase == 1
                    ? Loc.T("la Phase 1 IKEv1 arrive à sa durée maximale : nouvelle authentification nécessaire", "the IKEv1 Phase 1 is reaching its maximum lifetime: a new authentication is required",
                            "la Fase 1 de IKEv1 llega a su duración máxima: se requiere una nueva autenticación")
                    : Loc.T("les clés de la Phase 2 ont atteint leur durée maximale sans être renouvelées", "the Phase 2 keys reached their maximum lifetime without being renewed",
                            "las claves de Fase 2 llegaron a su duración máxima sin renovarse"),
                phase == 1 ? Loc.T("Reconnecte-toi si la reconnexion automatique est désactivée.", "Reconnect if automatic reconnection is off.", "Reconectar si la reconexión automática está desactivada.")
                           : RenewalAdvice), sendDelete: true);
            return true;
        }

        byte[]? again = null;
        bool lost = false, busy;
        List<uint> retired;
        lock (_ikeLock)
        {
            retired = _v1Retiring.Where(r => now >= r.Due).Select(r => r.Spi).ToList();
            _v1Retiring.RemoveAll(r => now >= r.Due);
            busy = _v1Own is not null;
            if (_v1Own is { } own && now - own.SentTick >= DpdRetrySeconds * 1000)
            {
                lost = own.Attempts >= DpdMaxAttempts;
                if (lost) { own.Request.Dispose(); _v1Own = null; }
                else
                {
                    _v1Own = (own.Request, now, own.Attempts + 1);
                    again = own.Request.Message;
                }
            }
        }
        foreach (uint spi in retired)
            if (_esp?.Remove(spi) is not null) await SendDpdAsync(sa.BuildDeleteEsp(spi));
        if (lost)
        {
            DisconnectInBackground(new Diagnosis(ConnectStage.Session,
                Loc.T("le FortiGate ne répond pas à la demande de renouvellement des clés", "the FortiGate does not answer the key renewal request", "el FortiGate no responde a la solicitud de renovación de claves"),
                RenewalAdvice), sendDelete: true);
            return true;
        }
        await SendDpdAsync(again);
        if (!busy && _espLife.RenewDue(now) && _esp is { Count: < EspSaSet.MaxSas } esp && IPAddress.TryParse(AssignedIp, out var ip))
        {
            var request = new OwnQuickMode(sa, _espSuite, _ownPfs, ip, _v1Remote, _v1Phase2Seconds, esp.OurSpis.ToList());
            lock (_ikeLock) _v1Own = (request, now, 1);
            await SendDpdAsync(request.Message);
        }
        return false;
    }

    // ---------------------------------------------------------------- mensajes del FortiGate

    private async Task HandleV1Async(IsakmpSa sa, byte[] raw)
    {
        if (Isakmp.Ours(raw, sa.CookieI, sa.CookieR) is not { } m) return;
        if (sa.ReplyTo(m) is { } again) { await SendDpdAsync(again); return; }   // repite: se perdió nuestra respuesta
        try
        {
            if (!Isakmp.IsEncrypted(m)) throw Isakmp.Malformed();
            if (m[18] == Isakmp.Informational) await HandleV1InformationalAsync(sa, m);
            else if (m[18] == Isakmp.QuickMode) await HandleV1QuickModeAsync(sa, m);
            // Otros intercambios (repetir XAuth, nueva Fase 1): sin respuesta, ver la nota de la clase
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException or InvalidOperationException) { CountBadIke(ex.Message); }
    }

    private void V1Alive() => Volatile.Write(ref _lastRxTick, Environment.TickCount64);

    private async Task HandleV1InformationalAsync(IsakmpSa sa, byte[] m)
    {
        var o = sa.OpenInformational(m);
        bool fresh = _v1Seen.Add(Isakmp.MessageId(m));   // un mensaje repetido no prueba que el FortiGate siga ahí
        long now = Environment.TickCount64;
        foreach (var (type, body) in o.Payloads)
        {
            if (type == Isakmp.PayloadNotify)
            {
                var n = Isakmp.ParseNotify(body);
                if (n.Type == Isakmp.RUThere && n.Data.Length == 4)
                {
                    if (fresh) { V1Alive(); Interlocked.Increment(ref _dpdAnswered); }
                    await SendDpdAsync(sa.BuildDpd(Isakmp.RUThereAck, BinaryPrimitives.ReadUInt32BigEndian(n.Data)));
                }
                else if (n.Type == Isakmp.RUThereAck && n.Data.Length == 4 && fresh)
                {
                    long sequence = BinaryPrimitives.ReadUInt32BigEndian(n.Data);
                    if (Interlocked.CompareExchange(ref _dpdPending, -1, sequence) != sequence) continue;
                    Interlocked.Increment(ref _dpdAnsweredByPeer);
                    V1Alive();
                }
                else if (n.Type < Isakmp.FirstStatus && fresh) V1RenewalRefused(n.Type, now);
            }
            else if (type == Isakmp.PayloadDelete && fresh)
            {
                var d = Isakmp.ParseDelete(body);
                if (d.Protocol == Isakmp.ProtocolIsakmp)
                {
                    // Cerca del límite es un vencimiento normal; antes, una decisión del FortiGate
                    DisconnectInBackground(new Diagnosis(ConnectStage.Session, Loc.T("le FortiGate a fermé la session", "the FortiGate closed the session", "el FortiGate cerró la sesión"), ReconnectAdvice),
                        sendDelete: false, retry: _ikeLife.RenewDue(now));
                    return;
                }
                if (d.Protocol != Isakmp.ProtocolEsp) continue;
                foreach (uint spi in d.Spis.Where(s => s.Length == 4).Select(s => BinaryPrimitives.ReadUInt32BigEndian(s)))
                {
                    if (_esp is not { } esp || !esp.Contains(spi) || esp.Remove(spi) is not null) continue;
                    DisconnectInBackground(new Diagnosis(ConnectStage.Session, Loc.T("le FortiGate a fermé le tunnel", "the FortiGate closed the tunnel", "el FortiGate cerró el túnel"), ReconnectAdvice),
                        sendDelete: true, retry: _espLife.RenewDue(now));
                    return;
                }
            }
        }
    }

    private void V1RenewalRefused(ushort? code, long now)
    {
        lock (_ikeLock)
        {
            if (_v1Own is not { } own) return;
            own.Request.Dispose();
            _v1Own = null;
        }
        RenewalRefused(_espLife, 2, code, now);
    }

    private async Task HandleV1QuickModeAsync(IsakmpSa sa, byte[] m)
    {
        if (_esp is not { } esp || !IPAddress.TryParse(AssignedIp, out var ip)) return;
        uint id = Isakmp.MessageId(m);
        long now = Environment.TickCount64;

        OwnQuickMode? own;
        lock (_ikeLock) own = _v1Own is { } o && o.Request.MsgId == id ? o.Request : null;
        if (own is not null)
        {
            try
            {
                var (keys, confirmation, seconds) = own.Complete(m);
                lock (_ikeLock)
                {
                    if (_v1Own?.Request != own) { IkeChildSa.Wipe(keys); return; }
                    _v1Own = null;
                }
                own.Dispose();
                sa.Remember(m, confirmation);
                // Primero la confirmación: hasta recibirla, el FortiGate puede no aceptar tráfico con las claves nuevas. La salida
                // cambia con su primer paquete en la SA nueva o al borrar la anterior.
                await SendDpdAsync(confirmation);
                await InstallV1Async(sa, esp, keys, sendNow: false, own.Pfs, seconds, now);
            }
            catch (IkeNotifyException ex) { V1RenewalRefused(ex.Code, now); }
            return;
        }

        if (_v1Peer is { } peer && peer.MsgId == id)
        {
            peer.Confirm(m);
            _v1Peer = null;
            await InstallV1Async(sa, esp, peer.Keys, sendNow: true, peer.Pfs, Math.Min(peer.Seconds ?? _v1Phase2Seconds, _v1Phase2Seconds), now);
            return;
        }

        if (_v1Seen.Contains(id)) return;   // intercambio ya terminado: repetición antigua
        if (esp.Count >= EspSaSet.MaxSas) return;
        var offer = PeerQuickMode.Respond(sa, m, _espSuite, _pfsGroup, ip, _v1Remote, esp.OurSpis.ToList(), out ushort refused);
        _v1Seen.Add(id);
        V1Alive();
        if (offer is null)
        {
            await SendDpdAsync(sa.BuildInformational(Isakmp.PayloadNotify, Isakmp.Notify(Isakmp.ProtocolEsp, Array.Empty<byte>(), refused, Array.Empty<byte>())));
            Warn(Loc.T($"renouvellement des clés du tunnel refusé (code {refused})", $"tunnel key renewal refused (code {refused})", $"renovación de claves del túnel rechazada (código {refused})"), RenewalAdvice);
            return;
        }
        if (_v1Peer is { } abandoned) IkeChildSa.Wipe(abandoned.Keys);
        _v1Peer = offer;
        sa.Remember(m, offer.Message);
        await SendDpdAsync(offer.Message);
    }

    // Las claves anteriores se borran tras un plazo. Si dos renovaciones coinciden y no hay lugar, se adelanta la más antigua.
    private async Task InstallV1Async(IsakmpSa sa, EspSaSet esp, ChildSaKeys keys, bool sendNow, DhGroup? pfs, int seconds, long now)
    {
        if (esp.Count >= EspSaSet.MaxSas && esp.Remove(esp.OurSpis[0]) is { } oldest) await SendDpdAsync(sa.BuildDeleteEsp(oldest));
        var old = esp.OurSpis;
        try
        {
            if (esp.Contains(keys.ResponderSpi)) throw Isakmp.Malformed();
            esp.Add(keys, sendNow);
        }
        catch (Exception) { IkeChildSa.Wipe(keys); throw; }
        lock (_ikeLock)
            foreach (uint spi in old)
                if (_v1Retiring.All(r => r.Spi != spi)) _v1Retiring.Add((spi, now + OldChildKeepMs));
        V1Alive();
        _espLife = new KeyLifetime(seconds);
        _espLife.Start(now);
        RenewalDone();
        LogTunnelKeysRenewed(pfs);
    }
}
