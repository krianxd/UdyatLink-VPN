using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Esp;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Core.Session;

// Renovaciones iniciadas por el cliente cuando el perfil fija una duración de Fase 1 o Fase 2.
//  - Una sola petición propia pendiente (ventana de 1, RFC 7296 §2.3), compartida con la verificación de presencia.
//  - Mientras una renovación propia espera respuesta, las del FortiGate reciben TEMPORARY_FAILURE (§2.25).
//  - Si las claves llegan a su límite sin renovarse, la conexión termina: nunca se usan vencidas.
public sealed partial class VpnSession
{
    private const ushort TemporaryFailureCode = 43;

    private sealed class OwnRequest
    {
        public required IkeSa Sa { get; init; }
        public required uint MsgId { get; init; }
        public required byte Exchange { get; init; }
        public required byte[] Message { get; init; }
        public required bool Vital { get; init; }        // sin respuesta: el FortiGate no está (falso al borrar la IKE SA antigua)
        public required Func<List<(byte Type, byte[] Body)>, Task> Done { get; init; }
        public OwnRekey? Rekey { get; init; }
        public int Attempts { get; set; } = 1;
        public long SentTick { get; set; }
    }

    private OwnRequest? _own;   // protegido por _ikeLock
    private KeyLifetime _ikeLife = new(), _espLife = new();
    private DhGroup? _ownPfs;   // grupo ofrecido en nuestras renovaciones de Fase 2
    private byte[]? _tsi, _tsr;
    private bool _renewWarned;
    private uint? _childToDelete;   // Child SA reemplazada (o no válida) cuyo borrado falta pedir. Un solo hilo a la vez la usa: _ikeLock

    private bool OwnRekeyPending { get { lock (_ikeLock) return _own?.Rekey is not null; } }

    internal void StartKeyClocks(VpnProfile profile, byte[]? tsi, byte[]? tsr, long now)
    {
        (_ikeLife, _espLife) = (new KeyLifetime(profile.Phase1Lifetime), new KeyLifetime(profile.Phase2Lifetime));
        _ikeLife.Start(now);
        _espLife.Start(now);
        // PFS sin elegir: se ofrece primero el grupo de Fase 1 y, solo si el FortiGate lo rechaza, sin PFS
        _ownPfs = profile.PfsGroup ?? profile.DhGroup;
        (_tsi, _tsr, _renewWarned, _childToDelete) = (tsi, tsr, false, null);
    }

    private void DropOwnRequest()
    {
        lock (_ikeLock)
        {
            _own?.Rekey?.Dispose();
            _own = null;
        }
    }

    // Llamado por el bucle de mantenimiento. true: la conexión se está cortando.
    internal async Task<bool> MaintainKeysAsync(long now)
    {
        if (_v1 is { } v1) return await MaintainV1Async(v1, now);
        foreach (var (life, phase) in new[] { (_ikeLife, 1), (_espLife, 2) })
            if (life.Expired(now))
            {
                DisconnectInBackground(new Diagnosis(ConnectStage.Session,
                    Loc.T($"les clés de la Phase {phase} ont atteint leur durée maximale sans être renouvelées", $"the Phase {phase} keys reached their maximum lifetime without being renewed",
                          $"las claves de Fase {phase} llegaron a su duración máxima sin renovarse"),
                    RenewalAdvice), sendDelete: true);
                return true;
            }

        OwnRequest? own;
        byte[]? again = null;
        bool lost = false;
        lock (_ikeLock)
        {
            own = _own;
            if (own is not null && now - own.SentTick >= DpdRetrySeconds * 1000)
            {
                if (own.Attempts < DpdMaxAttempts)
                {
                    own.Attempts++;
                    own.SentTick = now;
                    again = own.Message;   // retransmisión: mismo mensaje
                }
                else
                {
                    lost = own.Vital;
                    own.Rekey?.Dispose();
                    _own = null;
                    if (!lost) own.Sa.DeletedTick ??= now;
                }
            }
        }
        if (lost)
        {
            DisconnectInBackground(new Diagnosis(ConnectStage.Session,
                Loc.T("le FortiGate ne répond pas à la demande de renouvellement des clés", "the FortiGate does not answer the key renewal request", "el FortiGate no responde a la solicitud de renovación de claves"),
                Loc.T("Vérifie ta connexion Internet, puis reconnecte-toi. Si ça se répète, vide les durées des Phases 1 et 2 dans le profil.",
                      "Check your Internet connection, then reconnect. If it happens again, clear the Phase 1 and 2 lifetimes in the profile.",
                      "Verificar la conexión a Internet y reconectar. Si se repite, dejar vacías las duraciones de Fase 1 y Fase 2 en el perfil.")),
                sendDelete: false);
            return true;
        }
        if (again is not null) await SendDpdAsync(again);
        if (own is not null) return false;

        bool delete;
        lock (_ikeLock) delete = _childToDelete is not null;
        if (delete) await DeleteReplacedChildAsync();
        else if (_ikeLife.RenewDue(now)) await StartIkeRenewalAsync(now);
        else if (_espLife.RenewDue(now)) await StartChildRenewalAsync(now);
        return false;
    }

    private static string RenewalAdvice =>
        Loc.T("Reconnecte-toi. Si ça se répète, compare le PFS, les algorithmes et les durées du profil avec le FortiGate, ou vide les durées.",
              "Reconnect. If it happens again, compare the profile's PFS, algorithms and lifetimes with the FortiGate, or clear the lifetimes.",
              "Reconectar. Si se repite, comparar el PFS, los algoritmos y las duraciones del perfil con el FortiGate, o dejar vacías las duraciones.");

    // Envía una petición por la IKE SA vigente (o por « on »). false: hay otra petición o una renovación en curso.
    private async Task<bool> SendOwnAsync(byte exchange, byte first, byte[] inner, bool vital,
        Func<List<(byte Type, byte[] Body)>, Task> done, OwnRekey? rekey = null, IkeSa? on = null)
    {
        byte[] message;
        lock (_ikeLock)
        {
            var sa = on ?? _ike;
            if (sa is null || _own is not null || _ikeNext is not null || Volatile.Read(ref _dpdPending) >= 0) return false;
            uint id = sa.NextMsgId++;
            message = IkeLogin.BuildSkMessage(sa.SpiI, sa.SpiR, sa.Keys, exchange, sa.RequestFlags, id, first, inner);
            _own = new OwnRequest
            {
                Sa = sa, MsgId = id, Exchange = exchange, Message = message, Vital = vital, Done = done, Rekey = rekey,
                SentTick = Environment.TickCount64
            };
        }
        await SendDpdAsync(message);
        return true;
    }

    // Respuesta a nuestra petición pendiente. false: no es para ella.
    private async Task<bool> HandleOwnReplyAsync(IkeSa sa, byte exchange, uint msgId, byte[] msg)
    {
        OwnRequest? own;
        lock (_ikeLock) own = _own;
        if (own is null || own.Sa != sa || own.MsgId != msgId || own.Exchange != exchange) return false;
        List<(byte Type, byte[] Body)> inner;
        try { inner = IkeLogin.DecryptInner(msg, sa.Keys); }
        catch (Exception) { return true; }   // falsificada o dañada: se sigue esperando
        lock (_ikeLock)
        {
            if (_own != own) return true;
            _own = null;
        }
        Volatile.Write(ref _lastRxTick, Environment.TickCount64);
        try { await own.Done(inner); }
        finally { own.Rekey?.Dispose(); }
        return true;
    }

    // ---------------------------------------------------------------- Fase 2

    private async Task StartChildRenewalAsync(long now)
    {
        if (_esp is not { } esp || _tsi is null || _tsr is null || esp.Count >= EspSaSet.MaxSas) return;
        var rekey = new OwnChildRekey(_espSuite, _ownPfs, esp.NewestInboundSpi, esp.OurSpis, _tsi, _tsr);
        IkeSa? sa;
        lock (_ikeLock) sa = _ike;
        if (sa is null || !await SendOwnAsync(ExchangeCreateChildSa, rekey.FirstPayload, rekey.Inner, vital: true,
                reply => ChildRenewedAsync(reply, rekey, sa, esp), rekey, sa))
            rekey.Dispose();   // ocupado: se intenta en la próxima vuelta
    }

    private async Task ChildRenewedAsync(List<(byte Type, byte[] Body)> reply, OwnChildRekey rekey, IkeSa sa, EspSaSet esp)
    {
        long now = Environment.TickCount64;
        ChildSaKeys keys;
        try { keys = rekey.Complete(reply, sa.Keys, esp.PeerSpis); }
        catch (IkeNotifyException ex)
        {
            if (ex.Code == ChildSaRekey.NoProposalChosen && _pfsGroup is null && _ownPfs is not null)
            {
                _ownPfs = null;            // el perfil deja el PFS a criterio del FortiGate, y no lo acepta
                _espLife.RetryNow(now);
            }
            else RenewalRefused(_espLife, 2, ex.Code, now);
            return;
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException)
        {
            RenewalRefused(_espLife, 2, null, now);
            lock (_ikeLock) _childToDelete = rekey.NewSpi;   // el FortiGate creó una SA que aquí no existe
            await DeleteReplacedChildAsync();
            return;
        }
        esp.Add(keys, sendNow: true);
        _espLife.Start(now);
        RenewalDone();
        LogTunnelKeysRenewed(rekey.Pfs);
        // Quien pide la renovación borra la SA antigua (§2.8). Se conserva hasta la respuesta por los paquetes en camino.
        lock (_ikeLock) _childToDelete = rekey.OldSpi;
        await DeleteReplacedChildAsync();
    }

    // Si hay otra petición en curso, queda pendiente y la envía el bucle de mantenimiento
    private async Task DeleteReplacedChildAsync()
    {
        uint? spi;
        lock (_ikeLock) spi = _childToDelete;
        if (spi is not { } old) return;
        await SendOwnAsync(IkeConstants.ExchangeInformational, PayloadType.Delete, DeleteEsp(old), vital: true, _ =>
        {
            lock (_ikeLock) _childToDelete = null;
            _esp?.Remove(old);
            return Task.CompletedTask;
        });
    }

    private void RenewalDone()
    {
        if (!_renewWarned) return;
        _renewWarned = false;
        ClearWarning();
    }

    private static byte[] DeleteEsp(uint spi)
    {
        byte[] body = { ProtocolEsp, 4, 0, 1, 0, 0, 0, 0 };
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(4), spi);
        return IkePayloads.Chain((PayloadType.Delete, body));
    }

    // ---------------------------------------------------------------- Fase 1

    private async Task StartIkeRenewalAsync(long now)
    {
        IkeSa? sa;
        lock (_ikeLock) sa = _ike;
        if (sa is null) return;
        var rekey = new OwnIkeRekey(sa.Keys.Suite);
        if (!await SendOwnAsync(ExchangeCreateChildSa, rekey.FirstPayload, rekey.Inner, vital: true, reply => IkeRenewedAsync(reply, rekey, sa), rekey, sa))
            rekey.Dispose();
    }

    private async Task IkeRenewedAsync(List<(byte Type, byte[] Body)> reply, OwnIkeRekey rekey, IkeSa old)
    {
        long now = Environment.TickCount64;
        IkeSaRekey.Renewed renewed;
        try { renewed = rekey.Complete(reply, old.Keys); }
        catch (IkeNotifyException ex) { RenewalRefused(_ikeLife, 1, ex.Code, now); return; }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException)
        {
            RenewalRefused(_ikeLife, 1, null, now);
            return;
        }

        IkeSa? dropped;
        lock (_ikeLock)
        {
            if (_ike != old) { IkeKeyDerivation.Wipe(renewed.Keys); return; }   // el FortiGate la reemplazó antes
            dropped = _ikeOld;
            _ikeOld = old;
            _ike = new IkeSa(renewed, weInitiated: true);
        }
        dropped?.Wipe();
        _ikeLife.Start(now);
        RenewalDone();
        LogIkeKeysRenewed();
        bool sent = await SendOwnAsync(IkeConstants.ExchangeInformational, PayloadType.Delete,
            IkePayloads.Chain((PayloadType.Delete, new byte[] { ProtocolIke, 0, 0, 0 })), vital: false,
            _ => { old.DeletedTick ??= Environment.TickCount64; return Task.CompletedTask; }, on: old);
        if (!sent) old.DeletedTick ??= now;
    }

    // Rechazo o respuesta inválida (code null): se reintenta cada 30 s hasta el límite de las claves
    private void RenewalRefused(KeyLifetime life, int phase, ushort? code, long now)
    {
        life.Postpone(now);
        if (code == TemporaryFailureCode || _renewWarned) return;   // el FortiGate está ocupado, o ya se avisó
        _renewWarned = true;
        string detail = code?.ToString() ?? Loc.T("réponse invalide", "invalid response", "respuesta inválida");
        Warn(Loc.T($"le FortiGate a refusé de renouveler les clés de la Phase {phase} ({detail})", $"the FortiGate refused to renew the Phase {phase} keys ({detail})",
                   $"el FortiGate rechazó renovar las claves de Fase {phase} ({detail})"),
             Loc.T("Nouvel essai toutes les 30 s ; la connexion se terminera à la durée maximale. ", "Retrying every 30 s; the connection will end at the maximum lifetime. ",
                   "Se reintenta cada 30 s; la conexión terminará al cumplirse la duración máxima. ") + RenewalAdvice);
    }

    private void LogTunnelKeysRenewed(DhGroup? group)
    {
        string pfs = group is { } g ? $"PFS {CryptoAlgorithms.Name(g)}" : Loc.T("sans PFS", "without PFS", "sin PFS");
        _log(Loc.T($"Clés du tunnel renouvelées ({pfs})", $"Tunnel keys renewed ({pfs})", $"Claves del túnel renovadas ({pfs})"));
    }

    private void LogIkeKeysRenewed() =>
        _log(Loc.T("Clés de la session IKE renouvelées", "IKE session keys renewed", "Claves de la sesión IKE renovadas"));
}