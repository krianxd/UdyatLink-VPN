using System;
using System.Collections.Generic;
using System.Linq;

namespace FortiVpnClient.Core.Session;

// Reconexión automática: decide cuándo reintentar una conexión que ya estaba establecida y se perdió.
// No guarda secretos ni conecta: la aplicación los lee de su almacén en cada intento. Se usa desde un solo hilo (la interfaz).
//  - Solo si el motor indica que el fallo es de red (VpnSession.CanRetry). Un rechazo de credenciales la detiene.
//  - Nunca después de una desconexión pedida por el usuario.
//  - Espera creciente, y un máximo de intentos.
public sealed class AutoReconnect
{
    internal static readonly int[] DelaysSeconds = { 2, 5, 10, 20, 40, 60 };
    public const int MaxAttempts = 120;                                   // unas 2 horas
    internal static readonly TimeSpan Stable = TimeSpan.FromSeconds(60);  // conectada este tiempo: la espera vuelve a empezar
    internal static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(10);   // el motor no empezó el intento pedido

    private sealed class Entry
    {
        public bool Established, Cancelled;
        public int Attempts;
        public DateTime? ConnectedAt, Due, RequestedAt;
    }

    private readonly Dictionary<Guid, Entry> _entries = new();

    // En espera, o con el intento pedido y aún sin empezar
    public bool IsWaiting(Guid id) => _entries.TryGetValue(id, out var e) && (e.Due ?? e.RequestedAt) is not null;
    public int Attempt(Guid id) => _entries.TryGetValue(id, out var e) ? e.Attempts : 0;

    // El usuario conecta: empieza de cero
    public void Reset(Guid id) => _entries.Remove(id);

    // El usuario desconecta: sin reintentos hasta que vuelva a conectar, aunque llegue un estado anterior
    public void Cancel(Guid id) => _entries[id] = new Entry { Cancelled = true };

    public void CancelAll()
    {
        foreach (var id in _entries.Keys.ToList()) Cancel(id);
    }

    // Estado recibido del motor. Devuelve las conexiones que acaban de pasar a espera, con los segundos hasta el intento.
    public IReadOnlyList<(Guid Id, int Seconds)> Update(IReadOnlyCollection<(Guid Id, string State, bool CanRetry)> sessions, DateTime now)
    {
        var scheduled = new List<(Guid, int)>();
        // Terminada sin problema que mostrar: desconexión normal
        foreach (var id in _entries.Keys.Where(k => sessions.All(s => s.Id != k)).ToList()) _entries.Remove(id);

        foreach (var (id, state, canRetry) in sessions)
        {
            var e = _entries.GetValueOrDefault(id);
            if (e?.Cancelled == true)
            {
                if (state == "Disconnected") _entries.Remove(id);
                continue;
            }
            switch (state)
            {
                case "Connected":
                    e ??= _entries[id] = new Entry();
                    e.Established = true;
                    e.ConnectedAt ??= now;
                    e.Due = e.RequestedAt = null;
                    break;
                case "Connecting":
                    if (e is not null) e.Due = e.RequestedAt = null;
                    break;
                case "Disconnected" when e is { Established: true }:
                    if (!canRetry) { _entries.Remove(id); break; }
                    if (e.Due is not null || e.RequestedAt is not null) break;   // ya en espera, o intento recién pedido
                    if (e.ConnectedAt is { } since && now - since >= Stable) e.Attempts = 0;
                    e.ConnectedAt = null;
                    if (Schedule(id, e, now) is { } seconds) scheduled.Add((id, seconds));
                    break;
            }
        }
        return scheduled;
    }

    // Conexiones cuyo intento corresponde ahora (llamar cada segundo)
    public IReadOnlyList<Guid> TakeDue(DateTime now)
    {
        var due = new List<Guid>();
        foreach (var (id, e) in _entries.ToList())
        {
            if (e.RequestedAt is { } asked && now - asked >= StartTimeout)
            {
                e.RequestedAt = null;
                Schedule(id, e, now);
            }
            else if (e.Due is { } at && now >= at)
            {
                e.Due = null;
                e.RequestedAt = now;
                due.Add(id);
            }
        }
        return due;
    }

    private int? Schedule(Guid id, Entry e, DateTime now)
    {
        if (e.Attempts >= MaxAttempts) { _entries.Remove(id); return null; }
        int seconds = DelaysSeconds[Math.Min(e.Attempts, DelaysSeconds.Length - 1)];
        e.Attempts++;
        e.Due = now.AddSeconds(seconds);
        return seconds;
    }
}