using System;

namespace FortiVpnClient.Core.Session;

// Duración de unas claves (Fase 1 o Fase 2) fijada en el perfil. null = decide el FortiGate: el cliente no renueva por
// su cuenta ni limita el uso. Con duración: se renueva antes del límite y, llegado el límite, las claves no se usan más.
internal sealed class KeyLifetime
{
    public const int MinSeconds = 300, MaxSeconds = 172_800;
    public const int RetrySeconds = 30;

    private readonly long? _lifeMs;
    private long _start, _renewAt;

    public KeyLifetime(int? seconds = null) => _lifeMs = seconds * 1000L;

    // Claves nuevas. El margen (10 %, entre 1 y 10 minutos) deja tiempo para reintentar; la parte aleatoria evita que
    // cliente y FortiGate renueven a la vez.
    public void Start(long now)
    {
        _start = now;
        if (_lifeMs is not { } life) return;
        long margin = Math.Clamp(life / 10, 60_000, 600_000);
        _renewAt = now + life - margin - Random.Shared.NextInt64(Math.Min(life / 20, 300_000) + 1);
    }

    public bool RenewDue(long now) => _lifeMs is not null && now >= _renewAt;
    public bool Expired(long now) => _lifeMs is { } life && now - _start >= life;
    public void Postpone(long now) => _renewAt = now + RetrySeconds * 1000;
    public void RetryNow(long now) => _renewAt = now;
}