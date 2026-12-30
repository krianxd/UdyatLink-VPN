using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Core.Esp;

// Child SA vigentes de una conexión. Normalmente una; dos mientras el FortiGate renueva las claves (RFC 7296 §2.8):
//  - entrada: se aceptan ambas, según el SPI;
//  - salida: se sigue con la antigua hasta recibir un paquet válido en la nueva o hasta que se borre la antigua.
// Los cambios se hacen desde el hilo de recepción. El candado evita cifrar con claves que se están borrando.
public sealed class EspSaSet
{
    public const int MaxSas = 4;

    private sealed record Entry(ChildSaKeys Keys, EspSession Session);

    private readonly object _lock = new();
    private volatile Entry[] _all;
    private Entry _outbound;
    private bool _closed;
    private readonly Queue<uint> _retired = new();   // SPI propios recién borrados: paquetes en vuelo, no es un error
    private int _format, _spi, _icv, _replay, _padding;   // rechazos de las SA ya borradas y de SPI desconocidos

    public EspSaSet(ChildSaKeys first) => _all = new[] { _outbound = new Entry(first, new EspSession(first)) };

    public int Count => _all.Length;
    public IReadOnlyList<uint> PeerSpis => _all.Select(e => e.Keys.ResponderSpi).ToList();
    public IReadOnlyList<uint> OurSpis => _all.Select(e => e.Keys.InitiatorSpi).ToList();
    public uint NewestInboundSpi => _all[^1].Keys.InitiatorSpi;
    public uint CurrentInboundSpi { get { lock (_lock) return _outbound.Keys.InitiatorSpi; } }

    public int RejectedFormat => _format + _all.Sum(e => e.Session.RejectedFormat);
    public int RejectedSpi => _spi + _all.Sum(e => e.Session.RejectedSpi);
    public int RejectedIcv => _icv + _all.Sum(e => e.Session.RejectedIcv);
    public int RejectedReplay => _replay + _all.Sum(e => e.Session.RejectedReplay);
    public int RejectedPadding => _padding + _all.Sum(e => e.Session.RejectedPadding);

    public byte[] Encrypt(byte[] ip)
    {
        lock (_lock)
        {
            if (_closed) throw new ObjectDisposedException(nameof(EspSaSet));
            return _outbound.Session.Encrypt(ip);
        }
    }

    public byte[]? Decrypt(byte[] pkt)
    {
        if (pkt.Length < 8) { _format++; return null; }
        uint spi = BinaryPrimitives.ReadUInt32BigEndian(pkt);
        var all = _all;
        int i = Array.FindIndex(all, e => e.Keys.InitiatorSpi == spi);
        if (i < 0)
        {
            if (!_retired.Contains(spi)) _spi++;
            return null;
        }
        byte[]? ip = all[i].Session.Decrypt(pkt);
        // Paquete auténtico en una SA más nueva: el FortiGate ya la usa, la salida puede cambiar
        if (ip is not null && i > Array.IndexOf(all, _outbound))
            lock (_lock) _outbound = all[i];
        return ip;
    }

    // sendNow: renovación pedida por el cliente; el FortiGate ya respondió, por lo que la SA nueva está lista para recibir
    public void Add(ChildSaKeys keys, bool sendNow = false)
    {
        lock (_lock)
        {
            if (_closed || _all.Length >= MaxSas) throw new InvalidOperationException("Child SA");
            _all = _all.Append(new Entry(keys, new EspSession(keys))).ToArray();
            if (sendNow) _outbound = _all[^1];
        }
    }

    // Borra una SA (SPI del FortiGate, o el nuestro). Devuelve nuestro SPI, o null si no existe o es la última:
    // en ese caso el túnel termina y lo decide la sesión.
    public uint? Remove(uint spi)
    {
        lock (_lock)
        {
            var e = Find(spi);
            if (e is null || _all.Length == 1) return null;
            _all = _all.Where(x => x != e).ToArray();
            if (_outbound == e) _outbound = _all[^1];
            _format += e.Session.RejectedFormat; _spi += e.Session.RejectedSpi; _icv += e.Session.RejectedIcv;
            _replay += e.Session.RejectedReplay; _padding += e.Session.RejectedPadding;
            _retired.Enqueue(e.Keys.InitiatorSpi);
            if (_retired.Count > MaxSas) _retired.Dequeue();
            IkeChildSa.Wipe(e.Keys);
            return e.Keys.InitiatorSpi;
        }
    }

    public bool Contains(uint spi) => Find(spi) is not null;

    private Entry? Find(uint spi) =>
        _all.FirstOrDefault(e => e.Keys.ResponderSpi == spi) ?? _all.FirstOrDefault(e => e.Keys.InitiatorSpi == spi);

    // Fin de la sesión: claves borradas, ningún paquete más puede cifrarse
    public void Close()
    {
        lock (_lock)
        {
            _closed = true;
            foreach (var e in _all) IkeChildSa.Wipe(e.Keys);
        }
    }
}
