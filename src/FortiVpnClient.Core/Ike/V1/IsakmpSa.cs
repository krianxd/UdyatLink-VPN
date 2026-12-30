using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace FortiVpnClient.Core.Ike.V1;

// Mensaje descifrado. Rest: payloads que siguen al HASH, sin relleno (lo que ese HASH protege).
internal sealed record Opened(List<(byte Type, byte[] Body)> Payloads, byte[] Rest, byte[] NextIv)
{
    public byte[]? Find(byte type) => Payloads.FirstOrDefault(p => p.Type == type).Body;
    public byte[] Need(byte type) => Find(type) ?? throw Isakmp.Malformed();
}

// Claves de la Fase 1 de IKEv1 (RFC 2409 §5) y cifrado de sus mensajes: AES-CBC, con un IV encadenado por intercambio.
internal sealed class IsakmpSa
{
    public required ulong CookieI { get; init; }
    public required ulong CookieR { get; init; }
    public required IkeSuite Suite { get; init; }
    public byte[] Skeyid { get; private init; } = Array.Empty<byte>();   // solo para los HASH de la Fase 1
    public byte[] SkeyidD { get; private init; } = Array.Empty<byte>();
    public byte[] SkeyidA { get; private init; } = Array.Empty<byte>();
    public byte[] Key { get; private init; } = Array.Empty<byte>();
    public byte[] LastBlock { get; set; } = Array.Empty<byte>();         // IV inicial y, terminada la Fase 1, su último bloque
    public bool PeerDpd { get; set; }
    public int Lifetime { get; set; }                                    // segundos

    // Último mensaje del FortiGate por intercambio -> nuestra respuesta: si lo repite, se perdió la respuesta
    private readonly ConcurrentQueue<(byte[] Digest, byte[] Reply)> _replies = new();
    private const int MaxReplies = 8;

    public void Remember(byte[] message, byte[] reply)
    {
        _replies.Enqueue((SHA256.HashData(message), reply));
        while (_replies.Count > MaxReplies) _replies.TryDequeue(out _);
    }

    public byte[]? ReplyTo(byte[] message)
    {
        byte[] d = SHA256.HashData(message);
        return _replies.FirstOrDefault(r => r.Digest.AsSpan().SequenceEqual(d)).Reply;
    }

    public static IsakmpSa Derive(IkeSuite suite, byte[] psk, byte[] shared, byte[] nonceI, byte[] nonceR,
        ulong cookieI, ulong cookieR, byte[] keI, byte[] keR)
    {
        byte[] Prf(byte[] key, params byte[][] data)
        {
            byte[] all = Isakmp.Concat(data);
            try { return CryptoAlgorithms.Hmac(suite.Hash, key, all); }
            finally { CryptographicOperations.ZeroMemory(all); }
        }
        byte[] cookies = Cookies(cookieI, cookieR);
        byte[] skeyid = Prf(psk, nonceI, nonceR);
        byte[] d = Prf(skeyid, shared, cookies, new byte[] { 0 });
        byte[] a = Prf(skeyid, d, shared, cookies, new byte[] { 1 });
        byte[] e = Prf(skeyid, a, shared, cookies, new byte[] { 2 });
        byte[] key = ExpandKey(suite, e);
        CryptographicOperations.ZeroMemory(e);
        return new IsakmpSa
        {
            CookieI = cookieI, CookieR = cookieR, Suite = suite, Skeyid = skeyid, SkeyidD = d, SkeyidA = a, Key = key,
            LastBlock = Isakmp.HashData(suite.Hash, Isakmp.Concat(keI, keR))[..CryptoAlgorithms.CbcIvLength],
        };
    }

    // RFC 2409, apéndice B: si SKEYID_e es más corta que la clave AES, se amplía
    internal static byte[] ExpandKey(IkeSuite suite, byte[] skeyidE)
    {
        int len = CryptoAlgorithms.KeyBits(suite.Encryption) / 8;
        if (skeyidE.Length >= len) return skeyidE[..len];
        var all = new List<byte>();
        for (byte[] k = { 0 }; all.Count < len;)
            all.AddRange(k = CryptoAlgorithms.Hmac(suite.Hash, skeyidE, k));
        return all.Take(len).ToArray();
    }

    private static byte[] Cookies(ulong i, ulong r) =>
        Isakmp.Concat(Isakmp.U32((uint)(i >> 32)), Isakmp.U32((uint)i), Isakmp.U32((uint)(r >> 32)), Isakmp.U32((uint)r));
    public byte[] CookieBytes => Cookies(CookieI, CookieR);

    public byte[] NatHash(System.Net.IPAddress ip, int port) =>
        Isakmp.HashData(Suite.Hash, Isakmp.Concat(CookieBytes, ip.GetAddressBytes(), Isakmp.U16((ushort)port)));

    // HASH_I y HASH_R de la Fase 1
    public byte[] AuthHash(byte[] ownKe, byte[] otherKe, bool initiator, byte[] saBody, byte[] idBody)
    {
        byte[] cookies = initiator ? CookieBytes : Cookies(CookieR, CookieI);
        return CryptoAlgorithms.Hmac(Suite.Hash, Skeyid, Isakmp.Concat(ownKe, otherKe, cookies, saBody, idBody));
    }

    public byte[] FirstIv(uint msgId) => Isakmp.HashData(Suite.Hash, Isakmp.Concat(LastBlock, Isakmp.U32(msgId)))[..CryptoAlgorithms.CbcIvLength];

    // Un identificador nuevo, nunca 0 (reservado para la Fase 1)
    public static uint NewMessageId()
    {
        uint id;
        do id = BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4)); while (id == 0);
        return id;
    }

    // plain se borra: puede llevar la contraseña
    public (byte[] Message, byte[] NextIv) Seal(byte exchange, uint msgId, byte[] iv, byte first, byte[] plain)
    {
        const int block = CryptoAlgorithms.AesBlock;
        var padded = new byte[(plain.Length + block - 1) / block * block];
        plain.CopyTo(padded, 0);
        byte[] cipher = CryptoAlgorithms.AesCbc(Key, iv, padded, encrypt: true);
        CryptographicOperations.ZeroMemory(padded);
        CryptographicOperations.ZeroMemory(plain);
        return (Isakmp.Build(CookieI, CookieR, first, exchange, Isakmp.FlagEncrypted, msgId, cipher), cipher[^block..]);
    }

    // HASH = prf(SKEYID_a, prefijo | payloads), y luego los payloads
    public (byte[] Message, byte[] NextIv) SealHashed(byte exchange, uint msgId, byte[] iv, byte[] hashPrefix, params (byte Type, byte[] Body)[] items)
    {
        byte[] rest = Isakmp.Chain(items);
        byte[] signed = Isakmp.Concat(hashPrefix, rest);
        byte[] hash = CryptoAlgorithms.Hmac(Suite.Hash, SkeyidA, signed);
        CryptographicOperations.ZeroMemory(signed);
        CryptographicOperations.ZeroMemory(rest);
        return Seal(exchange, msgId, iv, Isakmp.PayloadHash, Isakmp.Chain(items.Prepend((Isakmp.PayloadHash, hash)).ToArray()));
    }

    // Sin comprobar aún la autenticidad: quien llama verifica el HASH antes de usar el contenido
    public Opened Open(byte[] m, byte[] iv)
    {
        const int block = CryptoAlgorithms.AesBlock;
        int len = m.Length - Isakmp.HeaderSize;
        if (!Isakmp.IsEncrypted(m) || len < block || len % block != 0) throw Isakmp.Malformed();
        byte[] plain = CryptoAlgorithms.AesCbc(Key, iv, m[Isakmp.HeaderSize..], encrypt: false);
        var payloads = Isakmp.Parse(m[16], plain, out int end);
        int hash = payloads.Count > 0 && payloads[0].Type == Isakmp.PayloadHash ? 4 + payloads[0].Body.Length : 0;
        return new Opened(payloads, plain[hash..end], m[^block..]);
    }

    public Opened OpenHashed(byte[] m, byte[] iv, byte[] hashPrefix)
    {
        var o = Open(m, iv);
        byte[] expected = CryptoAlgorithms.Hmac(Suite.Hash, SkeyidA, Isakmp.Concat(hashPrefix, o.Rest));
        if (o.Payloads.Count == 0 || o.Payloads[0].Type != Isakmp.PayloadHash || !CryptographicOperations.FixedTimeEquals(expected, o.Payloads[0].Body))
            throw new CryptographicException("HASH");
        return o;
    }

    // Intercambio informativo nuevo: un aviso o un borrado, sin acuse de recibo
    public byte[] BuildInformational(byte type, byte[] body)
    {
        uint id = NewMessageId();
        return SealHashed(Isakmp.Informational, id, FirstIv(id), Isakmp.U32(id), (type, body)).Message;
    }

    public Opened OpenInformational(byte[] m)
    {
        uint id = Isakmp.MessageId(m);
        return OpenHashed(m, FirstIv(id), Isakmp.U32(id));
    }

    public byte[] BuildDpd(ushort type, uint sequence) =>
        BuildInformational(Isakmp.PayloadNotify, Isakmp.Notify(Isakmp.ProtocolIsakmp, CookieBytes, type, Isakmp.U32(sequence)));
    public byte[] BuildDeleteEsp(uint spi) =>
        BuildInformational(Isakmp.PayloadDelete, Isakmp.Delete(Isakmp.ProtocolEsp, Isakmp.U32(spi)));
    public byte[] BuildDeleteSelf() =>
        BuildInformational(Isakmp.PayloadDelete, Isakmp.Delete(Isakmp.ProtocolIsakmp, CookieBytes));

    public void Wipe()
    {
        foreach (var k in new[] { Skeyid, SkeyidD, SkeyidA, Key }) CryptographicOperations.ZeroMemory(k);
    }
}
