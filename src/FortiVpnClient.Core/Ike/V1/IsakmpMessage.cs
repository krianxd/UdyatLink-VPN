using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using FortiVpnClient.Core.Localization;

namespace FortiVpnClient.Core.Ike.V1;

// Constantes y formato de los mensajes IKEv1 (RFC 2407, 2408, 2409, 3706, 3947).
internal static class Isakmp
{
    public const int HeaderSize = 28;
    public const byte Version = 0x10, FlagEncrypted = 0x01;

    public const byte MainMode = 2, AggressiveMode = 4, Informational = 5, Transaction = 6, QuickMode = 32;

    public const byte PayloadSa = 1, PayloadKe = 4, PayloadId = 5, PayloadHash = 8, PayloadNonce = 10, PayloadNotify = 11,
        PayloadDelete = 12, PayloadVendor = 13, PayloadAttributes = 14, PayloadNatD = 20;

    public const byte ProtocolIsakmp = 1, ProtocolEsp = 3;

    // Notify
    public const ushort NoProposalChosen = 14, InvalidId = 18, FirstStatus = 16384;
    public const ushort ResponderLifetime = 24576, RUThere = 36136, RUThereAck = 36137;

    public static readonly byte[] VendorNatT = Convert.FromHexString("4A131C81070358455C5728F20E95452F");    // RFC 3947
    public static readonly byte[] VendorXAuth = Convert.FromHexString("09002689DFD6B712");
    public static readonly byte[] VendorDpd = Convert.FromHexString("AFCAD71368A1F1C96B8696FC77570100");     // RFC 3706
    public static readonly byte[] VendorUnity = Convert.FromHexString("12F5F28C457168A9702D9FE274CC0100");   // lista de redes (split tunnel)

    public static InvalidDataException Malformed() =>
        new(Loc.T("Message IKEv1 mal formé.", "Malformed IKEv1 message.", "Mensaje IKEv1 mal formado."));

    public static byte[] U16(ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, v); return b; }
    public static byte[] U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }

    public static byte[] Concat(params byte[][] parts)
    {
        var r = new byte[parts.Sum(p => p.Length)];
        int o = 0;
        foreach (var p in parts) { p.CopyTo(r, o); o += p.Length; }
        return r;
    }

    // En un solo búfer: puede contener la contraseña (XAuth) y quien llama lo borra
    public static byte[] Chain(params (byte Type, byte[] Body)[] items)
    {
        var r = new byte[items.Sum(i => 4 + i.Body.Length)];
        int o = 0;
        for (int i = 0; i < items.Length; i++)
        {
            r[o] = i + 1 < items.Length ? items[i + 1].Type : (byte)0;
            BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(o + 2), (ushort)(4 + items[i].Body.Length));
            items[i].Body.CopyTo(r, o + 4);
            o += 4 + items[i].Body.Length;
        }
        return r;
    }

    // end: posición tras el último payload (lo que sigue es relleno)
    public static List<(byte Type, byte[] Body)> Parse(byte first, byte[] data, out int end)
    {
        var list = new List<(byte, byte[])>();
        int o = 0;
        for (byte type = first; type != 0;)
        {
            if (o + 4 > data.Length) throw Malformed();
            int len = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(o + 2));
            if (len < 4 || o + len > data.Length) throw Malformed();
            list.Add((type, data[(o + 4)..(o + len)]));
            type = data[o];
            o += len;
        }
        end = o;
        return list;
    }

    public static byte[] Build(ulong cookieI, ulong cookieR, byte first, byte exchange, byte flags, uint msgId, byte[] payload)
    {
        var m = new byte[HeaderSize + payload.Length];
        BinaryPrimitives.WriteUInt64BigEndian(m, cookieI);
        BinaryPrimitives.WriteUInt64BigEndian(m.AsSpan(8), cookieR);
        m[16] = first; m[17] = Version; m[18] = exchange; m[19] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(m.AsSpan(20), msgId);
        BinaryPrimitives.WriteUInt32BigEndian(m.AsSpan(24), (uint)m.Length);
        payload.CopyTo(m, HeaderSize);
        return m;
    }

    // Mensaje IKEv1 de esta negociación, recortado a su longitud declarada; null si es ajeno.
    // cookieR = 0: el FortiGate aún no eligió la suya.
    public static byte[]? Ours(byte[] m, ulong cookieI, ulong cookieR)
    {
        if (m.Length < HeaderSize || m[17] >> 4 != 1 || BinaryPrimitives.ReadUInt64BigEndian(m) != cookieI) return null;
        if (cookieR != 0 && CookieR(m) != cookieR) return null;
        uint len = BinaryPrimitives.ReadUInt32BigEndian(m.AsSpan(24));
        if (len < HeaderSize || len > m.Length) return null;
        return len == m.Length ? m : m[..(int)len];
    }

    public static ulong CookieR(byte[] m) => BinaryPrimitives.ReadUInt64BigEndian(m.AsSpan(8));
    public static uint MessageId(byte[] m) => BinaryPrimitives.ReadUInt32BigEndian(m.AsSpan(20));
    public static bool IsEncrypted(byte[] m) => (m[19] & FlagEncrypted) != 0;

    // ---------------------------------------------------------------- atributos

    public static byte[] Tv(ushort type, ushort value) => Concat(U16((ushort)(type | 0x8000)), U16(value));
    public static byte[] Tlv(ushort type, byte[] value) => Concat(U16(type), U16((ushort)value.Length), value);

    public static List<(ushort Type, byte[] Value)> Attributes(ReadOnlySpan<byte> b)
    {
        var list = new List<(ushort, byte[])>();
        while (b.Length > 0)
        {
            if (b.Length < 4) throw Malformed();
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(b);
            if ((type & 0x8000) != 0)
            {
                list.Add(((ushort)(type & 0x7FFF), b.Slice(2, 2).ToArray()));
                b = b[4..];
                continue;
            }
            int len = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
            if (4 + len > b.Length) throw Malformed();
            list.Add((type, b.Slice(4, len).ToArray()));
            b = b[(4 + len)..];
        }
        return list;
    }

    // Valor numérico de un atributo; null si falta, se repite o no cabe en 32 bits
    public static uint? Number(List<(ushort Type, byte[] Value)> attributes, ushort type)
    {
        var found = attributes.Where(a => a.Type == type).ToList();
        if (found.Count != 1 || found[0].Value.Length is 0 or > 4) return null;
        return found[0].Value.Aggregate(0u, (n, b) => n << 8 | b);
    }

    // ---------------------------------------------------------------- SA, identidades y avisos

    public sealed record Transform(byte Number, byte Id, List<(ushort Type, byte[] Value)> Attributes, byte[] Raw);
    public sealed record Proposal(byte Number, byte Protocol, byte[] Spi, List<Transform> Transforms);

    // DOI IPsec y situación « solo identidad », una propuesta con una transformación
    public static byte[] BuildSa(byte number, byte protocol, byte[] spi, byte[] transform) => Concat(
        U32(1), U32(1),
        new byte[] { 0, 0 }, U16((ushort)(8 + spi.Length + transform.Length)), new byte[] { number, protocol, (byte)spi.Length, 1 }, spi, transform);

    public static byte[] BuildTransform(byte number, byte id, byte[] attributes) =>
        Concat(new byte[] { 0, 0 }, U16((ushort)(8 + attributes.Length)), new byte[] { number, id, 0, 0 }, attributes);

    public static List<Proposal> ParseSa(byte[] sa)
    {
        if (sa.Length < 8 || BinaryPrimitives.ReadUInt32BigEndian(sa) != 1 || BinaryPrimitives.ReadUInt32BigEndian(sa.AsSpan(4)) != 1) throw Malformed();
        var list = new List<Proposal>();
        for (int o = 8; o < sa.Length;)
        {
            int end = Item(sa, o, sa.Length);
            int spi = sa[o + 6], t = o + 8 + spi;
            if (t > end) throw Malformed();
            var transforms = new List<Transform>();
            while (t < end)
            {
                int te = Item(sa, t, end);
                transforms.Add(new Transform(sa[t + 4], sa[t + 5], Attributes(sa.AsSpan(t + 8, te - t - 8)), sa[t..te]));
                t = te;
            }
            if (transforms.Count != sa[o + 7]) throw Malformed();
            list.Add(new Proposal(sa[o + 4], sa[o + 5], sa[(o + 8)..(o + 8 + spi)], transforms));
            o = end;
        }
        return list;

        static int Item(byte[] b, int o, int limit)
        {
            if (o + 8 > limit) throw Malformed();
            int len = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(o + 2));
            if (len < 8 || o + len > limit) throw Malformed();
            return o + len;
        }
    }

    // El FortiGate debe devolver una sola propuesta con una sola transformación
    public static (Proposal Proposal, Transform Transform) Chosen(byte[] sa)
    {
        var all = ParseSa(sa);
        if (all.Count != 1 || all[0].Transforms.Count != 1) throw Malformed();
        return (all[0], all[0].Transforms[0]);
    }

    public static byte[] IdAddress(IPAddress ip) => Concat(new byte[] { 1, 0, 0, 0 }, ip.GetAddressBytes());
    public static byte[] IdSubnet(uint network, uint mask) => Concat(new byte[] { 4, 0, 0, 0 }, U32(network), U32(mask));

    // Rango IPv4 de un selector de Fase 2; null si no es IPv4 o se limita a un protocolo o puerto
    public static (uint Start, uint End)? IdRange(byte[] id)
    {
        if (id.Length < 8 || id[1] != 0 || id[2] != 0 || id[3] != 0) return null;
        uint a = BinaryPrimitives.ReadUInt32BigEndian(id.AsSpan(4));
        if (id[0] == 1 && id.Length == 8) return (a, a);
        if (id.Length != 12) return null;
        uint b = BinaryPrimitives.ReadUInt32BigEndian(id.AsSpan(8));
        return id[0] switch { 4 => (a & b, a | ~b), 7 => (a, b), _ => null };
    }

    public static byte[] Notify(byte protocol, byte[] spi, ushort type, byte[] data) =>
        Concat(U32(1), new byte[] { protocol, (byte)spi.Length }, U16(type), spi, data);

    public static byte[] Delete(byte protocol, byte[] spi) => Concat(U32(1), new byte[] { protocol, (byte)spi.Length }, U16(1), spi);

    public static (byte Protocol, ushort Type, byte[] Data) ParseNotify(byte[] body)
    {
        if (body.Length < 8 || body.Length < 8 + body[5]) throw Malformed();
        return (body[4], BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(6)), body[(8 + body[5])..]);
    }

    public static (byte Protocol, List<byte[]> Spis) ParseDelete(byte[] body)
    {
        if (body.Length < 8) throw Malformed();
        int size = body[5], count = BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(6));
        if (8 + size * count > body.Length) throw Malformed();
        return (body[4], Enumerable.Range(0, count).Select(i => body[(8 + i * size)..(8 + (i + 1) * size)]).ToList());
    }

    // Duración en segundos de un RESPONDER-LIFETIME (atributos de Fase 1 u 2)
    public static int? LifetimeSeconds(byte[] data)
    {
        var a = Attributes(data);
        foreach (var (kind, value) in new (ushort, ushort)[] { (1, 2), (11, 12) })
            if (Number(a, kind) == 1 && Number(a, value) is { } s and > 0 and <= int.MaxValue) return (int)s;
        return null;
    }

    // Códigos de error de IKEv1 llevados a los equivalentes de IKEv2, que ya tienen causa y consejo
    public static IkeNotifyException Error(ushort code) => new(code switch { 18 => 38, 23 => 24, _ => code });

    public static byte[] HashData(IntegrityAlgorithm h, byte[] data) => h switch
    {
        IntegrityAlgorithm.Sha1 => SHA1.HashData(data),
        IntegrityAlgorithm.Sha256 => SHA256.HashData(data),
        IntegrityAlgorithm.Sha384 => SHA384.HashData(data),
        IntegrityAlgorithm.Sha512 => SHA512.HashData(data),
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };
}
