using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Core.Ike.V1;

// El FortiGate negoció las claves pero no confirmó la autenticación: suele ser la PSK (IKEv1 no da un motivo)
public sealed class IkeV1NotConfirmedException : TimeoutException
{
    public IkeV1NotConfirmedException(string message) : base(message) { }
}

// Conexión IKEv1: Fase 1 (Main o Aggressive) con PSK, XAuth, Mode Config y Fase 2.
//  - Orden de seguridad: el FortiGate prueba que conoce la PSK antes de recibir el usuario y la contraseña.
//  - XAuth entrega la contraseña dentro del canal cifrado, no una prueba derivada como MSCHAPv2. Quien conozca la PSK puede
//    hacerse pasar por el FortiGate y leerla; por eso la sesión comprueba antes la huella del servidor.
internal sealed class IkeV1Login
{
    public const int DefaultPhase1Seconds = 86_400, DefaultPhase2Seconds = 43_200;   // valores predeterminados de FortiOS

    private const int RefusalGraceMs = 2_000;
    private const ushort AuthXAuthInitPsk = 65001;
    private const byte CfgRequest = 1, CfgReply = 2, CfgSet = 3, CfgAck = 4;
    private const ushort XAuthType = 16520, XAuthUser = 16521, XAuthPassword = 16522, XAuthPasscode = 16523, XAuthMessage = 16524,
        XAuthChallenge = 16525, XAuthDomain = 16526, XAuthStatus = 16527, XAuthNextPin = 16528, XAuthAnswer = 16529;
    private const ushort UnityDomain = 28674, UnitySplitInclude = 28676;

    private readonly IkeChannel _channel;
    private readonly VpnProfile _profile;
    private readonly IkeSuite _suite;
    private readonly int _timeoutMs, _resendMs;
    private readonly ulong _cookieI = NewCookie();
    private ulong _cookieR;

    public IsakmpSa? Sa { get; private set; }
    public byte[]? ResponderId { get; private set; }   // identidad del FortiGate, cubierta por su HASH

    public IkeV1Login(IkeChannel channel, VpnProfile profile, int timeoutMs = 10_000, int resendMs = 2_500)
    {
        (_channel, _profile, _suite, _timeoutMs, _resendMs) = (channel, profile, profile.GetIkeSuite(), timeoutMs, resendMs);
    }

    private static ulong NewCookie()
    {
        ulong c;
        do c = IkeTransport.NewSpi(); while (c == 0);
        return c;
    }

    // ---------------------------------------------------------------- Fase 1

    private int Phase1Seconds => _profile.Phase1Lifetime ?? DefaultPhase1Seconds;

    private static ushort HashId(IntegrityAlgorithm h) => h switch
    {
        IntegrityAlgorithm.Sha1 => 2, IntegrityAlgorithm.Sha256 => 4, IntegrityAlgorithm.Sha384 => 5, IntegrityAlgorithm.Sha512 => 6,
        _ => throw new ArgumentOutOfRangeException(nameof(h)),
    };

    private (ushort Type, ushort Value)[] RequiredAttributes => new (ushort, ushort)[]
    {
        (1, 7), (2, HashId(_suite.Hash)), (3, AuthXAuthInitPsk), (4, (ushort)_suite.Group), (14, (ushort)CryptoAlgorithms.KeyBits(_suite.Encryption)),
    };

    private byte[] BuildSa() => Isakmp.BuildSa(1, Isakmp.ProtocolIsakmp, Array.Empty<byte>(), Isakmp.BuildTransform(1, 1, Isakmp.Concat(
        RequiredAttributes.Select(a => Isakmp.Tv(a.Type, a.Value)).Append(Isakmp.Tv(11, 1)).Append(Isakmp.Tlv(12, Isakmp.U32((uint)Phase1Seconds))).ToArray())));

    // El FortiGate debe aceptar exactamente lo propuesto
    private int CheckSa(byte[] sa)
    {
        var (proposal, t) = Isakmp.Chosen(sa);
        if (proposal.Protocol != Isakmp.ProtocolIsakmp || t.Id != 1 || RequiredAttributes.Any(a => Isakmp.Number(t.Attributes, a.Type) != a.Value))
            throw new InvalidDataException(Loc.T("Le FortiGate a choisi un algorithme non proposé.", "The FortiGate chose an algorithm that was not proposed.",
                                                 "El FortiGate eligió un algoritmo que no se propuso."));
        return Isakmp.Number(t.Attributes, 11) == 1 && Isakmp.Number(t.Attributes, 12) is { } s and > 0 && s < Phase1Seconds ? (int)s : Phase1Seconds;
    }

    private static readonly (byte, byte[])[] Vendors =
    {
        (Isakmp.PayloadVendor, Isakmp.VendorNatT), (Isakmp.PayloadVendor, Isakmp.VendorXAuth),
        (Isakmp.PayloadVendor, Isakmp.VendorDpd), (Isakmp.PayloadVendor, Isakmp.VendorUnity),
    };

    private static bool HasVendor(List<(byte Type, byte[] Body)> p, byte[] vendor, int prefix) =>
        p.Any(x => x.Type == Isakmp.PayloadVendor && x.Body.Length >= prefix && x.Body.AsSpan(0, prefix).SequenceEqual(vendor.AsSpan(0, prefix)));

    private static void RequireNatTraversal(bool supported)
    {
        if (!supported)
            throw new DiagnosisException(ConnectStage.Contact,
                Loc.T("le FortiGate n'accepte pas le NAT-T en IKEv1", "the FortiGate does not accept NAT-T with IKEv1", "el FortiGate no acepta NAT-T en IKEv1"),
                Loc.T("Active « NAT Traversal » dans la Phase 1 du FortiGate : ce client n'utilise que l'ESP encapsulé en UDP.",
                      "Enable \"NAT Traversal\" in the FortiGate's Phase 1: this client only uses ESP encapsulated in UDP.",
                      "Habilitar «NAT Traversal» en la Fase 1 del FortiGate: este cliente solo usa ESP encapsulado en UDP."));
    }

    // ID del cliente: el ID local del perfil (peer ID del FortiGate) o, si no hay, la dirección del equipo
    private byte[] BuildId()
    {
        if (string.IsNullOrWhiteSpace(_profile.LocalId))
            return Isakmp.IdAddress(IkeTransport.GetLocalAddressFor(_channel.Peer));
        string id = _profile.LocalId.Trim();
        return Isakmp.Concat(new byte[] { (byte)(id.Contains('@') ? 3 : 2), 0, 0, 0 }, Encoding.ASCII.GetBytes(id));
    }

    // El hash de nuestra dirección es aleatorio a propósito: el FortiGate deduce que hay un NAT y encapsula ESP en UDP,
    // la única forma que usa este cliente.
    private (byte, byte[])[] NatPayloads(IsakmpSa sa, int peerPort) => new[]
    {
        (Isakmp.PayloadNatD, sa.NatHash(_channel.Peer, peerPort)),
        (Isakmp.PayloadNatD, RandomNumberGenerator.GetBytes(CryptoAlgorithms.HashLength(_suite.Hash))),
    };

    // Tras volver, el FortiGate demostró que conoce la PSK
    public async Task AuthenticateGatewayAsync(byte[] psk, Action? onKeysAgreed = null)
    {
        using var kex = new IkeKeyExchange(_suite.Group);
        byte[] nonce = IkePayloads.NewNonce(), sa = BuildSa(), id = BuildId();
        if (_profile.AggressiveMode == true) await AggressiveAsync(kex, nonce, sa, id, psk, onKeysAgreed);
        else await MainAsync(kex, nonce, sa, id, psk, onKeysAgreed);
        CryptographicOperations.ZeroMemory(Sa!.Skeyid);
    }

    private IsakmpSa Derive(IkeKeyExchange kex, byte[] psk, byte[] nonce, List<(byte Type, byte[] Body)> p, ulong cookieR)
    {
        byte[] ke = p.First(x => x.Type == Isakmp.PayloadKe).Body, nonceR = p.First(x => x.Type == Isakmp.PayloadNonce).Body;
        if (nonceR.Length is < 8 or > 256) throw Isakmp.Malformed();
        byte[] shared = kex.ComputeSharedSecret(ke);
        try { return IsakmpSa.Derive(_suite, psk, shared, nonce, nonceR, _cookieI, cookieR, kex.PublicKeyBytes, ke); }
        finally { CryptographicOperations.ZeroMemory(shared); }
    }

    private void CheckGatewayHash(IsakmpSa sa, IkeKeyExchange kex, byte[] peerKe, byte[] saBody, byte[]? id, byte[]? hash)
    {
        if (id is not { Length: > 4 } || hash is null || !CryptographicOperations.FixedTimeEquals(sa.AuthHash(peerKe, kex.PublicKeyBytes, false, saBody, id), hash))
            throw new IkeServerAuthenticationException(Loc.T("HASH du FortiGate invalide", "invalid FortiGate HASH", "HASH del FortiGate inválido"));
        ResponderId = Isakmp.Concat(new byte[] { id[0], 0, 0, 0 }, id[4..]);   // sin protocolo ni puerto, como en IKEv2
    }

    private static bool Has(List<(byte Type, byte[] Body)> p, params byte[] types) => types.All(t => p.Any(x => x.Type == t));

    private async Task MainAsync(IkeKeyExchange kex, byte[] nonce, byte[] saBody, byte[] id, byte[] psk, Action? onKeysAgreed)
    {
        byte[] first = Isakmp.Build(_cookieI, 0, Isakmp.PayloadSa, Isakmp.MainMode, 0, 0, Isakmp.Chain(Vendors.Prepend((Isakmp.PayloadSa, saBody)).ToArray()));
        var (life, dpd, natT) = await ExchangeAsync(first, m =>
        {
            if (Plain(m, Isakmp.MainMode) is not { } p || !Has(p, Isakmp.PayloadSa) || Isakmp.CookieR(m) == 0) return null;
            var r = Tuple.Create(CheckSa(p.First(x => x.Type == Isakmp.PayloadSa).Body), HasVendor(p, Isakmp.VendorDpd, 14), HasVendor(p, Isakmp.VendorNatT, 16));
            _cookieR = Isakmp.CookieR(m);
            return r;
        });
        RequireNatTraversal(natT);

        int port = _channel.PeerPort;
        // El hash NAT-D solo depende de las cookies y del algoritmo
        var hashes = NatPayloads(new IsakmpSa { CookieI = _cookieI, CookieR = _cookieR, Suite = _suite }, port);
        byte[] third = Isakmp.Build(_cookieI, _cookieR, Isakmp.PayloadKe, Isakmp.MainMode, 0, 0, Isakmp.Chain(
            hashes.Prepend((Isakmp.PayloadNonce, nonce)).Prepend((Isakmp.PayloadKe, kex.PublicKeyBytes)).ToArray()));
        byte[] peerKe = Array.Empty<byte>();
        Sa = await ExchangeAsync(third, m =>
        {
            if (Plain(m, Isakmp.MainMode) is not { } p || !Has(p, Isakmp.PayloadKe, Isakmp.PayloadNonce)) return null;
            peerKe = p.First(x => x.Type == Isakmp.PayloadKe).Body;
            dpd |= HasVendor(p, Isakmp.VendorDpd, 14);
            return Derive(kex, psk, nonce, p, _cookieR);
        });
        (Sa.PeerDpd, Sa.Lifetime) = (dpd, life);
        _channel.UseNatTraversalPort();
        onKeysAgreed?.Invoke();

        var (fifth, iv) = Sa.Seal(Isakmp.MainMode, 0, Sa.LastBlock, Isakmp.PayloadId, Isakmp.Chain(
            (Isakmp.PayloadId, id), (Isakmp.PayloadHash, Sa.AuthHash(kex.PublicKeyBytes, peerKe, true, saBody, id))));
        Opened last;
        try
        {
            last = await ExchangeAsync(fifth, m =>
            {
                if (m[18] != Isakmp.MainMode || !Isakmp.IsEncrypted(m)) return null;
                var o = Sa.Open(m, iv);
                CheckGatewayHash(Sa, kex, peerKe, saBody, o.Find(Isakmp.PayloadId), o.Find(Isakmp.PayloadHash));
                return o;
            });
        }
        catch (TimeoutException ex) { throw new IkeV1NotConfirmedException(ex.Message); }
        Sa.LastBlock = last.NextIv;
        ApplyLifetime(last);
    }

    private async Task AggressiveAsync(IkeKeyExchange kex, byte[] nonce, byte[] saBody, byte[] id, byte[] psk, Action? onKeysAgreed)
    {
        byte[] first = Isakmp.Build(_cookieI, 0, Isakmp.PayloadSa, Isakmp.AggressiveMode, 0, 0, Isakmp.Chain(new (byte, byte[])[]
        {
            (Isakmp.PayloadSa, saBody), (Isakmp.PayloadKe, kex.PublicKeyBytes), (Isakmp.PayloadNonce, nonce), (Isakmp.PayloadId, id)
        }.Concat(Vendors).ToArray()));
        byte[] peerKe = Array.Empty<byte>(), second = Array.Empty<byte>();
        bool natT = false;
        Sa = await ExchangeAsync(first, m =>
        {
            if (Plain(m, Isakmp.AggressiveMode) is not { } p
                || !Has(p, Isakmp.PayloadSa, Isakmp.PayloadKe, Isakmp.PayloadNonce, Isakmp.PayloadId, Isakmp.PayloadHash) || Isakmp.CookieR(m) == 0) return null;
            byte[] Of(byte type) => p.First(x => x.Type == type).Body;
            int life = CheckSa(Of(Isakmp.PayloadSa));
            var sa = Derive(kex, psk, nonce, p, Isakmp.CookieR(m));
            try { CheckGatewayHash(sa, kex, Of(Isakmp.PayloadKe), saBody, Of(Isakmp.PayloadId), Of(Isakmp.PayloadHash)); }
            catch { sa.Wipe(); throw; }
            (peerKe, second, natT) = (Of(Isakmp.PayloadKe), m, HasVendor(p, Isakmp.VendorNatT, 16));
            (sa.PeerDpd, sa.Lifetime) = (HasVendor(p, Isakmp.VendorDpd, 14), life);
            return sa;
        });
        _cookieR = Sa.CookieR;
        RequireNatTraversal(natT);
        int port = _channel.PeerPort;
        _channel.UseNatTraversalPort();
        onKeysAgreed?.Invoke();

        var (third, iv) = Sa.Seal(Isakmp.AggressiveMode, 0, Sa.LastBlock, Isakmp.PayloadHash, Isakmp.Chain(
            NatPayloads(Sa, port).Prepend((Isakmp.PayloadHash, Sa.AuthHash(kex.PublicKeyBytes, peerKe, true, saBody, id))).ToArray()));
        Sa.LastBlock = iv;
        Sa.Remember(second, third);   // sin respuesta: si el FortiGate repite su mensaje, se reenvía
        await _channel.SendIkeAsync(third);
    }

    private void ApplyLifetime(Opened o)
    {
        foreach (var (_, body) in o.Payloads.Where(p => p.Type == Isakmp.PayloadNotify))
            if (Isakmp.ParseNotify(body) is { Type: Isakmp.ResponderLifetime } n && Isakmp.LifetimeSeconds(n.Data) is { } s)
                Sa!.Lifetime = Math.Min(Sa.Lifetime, s);
    }

    // Payloads de un mensaje de Fase 1 sin cifrar; null si es de otro tipo. Un aviso de error termina la conexión.
    private static List<(byte Type, byte[] Body)>? Plain(byte[] m, byte exchange)
    {
        if (Isakmp.IsEncrypted(m) || (m[18] != exchange && m[18] != Isakmp.Informational)) return null;
        var p = Isakmp.Parse(m[16], m[Isakmp.HeaderSize..], out _);
        foreach (var (_, body) in p.Where(x => x.Type == Isakmp.PayloadNotify))
            if (Isakmp.ParseNotify(body) is { Type: < Isakmp.FirstStatus } n) throw Isakmp.Error(n.Type);
        return m[18] == exchange ? p : null;
    }

    // ---------------------------------------------------------------- XAuth

    private sealed record ConfigMessage(uint MsgId, byte Kind, byte[] Id, List<(ushort Type, byte[] Value)> Attributes, byte[] NextIv, byte[] Raw);

    // iv: null si el intercambio lo empieza el FortiGate
    private ConfigMessage? ReadConfig(byte[] m, byte[]? iv = null)
    {
        if (m[18] != Isakmp.Transaction) return null;
        uint id = Isakmp.MessageId(m);
        var o = Sa!.OpenHashed(m, iv ?? Sa.FirstIv(id), Isakmp.U32(id));
        byte[] body = o.Need(Isakmp.PayloadAttributes);
        if (body.Length < 4) throw Isakmp.Malformed();
        return new ConfigMessage(id, body[0], body[2..4], Isakmp.Attributes(body.AsSpan(4)), o.NextIv, m);
    }

    private async Task ReplyAsync(ConfigMessage to, byte kind, byte[] attributes)
    {
        byte[] body = Isakmp.Concat(new byte[] { kind, 0 }, to.Id, attributes);
        byte[] reply = Sa!.SealHashed(Isakmp.Transaction, to.MsgId, to.NextIv, Isakmp.U32(to.MsgId), (Isakmp.PayloadAttributes, body)).Message;
        CryptographicOperations.ZeroMemory(body);
        CryptographicOperations.ZeroMemory(attributes);
        Sa.Remember(to.Raw, reply);
        await _channel.SendIkeAsync(reply);
    }

    private static DiagnosisException SecondFactor() => new(ConnectStage.UserAuth,
        Loc.T("le FortiGate demande un second facteur (jeton ou code)", "the FortiGate asks for a second factor (token or code)", "el FortiGate solicita un segundo factor (token o código)"),
        Loc.T("Ce client ne gère que l'identifiant et le mot de passe en IKEv1.", "This client only supports a username and password with IKEv1.",
              "Este cliente solo admite usuario y contraseña en IKEv1."));

    private static IkeCredentialsRejectedException Rejected() =>
        new(Loc.T("le FortiGate refuse l'identifiant ou le mot de passe (XAuth)", "the FortiGate rejects the username or password (XAuth)", "el FortiGate rechaza el usuario o la contraseña (XAuth)"));

    public async Task AuthenticateUserAsync(string user, byte[] passwordUtf16Le, int answerTimeoutMs = 30_000)
    {
        bool answered = false;
        while (true)
        {
            ConfigMessage c;
            try
            {
                c = await ExchangeAsync<ConfigMessage>(null, m =>
                {
                    if (m[18] == Isakmp.Informational && Isakmp.IsEncrypted(m) && IsGoodbye(Sa!.OpenInformational(m)))
                        throw answered ? Rejected() : new IkeNotifyException(24);
                    return ReadConfig(m) is { Kind: CfgRequest or CfgSet } r ? r : null;
                }, answered ? answerTimeoutMs : _timeoutMs);
            }
            catch (TimeoutException) when (!answered)
            {
                throw new DiagnosisException(ConnectStage.UserAuth,
                    Loc.T("le FortiGate ne demande pas d'identifiant ni de mot de passe (XAuth)", "the FortiGate does not ask for a username and password (XAuth)", "el FortiGate no solicita usuario y contraseña (XAuth)"),
                    Loc.T("Active XAuth (mode automatique ou PAP) dans la Phase 1 du FortiGate, avec le groupe d'utilisateurs.",
                          "Enable XAuth (auto or PAP server) in the FortiGate's Phase 1, with the user group.",
                          "Habilitar XAuth (servidor automático o PAP) en la Fase 1 del FortiGate, con el grupo de usuarios."));
            }

            if (c.Kind == CfgSet)
            {
                if (!answered || Isakmp.Number(c.Attributes, XAuthStatus) is not { } status) continue;
                await ReplyAsync(c, CfgAck, Isakmp.Tv(XAuthStatus, (ushort)status));
                if (status != 1) throw Rejected();
                return;
            }

            bool Asks(ushort t) => c.Attributes.Any(a => a.Type == t);
            if (Asks(XAuthPasscode) || Asks(XAuthChallenge) || Asks(XAuthNextPin) || Asks(XAuthAnswer) || (Isakmp.Number(c.Attributes, XAuthType) ?? 0) != 0
                || (answered && Asks(XAuthMessage))) throw SecondFactor();
            if (!Asks(XAuthUser) && !Asks(XAuthPassword)) continue;
            if (answered) throw Rejected();   // vuelve a pedir lo mismo

            var chars = MemoryMarshal.Cast<byte, char>(passwordUtf16Le.AsSpan());   // sin copia intermedia
            byte[] pwd = new byte[Encoding.UTF8.GetByteCount(chars)];
            Encoding.UTF8.GetBytes(chars, pwd);
            byte[] pwdAttribute = Isakmp.Tlv(XAuthPassword, pwd);
            CryptographicOperations.ZeroMemory(pwd);
            var parts = new List<byte[]>();
            if (Asks(XAuthType)) parts.Add(Isakmp.Tv(XAuthType, 0));
            if (Asks(XAuthUser)) parts.Add(Isakmp.Tlv(XAuthUser, Encoding.UTF8.GetBytes(user.Trim())));
            if (Asks(XAuthPassword)) parts.Add(pwdAttribute);
            if (Asks(XAuthDomain)) parts.Add(Isakmp.Tlv(XAuthDomain, Array.Empty<byte>()));
            answered = true;
            try { await ReplyAsync(c, CfgReply, Isakmp.Concat(parts.ToArray())); }
            finally { CryptographicOperations.ZeroMemory(pwdAttribute); }
        }
    }

    // El FortiGate borra la Fase 1: abandona la conexión
    private static bool IsGoodbye(Opened o) =>
        o.Payloads.Any(p => p.Type == Isakmp.PayloadDelete && Isakmp.ParseDelete(p.Body).Protocol == Isakmp.ProtocolIsakmp);

    // ---------------------------------------------------------------- Mode Config y Fase 2

    public async Task<(IkeLoginResult Login, ChildSaKeys Keys, DhGroup? Pfs, Ipv4Subnet Remote, int Seconds)> OpenTunnelAsync(IReadOnlyList<Ipv4Subnet> requested)
    {
        byte[] config = await ReadAddressAsync();
        if (Isakmp.Attributes(config.AsSpan(4)).FirstOrDefault(a => a.Type == 1).Value is not { } address) throw NoAddress();
        var ip = new IPAddress(address);

        // Una red en el perfil: se pide esa. Ninguna o varias: todo, y las rutas se limitan a la lista del FortiGate o del perfil.
        var remote = requested.Count == 1 ? requested[0] : Ipv4Subnet.Everything;
        var (keys, pfs, seconds) = await QuickModeAsync(ip, remote);
        var (dns, domain) = IkeLogin.ParseDns(config);
        return (new IkeLoginResult("IKEv1", true, ip.ToString(), Array.Empty<byte>(), remote.ToString(), keys.InitiatorSpi,
            AcceptedSubnets: new[] { remote }, SplitSubnets: IkeLogin.ParseSplitSubnets(config), DnsServers: dns, DnsDomain: domain), keys, pfs, remote, seconds);
    }

    private static DiagnosisException NoAddress() => new(ConnectStage.Tunnel,
        Loc.T("le FortiGate n'a pas attribué d'adresse IP interne", "the FortiGate did not assign an internal IP address", "el FortiGate no asignó una dirección IP interna"),
        Loc.T("Le Mode Config doit être activé sur la Phase 1 du FortiGate, avec une plage d'adresses.", "Mode Config must be enabled on the FortiGate's Phase 1, with an address pool.",
              "La Fase 1 del FortiGate debe tener Mode Config habilitado con un rango de direcciones."));

    // Devuelve la configuración con el formato de IKEv2, para usar los mismos lectores y filtros
    private async Task<byte[]> ReadAddressAsync()
    {
        uint id = IsakmpSa.NewMessageId();
        byte[] body = Isakmp.Concat(new byte[] { CfgRequest, 0 }, RandomNumberGenerator.GetBytes(2),
            Isakmp.Concat(new ushort[] { 1, 2, 3, UnityDomain, UnitySplitInclude }.Select(t => Isakmp.Tlv(t, Array.Empty<byte>())).ToArray()));
        var (request, iv) = Sa!.SealHashed(Isakmp.Transaction, id, Sa.FirstIv(id), Isakmp.U32(id), (Isakmp.PayloadAttributes, body));
        ConfigMessage reply;
        try
        {
            reply = await ExchangeAsync<ConfigMessage>(request, m =>
            {
                CheckRefusal(m);
                if (Isakmp.MessageId(m) == id) return ReadConfig(m, iv) is { Kind: CfgReply } r ? r : null;
                // Algunas configuraciones envían la dirección por iniciativa propia (modo push)
                return ReadConfig(m) is { Kind: CfgSet } s && s.Attributes.Any(a => a.Type == 1 && a.Value.Length == 4) ? s : null;
            });
        }
        catch (TimeoutException) { throw NoAddress(); }
        if (reply.Kind == CfgSet)   // se aceptan los atributos, sin repetir sus valores
            await ReplyAsync(reply, CfgAck, Isakmp.Concat(reply.Attributes.Select(a => Isakmp.Tlv(a.Type, Array.Empty<byte>())).ToArray()));
        return ToV2Config(reply.Attributes);
    }

    internal static byte[] ToV2Config(List<(ushort Type, byte[] Value)> attributes)
    {
        var parts = new List<byte[]> { new byte[4] };
        foreach (var (type, value) in attributes)
        {
            if (type is 1 or 3 && value.Length == 4 || type == 13 && value.Length == 8) parts.Add(Isakmp.Tlv(type, value));
            else if (type == UnityDomain) parts.Add(Isakmp.Tlv(25, value));
            else if (type == UnitySplitInclude)   // red (4), máscara (4) y 6 octetos de protocolo y puertos por entrada
                for (int o = 0; o + 14 <= value.Length; o += 14) parts.Add(Isakmp.Tlv(13, value[o..(o + 8)]));
        }
        return Isakmp.Concat(parts.ToArray());
    }

    // Rechazo o cierre autenticado del FortiGate
    private void CheckRefusal(byte[] m)
    {
        if (m[18] != Isakmp.Informational || !Isakmp.IsEncrypted(m)) return;
        var o = Sa!.OpenInformational(m);
        foreach (var (_, body) in o.Payloads.Where(p => p.Type == Isakmp.PayloadNotify))
            if (Isakmp.ParseNotify(body) is { Type: < Isakmp.FirstStatus } n) throw Isakmp.Error(n.Type);
        if (IsGoodbye(o)) throw new IkeNotifyException(24);
    }

    // PFS sin elegir en el perfil: primero el grupo de la Fase 1 y, solo si el FortiGate no lo acepta, sin PFS. En IKEv1 el
    // rechazo puede ser silencioso.
    private async Task<(ChildSaKeys, DhGroup?, int)> QuickModeAsync(IPAddress ip, Ipv4Subnet remote)
    {
        try { return await QuickModeAsync(ip, remote, _profile.PfsGroup ?? _profile.DhGroup); }
        catch (Exception ex) when (_profile.PfsGroup is null && ex is TimeoutException or IkeNotifyException { Code: Isakmp.NoProposalChosen })
        {
            return await QuickModeAsync(ip, remote, null);
        }
    }

    private async Task<(ChildSaKeys, DhGroup?, int)> QuickModeAsync(IPAddress ip, Ipv4Subnet remote, DhGroup? pfs)
    {
        using var qm = new OwnQuickMode(Sa!, _profile.GetEspSuite(), pfs, ip, remote, _profile.Phase2Lifetime ?? DefaultPhase2Seconds, Array.Empty<uint>());
        byte[] answer = Array.Empty<byte>();
        var (keys, confirmation, seconds) = await ExchangeAsync(qm.Message, m =>
        {
            CheckRefusal(m);
            if (m[18] != Isakmp.QuickMode || Isakmp.MessageId(m) != qm.MsgId) return null;
            answer = m;
            return qm.Complete(m).ToTuple();
        });
        Sa!.Remember(answer, confirmation);
        await _channel.SendIkeAsync(confirmation);
        return (keys, pfs, seconds);
    }

    // ---------------------------------------------------------------- envío y espera

    // Envía (y repite) la petición hasta que « accept » devuelva algo. Un mensaje ajeno, dañado o falsificado se descarta y se
    // sigue esperando; si nada sirve, se informa el último motivo de descarte.
    private async Task<T> ExchangeAsync<T>(byte[]? request, Func<byte[], T?> accept, int? timeoutMs = null) where T : class
    {
        int timeout = timeoutMs ?? _timeoutMs;
        using var cts = new CancellationTokenSource(timeout);
        Exception? rejected = null;
        IkeNotifyException? refusal = null;
        if (request is not null) await _channel.SendIkeAsync(request);
        Task<IkePacket>? pending = null;
        try
        {
            while (true)
            {
                pending ??= _channel.ReceiveAsync(cts.Token);
                if (request is not null)
                {
                    var wait = Task.Delay(_resendMs, cts.Token);
                    if (await Task.WhenAny(pending, wait) == wait && wait.IsCompletedSuccessfully)
                    {
                        await _channel.SendIkeAsync(request);
                        continue;
                    }
                }
                var packet = await pending;
                pending = null;
                if (packet.Kind != IkePacketKind.Ike || Isakmp.Ours(packet.Data, _cookieI, _cookieR) is not { } m) continue;
                if (Sa?.ReplyTo(m) is { } again) { await _channel.SendIkeAsync(again); continue; }
                try { if (accept(m) is { } result) return result; }
                catch (IkeNotifyException ex) when (!Isakmp.IsEncrypted(m))
                {
                    // Aviso sin autenticar: puede ser falso. Se da un margen a la respuesta verdadera antes de informarlo.
                    if (refusal is null) cts.CancelAfter(Math.Min(timeout, RefusalGraceMs));
                    refusal ??= ex;
                }
                catch (Exception ex) when (ex is InvalidDataException or CryptographicException or ArgumentException or IkeServerAuthenticationException) { rejected = ex; }
            }
        }
        catch (OperationCanceledException)
        {
            if (refusal is not null) ExceptionDispatchInfo.Capture(refusal).Throw();
            // Descifrado imposible no aporta nada al usuario; una prueba de identidad incorrecta, sí
            if (rejected is IkeServerAuthenticationException or InvalidDataException && Sa is null) ExceptionDispatchInfo.Capture(rejected).Throw();
            throw new TimeoutException(Loc.T($"Pas de réponse de {_channel.Peer} ({_channel.Description}) après {timeout} ms.",
                                             $"No response from {_channel.Peer} ({_channel.Description}) after {timeout} ms.",
                                             $"Sin respuesta de {_channel.Peer} ({_channel.Description}) después de {timeout} ms."));
        }
    }
}
