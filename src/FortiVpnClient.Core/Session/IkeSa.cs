using FortiVpnClient.Core.Ike;

namespace FortiVpnClient.Core.Session;

// Una IKE SA vigente: SPI, claves y numeración propias. Tras una renovación conviven la antigua y la nueva.
// Keys ya viene orientada a este cliente: SkEi/SkAi para lo que envía, SkEr/SkAr para lo que recibe.
internal sealed class IkeSa
{
    public ulong SpiI { get; }
    public ulong SpiR { get; }
    public IkeKeyMaterial Keys { get; }
    public PeerMessageWindow Requests { get; }   // peticiones del FortiGate (anti-repetición)
    public uint NextMsgId { get; set; }          // próximo Message ID de nuestras peticiones
    public long? DeletedTick { get; set; }       // el FortiGate la borró: se conserva un momento para retransmisiones

    // Flag I: solo lo lleva el iniciador original de ESTA IKE SA (RFC 7296 §3.1)
    public byte RequestFlags { get; }
    public byte ReplyFlags => (byte)(RequestFlags | IkeConstants.FlagResponse);

    // SA de la conexión, iniciada por el cliente
    public IkeSa(ulong spiI, ulong spiR, IkeKeyMaterial keys, uint nextMsgId)
    {
        (SpiI, SpiR, Keys, NextMsgId) = (spiI, spiR, keys, nextMsgId);
        RequestFlags = IkeConstants.FlagInitiator;
        Requests = new PeerMessageWindow();
    }

    // SA renovada: ambos contadores vuelven a 0 (§2.18). El iniciador es quien pidió la renovación.
    public IkeSa(IkeSaRekey.Renewed r, bool weInitiated = false)
    {
        RequestFlags = weInitiated ? IkeConstants.FlagInitiator : (byte)0;
        (SpiI, SpiR, Keys) = (r.SpiI, r.SpiR, r.Keys);
        Requests = new PeerMessageWindow(first: 0);
    }

    public bool Matches(ulong spiI, ulong spiR) => SpiI == spiI && SpiR == spiR;

    public void Wipe() => IkeKeyDerivation.Wipe(Keys);
}
