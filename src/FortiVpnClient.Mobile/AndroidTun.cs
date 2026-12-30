using System;
using Android.OS;
using FortiVpnClient.Core.Tunnel;
using Java.IO;

namespace FortiVpnClient.Mobile;

// Interfaz TUN de Android: envuelve el descriptor que entrega VpnService.Builder.Establish(). Lee y escribe
// paquetes IP crudos por ese fd. Equivalente a LinuxTun del escritorio, pero el fd lo da el sistema.
// Receive() bloquea hasta que hay un paquete; al cerrar (Dispose) el fd, la lectura bloqueada lanza y el bucle
// de salida termina (el motor cancela antes de desconectar, así no lo toma como «túnel perdido»).
public sealed class AndroidTun : ITunDevice
{
    private readonly ParcelFileDescriptor _pfd;
    private readonly FileInputStream _in;
    private readonly FileOutputStream _out;
    private readonly byte[] _buffer = new byte[32767];   // un paquete IP como máximo
    private volatile bool _closed;

    public AndroidTun(ParcelFileDescriptor pfd, string name)
    {
        _pfd = pfd;
        Name = name;
        _in = new FileInputStream(pfd.FileDescriptor);
        _out = new FileOutputStream(pfd.FileDescriptor);
    }

    public string Name { get; }

    public byte[]? Receive(int timeoutMs)
    {
        if (_closed) throw new TunDeviceLostException("TUN cerrado.");
        int n = _in.Read(_buffer);   // bloquea hasta un paquete; lanza al cerrar el fd
        if (n <= 0) return null;
        byte[] packet = new byte[n];
        Buffer.BlockCopy(_buffer, 0, packet, 0, n);
        return packet;
    }

    public void Send(ReadOnlySpan<byte> packet)
    {
        if (_closed) return;
        _out.Write(packet.ToArray(), 0, packet.Length);
    }

    public void Dispose()
    {
        _closed = true;
        try { _in.Close(); } catch (Exception) { }
        try { _out.Close(); } catch (Exception) { }
        try { _pfd.Close(); } catch (Exception) { }
    }
}
