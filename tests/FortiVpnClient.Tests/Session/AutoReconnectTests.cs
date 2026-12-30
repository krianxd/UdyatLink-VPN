using System.IO;
using System.Net.Sockets;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Tests.Session;

// Reconexión automática: reloj simulado, sin red
public class AutoReconnectTests
{
    private static readonly Guid Id = Guid.NewGuid(), Other = Guid.NewGuid();
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private readonly AutoReconnect _r = new();

    private IReadOnlyList<(Guid Id, int Seconds)> Send(string state, double at, bool retry = false) =>
        _r.Update(new[] { (Id, state, retry) }, T0.AddSeconds(at));

    // Conectada y luego perdida por la red
    private void Lose(double connectedAt, double lostAt)
    {
        Send("Connected", connectedAt);
        Send("Disconnected", lostAt, retry: true);
    }

    [Fact]
    public void Network_Loss_Is_Retried_Once_When_Due()
    {
        Send("Connected", 0);
        var planned = Assert.Single(Send("Disconnected", 100, retry: true));
        Assert.Equal((Id, 2), planned);
        Assert.True(_r.IsWaiting(Id));
        Assert.Empty(_r.TakeDue(T0.AddSeconds(101)));
        Assert.Equal(new[] { Id }, _r.TakeDue(T0.AddSeconds(102)));
        Assert.Empty(_r.TakeDue(T0.AddSeconds(103)));
        // Estado anterior repetido antes de que el motor empiece: no programa otro intento
        Assert.Empty(Send("Disconnected", 103, retry: true));
        Assert.True(_r.IsWaiting(Id));
        Send("Connecting", 104);
        Assert.False(_r.IsWaiting(Id));
    }

    [Fact]
    public void Delay_Grows_Then_Restarts_After_A_Stable_Connection()
    {
        Lose(0, 100);
        double t = 100;
        foreach (int expected in new[] { 5, 10, 20, 40, 60, 60 })
        {
            t += 100;
            Assert.Single(_r.TakeDue(T0.AddSeconds(t)));
            Send("Connecting", t + 1);
            Assert.Equal(expected, Assert.Single(Send("Disconnected", t + 6, retry: true)).Seconds);
        }
        // Conexión breve: la espera no vuelve a empezar
        Send("Connected", t + 200);
        Assert.Equal(60, Assert.Single(Send("Disconnected", t + 210, retry: true)).Seconds);
        // Conexión estable: vuelve a empezar
        Send("Connected", t + 300);
        Assert.Equal(2, Assert.Single(Send("Disconnected", t + 400, retry: true)).Seconds);
    }

    [Fact]
    public void Never_Retried_Without_Established_Connection_Or_When_Refused()
    {
        Send("Connecting", 0);
        Assert.Empty(Send("Disconnected", 5, retry: true));   // primer intento del usuario

        Lose(10, 100);
        _r.TakeDue(T0.AddSeconds(102));
        Send("Connecting", 103);
        Assert.Empty(Send("Disconnected", 104));              // contraseña rechazada: el motor no permite reintentar
        Assert.False(_r.IsWaiting(Id));
        Assert.Empty(_r.TakeDue(T0.AddHours(1)));
        Assert.Empty(Send("Disconnected", 5000, retry: true));
    }

    [Fact]
    public void User_Disconnect_Wins_Even_With_A_Late_State()
    {
        Send("Connected", 0);
        _r.Cancel(Id);
        Send("Connected", 1);                                 // estado anterior que llega tarde
        Assert.Empty(Send("Disconnected", 2, retry: true));
        Assert.Empty(_r.TakeDue(T0.AddHours(1)));

        Lose(100, 200);                                       // conexión nueva del usuario: vuelve a funcionar
        Assert.True(_r.IsWaiting(Id));
        _r.CancelAll();                                       // cancelada durante la espera
        Assert.False(_r.IsWaiting(Id));
        Assert.Empty(_r.TakeDue(T0.AddHours(1)));
    }

    [Fact]
    public void Request_That_Never_Starts_Is_Planned_Again_And_Attempts_Are_Limited()
    {
        Lose(0, 100);
        int asked = 0;
        for (int t = 100; t < 100 + 4 * 3600; t++) asked += _r.TakeDue(T0.AddSeconds(t)).Count;
        Assert.Equal(AutoReconnect.MaxAttempts, asked);
        Assert.False(_r.IsWaiting(Id));
    }

    [Fact]
    public void Connections_Are_Independent()
    {
        _r.Update(new[] { (Id, "Connected", false), (Other, "Connected", false) }, T0);
        var planned = _r.Update(new[] { (Id, "Disconnected", true), (Other, "Connected", false) }, T0.AddSeconds(90));
        Assert.Equal(Id, Assert.Single(planned).Id);
        Assert.False(_r.IsWaiting(Other));
    }

    [Theory]
    [InlineData(ConnectStage.Contact, true)]
    [InlineData(ConnectStage.PskAuth, true)]
    [InlineData(ConnectStage.Tunnel, true)]
    [InlineData(ConnectStage.UserAuth, false)]   // nunca repetir la contraseña sola: podría bloquear la cuenta
    [InlineData(ConnectStage.Profile, false)]
    public void Only_Network_Failures_Outside_User_Authentication_Are_Retryable(ConnectStage stage, bool expected)
    {
        Assert.Equal(expected, VpnSession.IsRetryable(stage, new TimeoutException()));
        Assert.Equal(expected, VpnSession.IsRetryable(stage, new SocketException((int)SocketError.HostNotFound)));
        Assert.Equal(expected, VpnSession.IsRetryable(stage, new IOException()));
        Assert.False(VpnSession.IsRetryable(stage, new IkeNotifyException(24)));   // AUTHENTICATION_FAILED
        Assert.False(VpnSession.IsRetryable(stage, new IkeNotifyException(14)));   // NO_PROPOSAL_CHOSEN
        Assert.False(VpnSession.IsRetryable(stage, new IkeCredentialsRejectedException("x")));
        Assert.False(VpnSession.IsRetryable(stage, new IkeServerAuthenticationException("x")));
        Assert.False(VpnSession.IsRetryable(stage, new DiagnosisException(stage, "a", "b")));
    }
}