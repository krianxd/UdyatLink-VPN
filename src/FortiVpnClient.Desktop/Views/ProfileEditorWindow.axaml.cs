using System.Text;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Desktop.ViewModels;

namespace FortiVpnClient.Desktop.Views;

// Création ou modification d'une connexion. Résultat : le profil enregistré, ou null (annulé).
// Les secrets saisis sont convertis en octets, envoyés au coffre (Linux : par le service), puis les champs
// sont vidés. Vides en modification : les secrets déjà enregistrés sont gardés.
public partial class ProfileEditorWindow : Window
{
    private readonly VpnProfile? _existing;
    private readonly DesktopViewModel? _vm;
    private VpnTransport _transport = VpnTransport.Udp;

    public ProfileEditorWindow() : this(null, null) { }

    // template: copia para « Duplicar ». Rellena los campos, pero se guarda como conexión nueva y pide sus secretos.
    public ProfileEditorWindow(VpnProfile? existing, DesktopViewModel? vm, VpnProfile? template = null, string? templateName = null)
    {
        InitializeComponent();
        _existing = existing;
        _vm = vm;

        if ((existing ?? template) is { } source)
        {
            Title = HeaderText.Text = existing is not null
                ? Tr.F("EditConnection", existing.Name) : Tr.F("DuplicateConnection", templateName ?? source.Name);
            NameBox.Text = source.Name;
            ServerBox.Text = source.Server;
            IdentityBox.Text = source.Identity;
            LocalIdBox.Text = source.LocalId ?? "";
            SubnetsBox.Text = string.Join(Environment.NewLine, source.Subnets);
            KeepSecretsHint.IsVisible = existing is not null;
            _transport = source.Transport;
            _ikeV1 = source.IkeVersion == 1;
            AggressiveBox.IsChecked = source.AggressiveMode == true;
            TcpPortBox.Text = source.TcpPort.ToString();
            UdpPortBox.Text = (source.UdpPort ?? VpnProfile.DefaultUdpPort).ToString();
        }
        else
        {
            Title = HeaderText.Text = Tr.T("NewConnection");
            TcpPortBox.Text = VpnProfile.DefaultTcpPort.ToString();
            UdpPortBox.Text = VpnProfile.DefaultUdpPort.ToString();
        }
        VaultHint.Text = Tr.T(DesktopViewModel.ServerSideProfiles ? "VaultHintLinux" : "VaultHint");
        UpdateIkeVersion();
        LoadAlgorithms(existing ?? template ?? new VpnProfile());

        // Jamais plus haute que l'écran : sur un portable, les cartes défilent et les boutons restent visibles.
        // Estimation tout de suite (écran principal), puis correction d'après l'écran réel une fois ouverte.
        FitToScreen();
        Opened += (_, _) =>
        {
            FitToScreen();
            NameBox.Focus();
        };
    }

    private const double ScreenMargin = 16;

    private void FitToScreen()
    {
        var screen = Screens.ScreenFromWindow(this) ?? Screens.Primary;
        if (screen is null || screen.Scaling <= 0) return;
        double height = screen.WorkingArea.Height / screen.Scaling;
        if (height > 0) MaxHeight = Math.Max(MinHeight, height - ScreenMargin);
    }

    private bool _ikeV1;

    private void IkeVersion_Click(object? sender, RoutedEventArgs e)
    {
        _ikeV1 = sender is Control { Tag: "1" };
        UpdateIkeVersion();
    }

    private void Aggressive_Changed(object? sender, RoutedEventArgs e) => UpdateIkeVersion();

    // IKEv1 solo funciona por UDP: se fija ese transporte
    private void UpdateIkeVersion()
    {
        if (IkeVersionHint is null || TransportHint is null) return;   // evento durante la carga de la ventana
        Ike2Button.Classes.Set("on", !_ikeV1);
        Ike1Button.Classes.Set("on", _ikeV1);
        AggressiveBox.IsVisible = _ikeV1;
        IkeVersionHint.Text = !_ikeV1 ? Tr.T("IkeV2Hint")
            : Tr.T("IkeV1Hint") + (AggressiveBox.IsChecked == true ? Environment.NewLine + Tr.T("AggressiveHint") : "");
        if (_ikeV1) _transport = VpnTransport.Udp;
        TcpButton.IsEnabled = AutoButton.IsEnabled = !_ikeV1;
        UpdateTransport();
    }

    private void Transport_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is Control { Tag: string tag } && Enum.TryParse(tag, out VpnTransport t))
        {
            _transport = t;
            UpdateTransport();
        }
    }

    private void UpdateTransport()
    {
        UdpButton.Classes.Set("on", _transport == VpnTransport.Udp);
        TcpButton.Classes.Set("on", _transport == VpnTransport.Tcp);
        AutoButton.Classes.Set("on", _transport == VpnTransport.Auto);
        UdpPortPanel.IsVisible = _transport != VpnTransport.Tcp;
        TcpPortPanel.IsVisible = _transport != VpnTransport.Udp;
        TransportHint.Text = Tr.T(_transport switch
        {
            VpnTransport.Tcp => "TransportTcpHint",
            VpnTransport.Auto => "TransportAutoHint",
            _ => "TransportUdpHint"
        });
    }

    // Listes des algorithmes ; nouvelle connexion : valeurs par défaut de VpnProfile
    private readonly List<AlgorithmChoice<EncryptionAlgorithm>> _ikeEncryptions = AlgorithmChoices.Encryptions();
    private readonly List<AlgorithmChoice<IntegrityAlgorithm>> _ikeHashes = AlgorithmChoices.Hashes();
    private readonly List<AlgorithmChoice<DhGroup>> _groups = AlgorithmChoices.Groups();
    private readonly List<AlgorithmChoice<EncryptionAlgorithm>> _espEncryptions = AlgorithmChoices.Encryptions();
    private readonly List<AlgorithmChoice<IntegrityAlgorithm>> _espIntegrities = AlgorithmChoices.Hashes();
    private readonly List<PfsChoice> _pfsGroups = AlgorithmChoices.PfsGroups();

    private void LoadAlgorithms(VpnProfile p)
    {
        IkeEncryptionBox.ItemsSource = _ikeEncryptions;
        IkeHashBox.ItemsSource = _ikeHashes;
        DhGroupBox.ItemsSource = _groups;
        EspEncryptionBox.ItemsSource = _espEncryptions;
        EspIntegrityBox.ItemsSource = _espIntegrities;
        PfsGroupBox.ItemsSource = _pfsGroups;
        PfsGroupBox.SelectedIndex = AlgorithmChoices.IndexOfPfs(_pfsGroups, p.PfsGroup);

        IkeEncryptionBox.SelectedIndex = AlgorithmChoices.IndexOf(_ikeEncryptions, p.IkeEncryption);
        IkeHashBox.SelectedIndex = AlgorithmChoices.IndexOf(_ikeHashes, p.IkeHash);
        DhGroupBox.SelectedIndex = AlgorithmChoices.IndexOf(_groups, p.DhGroup);
        EspEncryptionBox.SelectedIndex = AlgorithmChoices.IndexOf(_espEncryptions, p.EspEncryption);
        EspIntegrityBox.SelectedIndex = AlgorithmChoices.IndexOf(_espIntegrities, p.EspIntegrity);
        UpdateEspIntegrity();
        Phase1LifetimeBox.Text = p.Phase1Lifetime?.ToString() ?? "";
        Phase2LifetimeBox.Text = p.Phase2Lifetime?.ToString() ?? "";

        foreach (var box in new[] { IkeEncryptionBox, IkeHashBox, DhGroupBox, EspEncryptionBox, EspIntegrityBox, PfsGroupBox })
            box.AddHandler(PointerWheelChangedEvent, ClosedBox_Wheel, RoutingStrategies.Tunnel);
    }

    // La rueda sobre una lista cerrada desplaza el formulario: nunca cambia el algoritmo elegido
    private void ClosedBox_Wheel(object? sender, PointerWheelEventArgs e)
    {
        if (sender is not ComboBox { IsDropDownOpen: false }) return;
        e.Handled = true;
        FieldsScroll.Offset = FieldsScroll.Offset.WithY(FieldsScroll.Offset.Y - e.Delta.Y * 50);
    }

    private void EspEncryption_Changed(object? sender, SelectionChangedEventArgs e) => UpdateEspIntegrity();

    // AES-GCM authentifie lui-même le tunnel : l'intégrité de la Phase 2 ne sert pas
    private void UpdateEspIntegrity()
    {
        if (EspIntegrityBox is null) return;
        var enc = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption);
        EspIntegrityBox.IsEnabled = !CryptoAlgorithms.IsAead(enc);
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e) => Close(null);

    private async void Save_Click(object? sender, RoutedEventArgs e)
    {
        if (_vm is null) { Close(null); return; }

        var profile = new VpnProfile
        {
            Id = _existing?.Id ?? Guid.NewGuid(),
            Name = NameBox.Text ?? "",
            Server = ServerBox.Text ?? "",
            Identity = IdentityBox.Text ?? "",
            LocalId = string.IsNullOrWhiteSpace(LocalIdBox.Text) ? null : LocalIdBox.Text.Trim(),
            PfsGroup = (PfsGroupBox.SelectedItem as PfsChoice)?.Value,
            Phase1Lifetime = AlgorithmChoices.Seconds(Phase1LifetimeBox.Text),
            Phase2Lifetime = AlgorithmChoices.Seconds(Phase2LifetimeBox.Text),
            Subnets = (SubnetsBox.Text ?? "")
                .Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList(),
            IkeVersion = _ikeV1 ? 1 : null,
            AggressiveMode = _ikeV1 && AggressiveBox.IsChecked == true ? true : null,
            Transport = _transport,
            // 500 = comportamiento habitual (sin guardar). Ilegible: 0, para que la validación lo señale
            UdpPort = _transport == VpnTransport.Tcp ? _existing?.UdpPort
                : !int.TryParse((UdpPortBox.Text ?? "").Trim(), out int udp) ? 0 : udp == VpnProfile.DefaultUdpPort ? null : udp,
            TcpPort = int.TryParse((TcpPortBox.Text ?? "").Trim(), out int port) ? port
                : _transport == VpnTransport.Udp ? (_existing?.TcpPort ?? VpnProfile.DefaultTcpPort) : 0,
            IkeEncryption = AlgorithmChoices.Selected(IkeEncryptionBox.SelectedItem, IkeSuite.Default.Encryption),
            IkeHash = AlgorithmChoices.Selected(IkeHashBox.SelectedItem, IkeSuite.Default.Hash),
            DhGroup = AlgorithmChoices.Selected(DhGroupBox.SelectedItem, VpnProfile.DefaultDhGroup),
            EspEncryption = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption),
            EspIntegrity = AlgorithmChoices.Selected(EspIntegrityBox.SelectedItem, EspSuite.Default.Integrity)
        };

        // PSK en UTF-8, mot de passe en UTF-16LE (MSCHAPv2), comme sous Windows
        byte[]? psk = string.IsNullOrEmpty(PskBox.Text) ? null : Encoding.UTF8.GetBytes(PskBox.Text);
        byte[]? password = string.IsNullOrEmpty(PasswordBox.Text) ? null : Encoding.Unicode.GetBytes(PasswordBox.Text);
        if (_existing is null && (psk is null || password is null))
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
            var missing = new List<string>();
            if (string.IsNullOrEmpty(PskBox.Text)) missing.Add(FortiVpnClient.Core.Localization.Loc.T("La PSK est obligatoire.", "The PSK is required.", "La PSK es obligatoria."));
            if (string.IsNullOrEmpty(PasswordBox.Text)) missing.Add(FortiVpnClient.Core.Localization.Loc.T("Le mot de passe est obligatoire.", "The password is required.", "La contraseña es obligatoria."));
            ShowErrors(profile.Validate().Concat(missing));
            return;
        }

        SaveButton.IsEnabled = false;
        var errors = await _vm.SaveProfileAsync(profile, psk, password);   // efface psk et password
        SaveButton.IsEnabled = true;
        if (errors is not null)
        {
            ShowErrors(errors);
            return;
        }
        ClearSecrets();
        Close(profile);
    }

    private void ShowErrors(IEnumerable<string> errors)
    {
        ErrorText.Text = string.Join(Environment.NewLine, errors);
        ErrorPanel.IsVisible = true;
    }

    private void ClearSecrets()
    {
        PskBox.Text = "";
        PasswordBox.Text = "";
    }

    protected override void OnClosed(EventArgs e)
    {
        ClearSecrets();
        base.OnClosed(e);
    }
}
