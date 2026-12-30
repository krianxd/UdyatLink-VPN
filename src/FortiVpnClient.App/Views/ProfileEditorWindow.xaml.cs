using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.App.Views;

// Création ou modification d'un profil. Les secrets passent par SecurePassword (jamais par un string)
// et sont écrits directement dans le coffre Windows.
public partial class ProfileEditorWindow : Window
{
    private readonly VpnProfile? _existing;

    public VpnProfile? Result { get; private set; }
    public bool ImportedLegacySecrets { get; private set; }

    // template: copia para « Duplicar ». Rellena los campos, pero se guarda como conexión nueva y pide sus secretos.
    public ProfileEditorWindow(VpnProfile? existing, VpnProfile? template = null, string? templateName = null)
    {
        InitializeComponent();
        _existing = existing;

        if ((existing ?? template) is { } source)
        {
            Title = HeaderText.Text = existing is not null
                ? Tr.F("EditConnection", existing.Name) : Tr.F("DuplicateConnection", templateName ?? source.Name);
            NameBox.Text = source.Name;
            ServerBox.Text = source.Server;
            IdentityBox.Text = source.Identity;
            LocalIdBox.Text = source.LocalId ?? "";
            SubnetsBox.Text = string.Join(Environment.NewLine, source.Subnets);
            KeepSecretsHint.Visibility = existing is not null ? Visibility.Visible : Visibility.Collapsed;
            _transport = source.Transport;
            _ikeV1 = source.IkeVersion == 1;
            AggressiveBox.IsChecked = source.AggressiveMode == true;
            TcpPortBox.Text = source.TcpPort.ToString();
            UdpPortBox.Text = (source.UdpPort ?? VpnProfile.DefaultUdpPort).ToString();
        }
        else
        {
            Title = Tr.T("NewConnection");
            HeaderText.Text = Tr.T("NewConnection");
            TcpPortBox.Text = VpnProfile.DefaultTcpPort.ToString();
            UdpPortBox.Text = VpnProfile.DefaultUdpPort.ToString();
        }
        UpdateIkeVersion();
        LoadAlgorithms(existing ?? template ?? new VpnProfile());

        if (LegacySecretStore.Exists)
        {
            ImportLegacyBox.Visibility = Visibility.Visible;
            ImportLegacyHint.Visibility = Visibility.Visible;
        }

        // Jamais plus haute que l'écran : sur un portable, les cartes défilent et les boutons restent visibles
        MaxHeight = Math.Max(MinHeight, SystemParameters.WorkArea.Height - ScreenMargin);
        SourceInitialized += (_, _) => FitToScreen();
        Loaded += (_, _) => NameBox.Focus();
    }

    private const double ScreenMargin = 16;

    // Zone de travail de l'écran de la fenêtre parente (ou de celle-ci), convertie en unités WPF
    private void FitToScreen()
    {
        var anchor = Owner ?? (Window)this;
        IntPtr handle = new WindowInteropHelper(anchor).Handle;
        if (handle == IntPtr.Zero || PresentationSource.FromVisual(this)?.CompositionTarget is not { } target) return;
        double height = System.Windows.Forms.Screen.FromHandle(handle).WorkingArea.Height * target.TransformFromDevice.M22;
        if (height > 0) MaxHeight = Math.Max(MinHeight, height - ScreenMargin);
    }

    private VpnTransport _transport = VpnTransport.Udp;
    private bool _ikeV1;

    private void IkeVersion_Click(object sender, RoutedEventArgs e)
    {
        _ikeV1 = sender is FrameworkElement { Tag: "1" };
        UpdateIkeVersion();
    }

    private void Aggressive_Changed(object sender, RoutedEventArgs e) => UpdateIkeVersion();

    // IKEv1 solo funciona por UDP: se fija ese transporte
    private void UpdateIkeVersion()
    {
        if (IkeVersionHint is null) return;   // evento durante la carga de la ventana
        foreach (var (button, on) in new[] { (Ike2Button, !_ikeV1), (Ike1Button, _ikeV1) }) Highlight(button, on);
        AggressiveBox.Visibility = _ikeV1 ? Visibility.Visible : Visibility.Collapsed;
        IkeVersionHint.Text = !_ikeV1 ? Tr.T("IkeV2Hint")
            : Tr.T("IkeV1Hint") + (AggressiveBox.IsChecked == true ? Environment.NewLine + Tr.T("AggressiveHint") : "");
        if (_ikeV1) _transport = VpnTransport.Udp;
        TcpButton.IsEnabled = AutoButton.IsEnabled = !_ikeV1;
        UpdateTransport();
    }

    private void Highlight(Button button, bool on)
    {
        button.Background = on ? (Brush)FindResource("Rose") : Brushes.Transparent;
        button.Foreground = (Brush)FindResource(on ? "OnAccent" : "InkSoft");
    }

    private void Transport_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string tag } && Enum.TryParse(tag, out VpnTransport t))
        {
            _transport = t;
            UpdateTransport();
        }
    }

    // Choix actif en surbrillance ; port TCP visible seulement s'il sert
    private void UpdateTransport()
    {
        foreach (var (button, value) in new[] { (UdpButton, VpnTransport.Udp), (TcpButton, VpnTransport.Tcp), (AutoButton, VpnTransport.Auto) })
            Highlight(button, value == _transport);
        UdpPortPanel.Visibility = _transport == VpnTransport.Tcp ? Visibility.Collapsed : Visibility.Visible;
        TcpPortPanel.Visibility = _transport == VpnTransport.Udp ? Visibility.Collapsed : Visibility.Visible;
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
            box.PreviewMouseWheel += ClosedBox_Wheel;
    }

    // La rueda sobre una lista cerrada desplaza el formulario: nunca cambia el algoritmo elegido
    private void ClosedBox_Wheel(object sender, MouseWheelEventArgs e)
    {
        if (sender is not ComboBox { IsDropDownOpen: false }) return;
        e.Handled = true;
        FieldsScroll.ScrollToVerticalOffset(FieldsScroll.VerticalOffset - e.Delta * 0.4);
    }

    private void EspEncryption_Changed(object sender, SelectionChangedEventArgs e) => UpdateEspIntegrity();

    // AES-GCM authentifie lui-même le tunnel : l'intégrité de la Phase 2 ne sert pas
    private void UpdateEspIntegrity()
    {
        if (EspIntegrityBox is null) return;
        var enc = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption);
        EspIntegrityBox.IsEnabled = !CryptoAlgorithms.IsAead(enc);
    }

    private void ImportLegacy_Changed(object sender, RoutedEventArgs e)
    {
        bool import = ImportLegacyBox.IsChecked == true;
        PskBox.IsEnabled = !import;
        PasswordBox.IsEnabled = !import;
        if (import)
        {
            PskBox.Clear();
            PasswordBox.Clear();
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        var profile = new VpnProfile
        {
            Id = _existing?.Id ?? Guid.NewGuid(),
            Name = NameBox.Text,
            Server = ServerBox.Text,
            Identity = IdentityBox.Text,
            LocalId = string.IsNullOrWhiteSpace(LocalIdBox.Text) ? null : LocalIdBox.Text.Trim(),
            PfsGroup = (PfsGroupBox.SelectedItem as PfsChoice)?.Value,
            Phase1Lifetime = AlgorithmChoices.Seconds(Phase1LifetimeBox.Text),
            Phase2Lifetime = AlgorithmChoices.Seconds(Phase2LifetimeBox.Text),
            Subnets = SubnetsBox.Text
                .Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList(),
            IkeVersion = _ikeV1 ? 1 : null,
            AggressiveMode = _ikeV1 && AggressiveBox.IsChecked == true ? true : null,
            Transport = _transport,
            // 500 = comportamiento habitual (sin guardar). Ilegible: 0, para que la validación lo señale
            UdpPort = _transport == VpnTransport.Tcp ? _existing?.UdpPort
                : !int.TryParse(UdpPortBox.Text.Trim(), out int udp) ? 0 : udp == VpnProfile.DefaultUdpPort ? null : udp,
            // Port illisible : conservé à 0 pour que la validation le signale
            TcpPort = int.TryParse(TcpPortBox.Text.Trim(), out int port) ? port
                : _transport == VpnTransport.Udp ? (_existing?.TcpPort ?? VpnProfile.DefaultTcpPort) : 0,
            IkeEncryption = AlgorithmChoices.Selected(IkeEncryptionBox.SelectedItem, IkeSuite.Default.Encryption),
            IkeHash = AlgorithmChoices.Selected(IkeHashBox.SelectedItem, IkeSuite.Default.Hash),
            DhGroup = AlgorithmChoices.Selected(DhGroupBox.SelectedItem, VpnProfile.DefaultDhGroup),
            EspEncryption = AlgorithmChoices.Selected(EspEncryptionBox.SelectedItem, EspSuite.Default.Encryption),
            EspIntegrity = AlgorithmChoices.Selected(EspIntegrityBox.SelectedItem, EspSuite.Default.Integrity)
        };

        bool import = ImportLegacyBox.IsChecked == true;
        byte[]? psk = null, password = null;
        try
        {
            if (import)
            {
                psk = LegacySecretStore.LoadPsk();
                password = LegacySecretStore.LoadPassword();
            }
            else
            {
                if (PskBox.SecurePassword.Length > 0) psk = SecretBytes.Utf8(PskBox.SecurePassword);
                if (PasswordBox.SecurePassword.Length > 0) password = SecretBytes.Utf16(PasswordBox.SecurePassword);
            }

            ProfileStore.Save(profile, psk, password);

            if (import)
            {
                LegacySecretStore.Delete();
                ImportedLegacySecrets = true;
            }

            Result = profile;
            DialogResult = true;
        }
        catch (ProfileValidationException ex)
        {
            ShowError(string.Join(Environment.NewLine, ex.Errors));
        }
        catch (Exception ex)
        {
            ShowError(Tr.F("SaveFailed", ex.Message));
        }
        finally
        {
            if (psk is not null) Array.Clear(psk);
            if (password is not null) Array.Clear(password);
        }
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorPanel.Visibility = Visibility.Visible;
    }

    protected override void OnClosed(EventArgs e)
    {
        PskBox.Clear();
        PasswordBox.Clear();
        base.OnClosed(e);
    }
}
