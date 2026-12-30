using System.Windows;
using System.Windows.Controls;
using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Security;

namespace FortiVpnClient.App.Views;

// Importación desde FortiClient: usuario, contraseña y PSK se escriben una vez y se aplican a las conexiones marcadas.
// Todo es opcional. Credentials (null si no se escribió nada) lo borra quien lo recibe: MainViewModel.Import.
public partial class ImportCredentialsWindow : Window
{
    private readonly IReadOnlyList<VpnProfile> _profiles;

    public ImportCredentials? Credentials { get; private set; }

    public ImportCredentialsWindow(IReadOnlyList<VpnProfile> profiles, string intro)
    {
        _profiles = profiles;
        InitializeComponent();
        Intro.Text = intro;
        IdentityBox.Text = ImportCredentials.CommonIdentity(profiles);
        bool all = ImportCredentials.PreselectAll(profiles);
        AllBox.IsChecked = all;
        foreach (var p in profiles)
        {
            var box = new CheckBox
            {
                Tag = p.Id, IsChecked = all, Margin = new Thickness(0, 3, 0, 3),
                Content = new TextBlock { Text = $"{p.Name}  ·  {p.Server}", TextWrapping = TextWrapping.Wrap }
            };
            box.SetResourceReference(ForegroundProperty, "Ink");
            box.Click += (_, _) => AllBox.IsChecked = Boxes.All(b => b.IsChecked == true);
            Targets.Children.Add(box);
        }
        Loaded += (_, _) => { if (IdentityBox.Text.Length == 0) IdentityBox.Focus(); else PasswordBox.Focus(); };
    }

    private IEnumerable<CheckBox> Boxes => Targets.Children.OfType<CheckBox>();

    private void All_Click(object sender, RoutedEventArgs e)
    {
        foreach (var b in Boxes) b.IsChecked = AllBox.IsChecked == true;
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        var targets = Boxes.Where(b => b.IsChecked == true).Select(b => (Guid)b.Tag).ToHashSet();
        string identity = IdentityBox.Text.Trim();
        bool psk = PskBox.SecurePassword.Length > 0, password = PasswordBox.SecurePassword.Length > 0;
        var problems = ImportCredentials.Problems(_profiles, targets, identity, hasPassword: password, hasPsk: psk);
        if (problems.Count > 0)
        {
            ErrorText.Text = string.Join(Environment.NewLine, problems);
            ErrorPanel.Visibility = Visibility.Visible;
            return;
        }
        if (targets.Count > 0 && (psk || password || identity.Length > 0))
            Credentials = new ImportCredentials
            {
                Targets = targets, Identity = identity,
                Psk = psk ? SecretBytes.Utf8(PskBox.SecurePassword) : null,
                PasswordUtf16 = password ? SecretBytes.Utf16(PasswordBox.SecurePassword) : null
            };
        DialogResult = true;
    }

    protected override void OnClosed(EventArgs e)
    {
        PskBox.Clear();
        PasswordBox.Clear();
        base.OnClosed(e);
    }
}
