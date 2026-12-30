using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Desktop.Views;

// Importación desde FortiClient: usuario, contraseña y PSK se escriben una vez y se aplican a las conexiones marcadas.
// Todo es opcional. ShowDialog<bool> devuelve true si se aceptó; Credentials lo borra DesktopViewModel.ImportAsync.
public partial class ImportCredentialsWindow : Window
{
    private readonly IReadOnlyList<VpnProfile> _profiles;

    public ImportCredentials? Credentials { get; private set; }

    public ImportCredentialsWindow() : this(Array.Empty<VpnProfile>(), "") { }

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
                Tag = p.Id, IsChecked = all, Margin = new Thickness(0, 1, 0, 1),
                Content = new TextBlock { Text = $"{p.Name}  ·  {p.Server}", TextWrapping = TextWrapping.Wrap }
            };
            box.Click += (_, _) => AllBox.IsChecked = Boxes.All(b => b.IsChecked == true);
            Targets.Children.Add(box);
        }
        Opened += (_, _) => { if (string.IsNullOrEmpty(IdentityBox.Text)) IdentityBox.Focus(); else PasswordBox.Focus(); };
    }

    private IEnumerable<CheckBox> Boxes => Targets.Children.OfType<CheckBox>();

    private void All_Click(object? sender, RoutedEventArgs e)
    {
        foreach (var b in Boxes) b.IsChecked = AllBox.IsChecked == true;
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e) => Close(false);

    private void Ok_Click(object? sender, RoutedEventArgs e)
    {
        var targets = Boxes.Where(b => b.IsChecked == true).Select(b => (Guid)b.Tag!).ToHashSet();
        string identity = (IdentityBox.Text ?? "").Trim();
        bool psk = !string.IsNullOrEmpty(PskBox.Text), password = !string.IsNullOrEmpty(PasswordBox.Text);
        var problems = ImportCredentials.Problems(_profiles, targets, identity, hasPassword: password, hasPsk: psk);
        if (problems.Count > 0)
        {
            ErrorText.Text = string.Join(Environment.NewLine, problems);
            ErrorPanel.IsVisible = true;
            return;
        }
        if (targets.Count > 0 && (psk || password || identity.Length > 0))
            Credentials = new ImportCredentials
            {
                Targets = targets, Identity = identity,
                Psk = psk ? Encoding.UTF8.GetBytes(PskBox.Text!) : null,
                PasswordUtf16 = password ? Encoding.Unicode.GetBytes(PasswordBox.Text!) : null
            };
        Close(true);
    }

    protected override void OnClosed(EventArgs e)
    {
        PskBox.Text = "";
        PasswordBox.Text = "";
        base.OnClosed(e);
    }
}
