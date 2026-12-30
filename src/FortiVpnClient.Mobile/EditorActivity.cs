using Android.Text;
using Android.Views;
using FortiVpnClient.App.Localization;
using FortiVpnClient.App.ViewModels;
using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Mobile;

// Crear, editar o duplicar una conexión, con la misma validación que en Windows. No pide PSK ni contraseña:
// falta el almacén cifrado con Android Keystore.
[Activity(ConfigurationChanges = Rotation, WindowSoftInputMode = SoftInput.AdjustResize)]
public sealed class EditorActivity : ScreenActivity
{
    internal const string IdExtra = "id", CopyExtra = "copy";

    private List<AlgorithmChoice<EncryptionAlgorithm>> _encryptions = null!;
    private List<AlgorithmChoice<IntegrityAlgorithm>> _hashes = null!;
    private List<AlgorithmChoice<DhGroup>> _groups = null!;
    private List<PfsChoice> _pfsGroups = null!;

    private VpnProfile _source = new();
    private LinearLayout _form = null!;
    private EditText _name = null!, _server = null!, _identity = null!, _localId = null!, _networks = null!, _udp = null!, _tcp = null!, _life1 = null!, _life2 = null!;
    private Spinner _ikeVersion = null!, _transport = null!, _ikeEnc = null!, _ikeHash = null!, _dh = null!, _espEnc = null!, _espHash = null!, _pfs = null!;

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        // Después de fijar el idioma: los textos de las listas dependen de él
        (_encryptions, _hashes, _groups, _pfsGroups) =
            (AlgorithmChoices.Encryptions(), AlgorithmChoices.Hashes(), AlgorithmChoices.Groups(), AlgorithmChoices.PfsGroups());

        string title = Tr.T("NewConnection");
        if (Guid.TryParse(Intent?.GetStringExtra(IdExtra), out var id))
        {
            List<VpnProfile> all;
            try { all = ProfileStore.LoadAll(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Finish(); return; }
            var found = all.FirstOrDefault(p => p.Id == id);
            if (found is null) { Finish(); return; }
            bool copy = Intent!.GetBooleanExtra(CopyExtra, false);
            title = Tr.F(copy ? "DuplicateConnection" : "EditConnection", found.Name);
            _source = copy ? found.Duplicate(all.Select(p => p.Name)) : found;
        }
        Build(title);
    }

    private void Build(string title)
    {
        var root = Root();
        var scroll = new ScrollView(this);
        _form = Column();
        _form.SetPadding(Dp(20), Dp(12), Dp(20), Dp(20));
        scroll.AddView(_form);
        root.AddView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, 0, 1));

        _form.AddView(Label(title, 22, bold: true, top: 0, colorRes: Resource.Color.acento));
        _name = Field("Name", _source.Name, InputTypes.ClassText | InputTypes.TextFlagCapSentences);
        _server = Field("Server", _source.Server, InputTypes.ClassText | InputTypes.TextVariationUri, "ServerHint");
        _identity = Field("Identity", _source.Identity, InputTypes.ClassText | InputTypes.TextFlagNoSuggestions);
        _localId = Field("LocalId", _source.LocalId ?? "", InputTypes.ClassText | InputTypes.TextFlagNoSuggestions, "LocalIdHint");
        _networks = Field("RemoteNetworks", string.Join("\n", _source.Subnets),
            InputTypes.ClassText | InputTypes.TextFlagMultiLine | InputTypes.TextFlagNoSuggestions, "RemoteNetworksHint");

        _ikeVersion = Choice("IkeVersion", new[] { "IKEv2", "IKEv1", $"IKEv1 ({Tr.T("AggressiveMode")})" },
            _source.IkeVersion != 1 ? 0 : _source.AggressiveMode == true ? 2 : 1, "IkeV1Hint");
        _form.AddView(Label(Tr.T("AggressiveHint"), 12, top: 0));
        _ikeVersion.ItemSelected += (_, e) =>
        {
            if (e.Position > 0) _transport.SetSelection((int)VpnTransport.Udp);   // IKEv1 solo por UDP
            _transport.Enabled = e.Position == 0;
        };

        // Mismo orden que VpnTransport
        _transport = Choice("Encapsulation", new[] { "UDP", "TCP", "Auto" }, (int)_source.Transport);
        _udp = Field("UdpPort", (_source.UdpPort ?? VpnProfile.DefaultUdpPort).ToString(), InputTypes.ClassNumber, "TransportUdpHint");
        _tcp = Field("TcpPort", _source.TcpPort.ToString(), InputTypes.ClassNumber, "TransportTcpHint");
        _transport.ItemSelected += (_, e) =>
        {
            _udp.Enabled = e.Position != (int)VpnTransport.Tcp;
            _tcp.Enabled = e.Position != (int)VpnTransport.Udp;
        };

        _form.AddView(Label(Tr.T("Phase1Ike"), 18, bold: true, top: 24, colorRes: Resource.Color.acento));
        _ikeEnc = Choice("EncryptionAlgo", _encryptions.Select(c => c.Text), AlgorithmChoices.IndexOf(_encryptions, _source.IkeEncryption));
        _ikeHash = Choice("HashPrf", _hashes.Select(c => c.Text), AlgorithmChoices.IndexOf(_hashes, _source.IkeHash));
        _dh = Choice("DhGroupLabel", _groups.Select(c => c.Text), AlgorithmChoices.IndexOf(_groups, _source.DhGroup));
        _life1 = Field("Lifetime", _source.Phase1Lifetime?.ToString() ?? "", InputTypes.ClassNumber);

        _form.AddView(Label(Tr.T("Phase2Esp"), 18, bold: true, top: 24, colorRes: Resource.Color.acento));
        _espEnc = Choice("EncryptionAlgo", _encryptions.Select(c => c.Text), AlgorithmChoices.IndexOf(_encryptions, _source.EspEncryption));
        _espHash = Choice("IntegrityAlgo", _hashes.Select(c => c.Text), AlgorithmChoices.IndexOf(_hashes, _source.EspIntegrity));
        // AES-GCM ya autentica el túnel: la integridad no se usa
        _espEnc.ItemSelected += (_, e) => _espHash.Enabled = !CryptoAlgorithms.IsAead(_encryptions[e.Position].Value);
        _pfs = Choice("Pfs", _pfsGroups.Select(c => c.Text), AlgorithmChoices.IndexOfPfs(_pfsGroups, _source.PfsGroup), "PfsHint");
        _life2 = Field("Lifetime", _source.Phase2Lifetime?.ToString() ?? "", InputTypes.ClassNumber, "LifetimeHint");

        _form.AddView(Label(Loc.T("La PSK et le mot de passe seront demandés quand la connexion VPN sera disponible sur Android.",
                                  "The PSK and password will be requested once the VPN connection is available on Android.",
                                  "La PSK y la contraseña se pedirán cuando la conexión VPN esté disponible en Android."), top: 24));

        var buttons = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        buttons.SetPadding(Dp(20), Dp(8), Dp(20), Dp(12));
        buttons.AddView(SecondaryButton(Tr.T("Cancel"), Finish),
            new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { RightMargin = Dp(10) });
        buttons.AddView(PrimaryButton(Tr.T("Save"), Save),
            new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
        root.AddView(buttons);
    }

    private EditText Field(string key, string value, InputTypes type, string? hint = null)
    {
        _form.AddView(Label(Tr.T(key), bold: true));
        var box = new EditText(this) { InputType = type, Text = value, ContentDescription = Tr.T(key) };
        _form.AddView(box);
        if (hint is not null) _form.AddView(Label(Tr.T(hint), 12, top: 0));
        return box;
    }

    private Spinner Choice(string key, IEnumerable<string> items, int selected, string? hint = null)
    {
        _form.AddView(Label(Tr.T(key), bold: true));
        var adapter = new ArrayAdapter<string>(this, Android.Resource.Layout.SimpleSpinnerItem, items.ToArray());
        adapter.SetDropDownViewResource(Android.Resource.Layout.SimpleSpinnerDropDownItem);
        var box = new Spinner(this) { Adapter = adapter, ContentDescription = Tr.T(key) };
        box.SetMinimumHeight(Dp(48));
        box.SetSelection(selected);
        _form.AddView(box);
        if (hint is not null) _form.AddView(Label(Tr.T(hint), 12, top: 0));
        return box;
    }

    private void Save()
    {
        var transport = (VpnTransport)_transport.SelectedItemPosition;
        var profile = _source.CopyWithoutOwner();
        profile.Name = _name.Text ?? "";
        profile.Server = _server.Text ?? "";
        profile.Identity = _identity.Text ?? "";
        profile.LocalId = string.IsNullOrWhiteSpace(_localId.Text) ? null : _localId.Text.Trim();
        profile.Subnets = (_networks.Text ?? "")
            .Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        profile.Transport = transport;
        profile.IkeVersion = _ikeVersion.SelectedItemPosition > 0 ? 1 : null;
        profile.AggressiveMode = _ikeVersion.SelectedItemPosition == 2 ? true : null;
        // 500 = comportamiento habitual (sin guardar). Ilegible: 0, para que la validación lo señale
        if (transport != VpnTransport.Tcp)
            profile.UdpPort = !int.TryParse(_udp.Text, out int udp) ? 0 : udp == VpnProfile.DefaultUdpPort ? null : udp;
        if (transport != VpnTransport.Udp)
            profile.TcpPort = int.TryParse(_tcp.Text, out int tcp) ? tcp : 0;
        profile.IkeEncryption = _encryptions[_ikeEnc.SelectedItemPosition].Value;
        profile.IkeHash = _hashes[_ikeHash.SelectedItemPosition].Value;
        profile.DhGroup = _groups[_dh.SelectedItemPosition].Value;
        profile.Phase1Lifetime = AlgorithmChoices.Seconds(_life1.Text);
        profile.EspEncryption = _encryptions[_espEnc.SelectedItemPosition].Value;
        profile.EspIntegrity = _hashes[_espHash.SelectedItemPosition].Value;
        profile.PfsGroup = _pfsGroups[_pfs.SelectedItemPosition].Value;
        profile.Phase2Lifetime = AlgorithmChoices.Seconds(_life2.Text);

        List<string> errors;
        try { errors = ProfileStore.SaveMetadataOnly(profile); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { errors = new List<string> { ex.Message }; }
        if (errors.Count > 0) Message(Tr.T("Save"), string.Join("\n", errors));
        else Finish();
    }
}
