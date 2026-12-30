using Android.Content;
using Android.Graphics.Drawables;
using Android.Views;
using FortiVpnClient.App.Localization;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Mobile;

// Lista de conexiones: agregar, importar (.conf de FortiClient), editar, duplicar y eliminar.
// Mismos datos que el escritorio; el túnel aún no está disponible en Android.
[Activity(Label = Core.Branding.Brand.AppName, MainLauncher = true, ConfigurationChanges = Rotation)]
public sealed class MainActivity : ScreenActivity
{
    private const int PickConfig = 1001;
    private const int PrepareVpn = 1002;
    private Guid _pendingConnect;

    private readonly List<VpnProfile> _profiles = new();
    private ListView? _list;
    private TextView? _empty;

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        var root = Root();

        var header = Column();
        header.SetPadding(Dp(20), Dp(16), Dp(20), Dp(8));
        header.AddView(Label(Core.Branding.Brand.AppName, 26, bold: true, top: 0, colorRes: Resource.Color.acento));
        header.AddView(Label(Core.Branding.Brand.Slogan, 13, top: 2));
        header.AddView(Label(Loc.T("Toque une connexion pour la modifier ou vous connecter. Tunnel VPN en test.",
                                   "Tap a connection to edit it or connect. VPN tunnel in testing.",
                                   "Toca una conexión para editarla o conectar. Túnel VPN en pruebas."), 12, top: 8));

        // Tema de la app: toca para alternar Sistema → Claro → Oscuro (no cambia el tema del teléfono)
        var theme = Label(ThemeLabel(), 13, top: 10, colorRes: Resource.Color.teal);
        theme.Clickable = true;
        theme.Click += (_, _) => { int next = ThemePref.Next(ThemePref.Read(this)); ThemePref.Save(this, next); ApplyTheme(next); };
        header.AddView(theme);

        var actions = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        actions.SetPadding(0, Dp(14), 0, 0);
        actions.AddView(PrimaryButton(Tr.T("AddConnection"), () => Open(null, copy: false)),
            new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { RightMargin = Dp(10) });
        actions.AddView(SecondaryButton(Loc.T("Importer", "Import", "Importar"), PickConfigFile),
            new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
        header.AddView(actions);
        root.AddView(header);

        _empty = Label(Loc.T("Aucune connexion pour l'instant.", "No connections yet.", "Aún no hay conexiones."), 15);
        _empty.SetPadding(Dp(20), Dp(16), Dp(20), 0);
        root.AddView(_empty);

        _list = new ListView(this);
        _list.SetPadding(Dp(12), Dp(4), Dp(12), Dp(12));
        _list.SetClipToPadding(false);
        _list.Divider = new ColorDrawable(Android.Graphics.Color.Transparent);
        _list.DividerHeight = Dp(10);
        _list.SetBackgroundColor(Col(Resource.Color.fondo));
        _list.ItemClick += (_, e) => Choose(_profiles[e.Position]);
        root.AddView(_list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, 0, 1));

        // Pie: versión instalada (la atribución MIT se conserva en el archivo LICENSE)
        var footer = Label($"{Core.Branding.Brand.AppName} v{VersionName()}", 11, top: 0);
        footer.Gravity = GravityFlags.Center;
        footer.SetPadding(Dp(20), Dp(8), Dp(20), Dp(10));
        root.AddView(footer);
    }

    private string ThemeLabel()
    {
        string name = ThemePref.Read(this) switch
        {
            1 => Loc.T("Clair", "Light", "Claro"),
            2 => Loc.T("Sombre", "Dark", "Oscuro"),
            _ => Loc.T("Système", "System", "Sistema"),
        };
        return Loc.T($"Thème : {name} (toucher pour changer)", $"Theme: {name} (tap to change)", $"Tema: {name} (tocar para cambiar)");
    }

    private string VersionName()
    {
        try { return PackageManager!.GetPackageInfo(PackageName!, 0)!.VersionName ?? "1.0.0"; }
        catch { return "1.0.0"; }
    }

    protected override void OnResume()
    {
        base.OnResume();
        TunnelService.Changed += OnTunnelChanged;   // refresca la lista al cambiar el estado del túnel
        Reload();
    }

    protected override void OnPause()
    {
        TunnelService.Changed -= OnTunnelChanged;
        base.OnPause();
    }

    private void OnTunnelChanged() => RunOnUiThread(() =>
    {
        Reload();
        if (TunnelService.State == Core.Session.VpnState.Disconnected && TunnelService.LastError is { } err)
        {
            TunnelService.LastError = null;
            Message(Loc.T("Connexion", "Connection", "Conexión"), err);
        }
    });

    private void Reload()
    {
        _profiles.Clear();
        try { _profiles.AddRange(ProfileStore.LoadAll()); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Message(Core.Branding.Brand.AppName, ex.Message); }
        _list!.Adapter = new CardAdapter(this, _profiles);
        _empty!.Visibility = _profiles.Count == 0 ? ViewStates.Visible : ViewStates.Gone;
    }

    // Fila en tarjeta: nombre, servidor y la versión IKE
    private View BuildRow(VpnProfile p)
    {
        var card = Card();
        card.AddView(Label(p.Name, 17, bold: true, top: 0));
        card.AddView(Label(p.Server.Length > 0 ? p.Server : "—", 13, top: 2, colorRes: Resource.Color.texto_suave));
        string ike = p.IkeVersion == 1 ? (p.AggressiveMode == true ? $"IKEv1 ({Tr.T("AggressiveMode")})" : "IKEv1") : "IKEv2";
        string nets = p.Subnets.Count == 0
            ? Loc.T("réseaux automatiques", "automatic networks", "redes automáticas")
            : string.Join(", ", p.Subnets);
        card.AddView(Label($"{ike} · {nets}", 12, top: 8, colorRes: Resource.Color.teal));
        if (IsActive(p))
        {
            string st = TunnelService.State == Core.Session.VpnState.Connected
                ? Loc.T("Connecté", "Connected", "Conectado")
                : Loc.T("Connexion…", "Connecting…", "Conectando…");
            card.AddView(Label("● " + st, 12, top: 6, colorRes: Resource.Color.acento));
        }
        return card;
    }

    private void Choose(VpnProfile p)
    {
        bool active = IsActive(p);
        string conn = active ? Loc.T("Déconnecter", "Disconnect", "Desconectar") : Loc.T("Connecter", "Connect", "Conectar");
        var items = new[] { conn, Tr.T("Edit"), Tr.T("Duplicate"), Tr.T("Delete") };
        new AlertDialog.Builder(this).SetTitle(p.Name)!
            .SetItems(items, (_, e) =>
            {
                switch (e.Which)
                {
                    case 0: if (active) StopTunnel(); else StartConnect(p); break;
                    case 3: ConfirmDelete(p); break;
                    default: Open(p, copy: e.Which == 2); break;   // 1 = Editar, 2 = Duplicar
                }
            })!.Show();
    }

    private static bool IsActive(VpnProfile p) =>
        TunnelService.ActiveProfileId == p.Id.ToString() && TunnelService.State != Core.Session.VpnState.Disconnected;

    // Conectar: Android pide permiso de VPN la primera vez (VpnService.Prepare). Con el OK, arranca el servicio.
    private void StartConnect(VpnProfile p)
    {
        Android.Util.Log.Info("UdyatVpn", $"StartConnect perfil={p.Name}");
        var prepare = Android.Net.VpnService.Prepare(this);
        Android.Util.Log.Info("UdyatVpn", prepare is null ? "permiso VPN ya concedido" : "mostrando consentimiento VPN");
        if (prepare is not null) { _pendingConnect = p.Id; StartActivityForResult(prepare, PrepareVpn); }
        else StartTunnel(p.Id);
    }

    private void StartTunnel(Guid id)
    {
        var intent = new Intent(this, typeof(TunnelService))
            .SetAction(TunnelService.ActionConnect)
            .PutExtra(TunnelService.ExtraProfileId, id.ToString());
        if (Android.OS.Build.VERSION.SdkInt >= Android.OS.BuildVersionCodes.O) StartForegroundService(intent);
        else StartService(intent);
    }

    private void StopTunnel() =>
        StartService(new Intent(this, typeof(TunnelService)).SetAction(TunnelService.ActionDisconnect));

    private void ConfirmDelete(VpnProfile p) =>
        new AlertDialog.Builder(this).SetTitle(Tr.T("DeleteTitle"))!.SetMessage(p.Name)!
            .SetNegativeButton(Tr.T("Cancel"), (_, _) => { })!
            .SetPositiveButton(Tr.T("Delete"), (_, _) =>
            {
                try { ProfileStore.Delete(p.Id); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Message(Tr.T("DeleteTitle"), ex.Message); }
                Reload();
            })!.Show();

    private void Open(VpnProfile? p, bool copy)
    {
        var intent = new Intent(this, typeof(EditorActivity));
        if (p is not null) intent.PutExtra(EditorActivity.IdExtra, p.Id.ToString());
        intent.PutExtra(EditorActivity.CopyExtra, copy);
        StartActivity(intent);
    }

    // Importación de un archivo: configuración FortiClient (.conf / XML, sin secretos) o respaldo cifrado
    // (.fvpn, con secretos y contraseña), igual que el escritorio. El selector del sistema (SAF) no pide
    // permisos de almacenamiento: devuelve una URI de solo lectura.
    private void PickConfigFile()
    {
        var intent = new Intent(Intent.ActionOpenDocument);
        intent.AddCategory(Intent.CategoryOpenable);
        intent.SetType("*/*");   // .conf no tiene un tipo MIME conocido: se permiten todos
        try { StartActivityForResult(intent, PickConfig); }
        catch (ActivityNotFoundException)
        {
            Message(ImportTitle, Loc.T("Aucune application pour choisir un fichier.", "No app to pick a file.", "No hay app para elegir un archivo."));
        }
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        base.OnActivityResult(requestCode, resultCode, data);

        if (requestCode == PrepareVpn)
        {
            if (resultCode == Result.Ok && _pendingConnect != Guid.Empty) StartTunnel(_pendingConnect);
            _pendingConnect = Guid.Empty;
            return;
        }

        if (requestCode != PickConfig || resultCode != Result.Ok || data?.Data is not Android.Net.Uri uri)
            return;

        byte[] bytes;
        try
        {
            using var stream = ContentResolver!.OpenInputStream(uri);
            using var ms = new MemoryStream();
            stream!.CopyTo(ms);
            bytes = ms.ToArray();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message(ImportTitle, ex.Message);
            return;
        }

        // Respaldo cifrado .fvpn (firma «FVPNBK») vs configuración FortiClient (.conf, texto XML)
        if (bytes.Length >= 6 && System.Text.Encoding.ASCII.GetString(bytes, 0, 6) == "FVPNBK")
            ImportFvpn(bytes);
        else
            ImportXml(System.Text.Encoding.UTF8.GetString(bytes));
    }

    // Respaldo cifrado .fvpn: pide la contraseña, descifra y guarda cada conexión CON sus secretos en el almacén.
    private void ImportFvpn(byte[] file)
    {
        AskPassword(ImportTitle, pass =>
        {
            IReadOnlyList<ExchangeItem> items;
            try { items = ProfileExchange.Import(file, pass); }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException)
            {
                Message(ImportTitle, ex.Message);
                return;
            }

            int saved = 0;
            var problems = new List<string>();
            foreach (var it in items)
            {
                try
                {
                    var errors = ProfileStore.SaveImported(it.Profile, it.Psk, it.PasswordUtf16);
                    if (errors.Count == 0) saved++;
                    else problems.Add($"{it.Profile.Name}: {string.Join(", ", errors)}");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    problems.Add($"{it.Profile.Name}: {ex.Message}");
                }
                finally { it.Wipe(); }
            }
            Reload();

            var lines = new List<string>
            {
                Loc.T($"{saved} connexion(s) importée(s) avec leurs secrets.",
                      $"{saved} connection(s) imported with their secrets.",
                      $"{saved} conexión(es) importada(s) con sus secretos.")
            };
            lines.AddRange(problems);
            Message(ImportTitle, string.Join("\n\n", lines));
        });
    }

    // Diálogo de contraseña (un campo oculto). Llama onOk con lo escrito al tocar Importar.
    private void AskPassword(string title, Action<string> onOk)
    {
        var input = new EditText(this)
        {
            InputType = Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextVariationPassword,
            Hint = Loc.T("Mot de passe du fichier", "File password", "Contraseña del archivo")
        };
        var box = new FrameLayout(this);
        box.SetPadding(Dp(20), Dp(8), Dp(20), 0);
        box.AddView(input);

        new AlertDialog.Builder(this)
            .SetTitle(title)!
            .SetView(box)!
            .SetPositiveButton(Loc.T("Importer", "Import", "Importar"), (_, _) => onOk(input.Text ?? ""))!
            .SetNegativeButton(Loc.T("Annuler", "Cancel", "Cancelar"), (IDialogInterfaceOnClickListener?)null)!
            .Show();
    }

    private void ImportXml(string xml)
    {
        // Un respaldo cifrado .fvpn (firma «FVPNBK») no es XML: avisar claro en vez del error del parser.
        if (xml.StartsWith("FVPNBK", StringComparison.Ordinal))
        {
            Message(ImportTitle, Loc.T(
                "C'est une sauvegarde chiffrée .fvpn. Sur Android, importe le fichier .conf (exporté « pour envoyer aux utilisateurs »).",
                "This is an encrypted .fvpn backup. On Android, import the .conf file (exported \"to send to users\").",
                "Este es un respaldo cifrado .fvpn. En Android importa el archivo .conf (exportado «para enviar a los usuarios»)."));
            return;
        }

        ImportResult result;
        // El mensaje de XmlException en Release no es legible (recursos recortados): texto propio.
        try { result = FortiClientImport.Parse(xml); }
        catch (FormatException) { Message(ImportTitle, Loc.T(
            "Fichier illisible : ce n'est pas une configuration FortiClient (.conf).",
            "Unreadable file: this is not a FortiClient configuration (.conf).",
            "Archivo ilegible: no es una configuración de FortiClient (.conf).")); return; }

        int saved = 0;
        var problems = new List<string>();
        foreach (var conn in result.Connections)
        {
            List<string> errors;
            try { errors = ProfileStore.SaveMetadataOnly(conn.Profile); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { errors = new List<string> { ex.Message }; }
            if (errors.Count == 0) saved++;
            else problems.Add($"{conn.Profile.Name}: {string.Join(", ", errors)}");
        }
        Reload();

        var lines = new List<string>
        {
            Loc.T($"{saved} connexion(s) importée(s).", $"{saved} connection(s) imported.", $"{saved} conexión(es) importada(s).")
        };
        if (result.Skipped.Count > 0)
            lines.Add(Loc.T($"Ignorées : {string.Join(", ", result.Skipped)}", $"Skipped: {string.Join(", ", result.Skipped)}", $"Ignoradas: {string.Join(", ", result.Skipped)}"));
        lines.AddRange(problems);
        lines.Add(Loc.T("La PSK et le mot de passe ne sont pas repris : saisis-les en modifiant la connexion.",
                        "The PSK and password are not imported: enter them by editing the connection.",
                        "La PSK y la contraseña no se importan: ingrésalas editando la conexión."));
        Message(ImportTitle, string.Join("\n\n", lines));
    }

    private static string ImportTitle => Loc.T("Importer", "Import", "Importar");

    private sealed class CardAdapter : BaseAdapter
    {
        private readonly MainActivity _activity;
        private readonly List<VpnProfile> _items;

        public CardAdapter(MainActivity activity, List<VpnProfile> items) { _activity = activity; _items = items; }

        public override int Count => _items.Count;
        public override Java.Lang.Object? GetItem(int position) => null;
        public override long GetItemId(int position) => position;
        public override View GetView(int position, View? convertView, ViewGroup? parent) => _activity.BuildRow(_items[position]);
    }
}
