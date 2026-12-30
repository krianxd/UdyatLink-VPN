using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Profiles;

namespace FortiVpnClient.Tests.Profiles;

// Modification d'une connexion vers un autre serveur ou un autre identifiant : les anciens secrets ne doivent jamais
// rester rattachés à la nouvelle cible, même si l'enregistrement s'arrête au milieu. Faux coffre en mémoire
// (le coffre réel du compte n'est pas touché).
public class ProfileStoreTests
{
    private sealed class MemoryVault : ProfileStore.IVault
    {
        public readonly Dictionary<string, byte[]> Entries = new();
        public readonly List<string> Operations = new();
        public string? FailOnWritePrefix;   // simule un arrêt brutal à cette écriture
        public int ForgottenPins;

        public List<string> ListTargets(string prefix) => Entries.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToList();
        public byte[]? Read(string target) => Entries.TryGetValue(target, out var v) ? v.ToArray() : null;
        public bool Exists(string target) => Entries.ContainsKey(target);

        public void Write(string target, string userName, ReadOnlySpan<byte> secret)
        {
            if (FailOnWritePrefix is not null && target.StartsWith(FailOnWritePrefix, StringComparison.Ordinal))
                throw new IOException("arrêt simulé");
            Operations.Add("write " + target.Split(':')[1]);
            Entries[target] = secret.ToArray();
        }

        public void Delete(string target)
        {
            Operations.Add("delete " + target.Split(':')[1]);
            Entries.Remove(target);
        }

        public void ForgetServerPin(Guid profileId) => ForgottenPins++;
    }

    private static (MemoryVault Vault, VpnProfile Profile) Stored()
    {
        var vault = new MemoryVault();
        var p = new VpnProfile { Name = "Site", Server = "192.0.2.1", Identity = "alice" };
        ProfileStore.Save(vault, p, new byte[] { 1 }, new byte[] { 2, 0 });
        vault.Operations.Clear();
        return (vault, p);
    }

    private static VpnProfile Full(string name, string server) => new()
    {
        Name = name, Server = server, Identity = "usuario.ficticio", LocalId = "grupo-lab", Subnets = { "10.1.0.0/16" },
        Transport = VpnTransport.Tcp, TcpPort = 4443, IkeEncryption = EncryptionAlgorithm.Aes256Gcm, IkeHash = IntegrityAlgorithm.Sha384,
        DhGroup = DhGroup.Ecp384, EspEncryption = EncryptionAlgorithm.Aes128Cbc, EspIntegrity = IntegrityAlgorithm.Sha512, PfsGroup = DhGroup.Curve25519
    };

    private static string Json(VpnProfile p) => System.Text.Json.JsonSerializer.Serialize(p);

    // Importación: se guarda solo lo ingresado y no se pisa una conexión existente
    [Fact]
    public void Import_Saves_Only_The_Secrets_Entered()
    {
        var (vault, existing) = Stored();
        var p = new VpnProfile { Name = "Site", Server = "192.0.2.9", Identity = "demo" };
        Assert.Empty(ProfileStore.SaveImported(vault, p, null, new byte[] { 7, 0 }));
        Assert.Equal("Site (2)", p.Name);
        Assert.Equal(2, ProfileStore.LoadAll(vault).Count);
        Assert.Equal(new byte[] { 7, 0 }, vault.Entries.Single(e => e.Key.Contains("eap") && e.Key.EndsWith(p.Id.ToString())).Value);
        Assert.DoesNotContain(vault.Entries.Keys, k => k.Contains("psk") && k.EndsWith(p.Id.ToString()));
        Assert.Contains(vault.Entries.Keys, k => k.Contains("psk") && k.EndsWith(existing.Id.ToString()));

        var bad = new VpnProfile { Name = "Mal", Server = "", Identity = "demo" };
        Assert.NotEmpty(ProfileStore.SaveImported(vault, bad, new byte[] { 1 }, new byte[] { 2, 0 }));
        Assert.DoesNotContain(vault.Entries.Keys, k => k.EndsWith(bad.Id.ToString()));
    }

    // T1: dos perfiles ficticios, guardar, reabrir y alternar sin mezclar valores
    [Fact]
    public void Two_Profiles_Keep_Their_Own_Settings()
    {
        var vault = new MemoryVault();
        var a = Full("Sitio A", "192.0.2.1");
        var b = new VpnProfile
        {
            Name = "Sitio B", Server = "vpn.example.com", Identity = "otro", IkeEncryption = EncryptionAlgorithm.Aes128Cbc,
            IkeHash = IntegrityAlgorithm.Sha256, DhGroup = DhGroup.Modp4096, EspEncryption = EncryptionAlgorithm.Aes256Gcm
        };
        ProfileStore.Save(vault, a, new byte[] { 1 }, new byte[] { 2, 0 });
        ProfileStore.Save(vault, b, new byte[] { 3 }, new byte[] { 4, 0 });

        for (int i = 0; i < 3; i++)   // reabrir y volver a guardar cada uno, sin tocar secretos
            foreach (var original in new[] { a, b })
            {
                var read = ProfileStore.LoadAll(vault).Single(p => p.Id == original.Id);
                Assert.Equal(Json(original), Json(read));
                ProfileStore.Save(vault, read, null, null);
            }
        Assert.Equal(new byte[] { 1 }, vault.Entries["FortiVpnClient:psk:" + a.Id]);
        Assert.Equal(new byte[] { 3 }, vault.Entries["FortiVpnClient:psk:" + b.Id]);
    }

    [Fact]
    public void Duplicate_Copies_Settings_But_No_Identity_Or_Secrets()
    {
        var vault = new MemoryVault();
        var a = Full("Sitio A", "192.0.2.1");
        a.Owner = "uid:1000";
        ProfileStore.Save(vault, a, new byte[] { 1 }, new byte[] { 2, 0 });
        string before = Json(a);
        int entries = vault.Entries.Count;

        var copy = a.Duplicate(new[] { a.Name });
        copy.Subnets.Add("10.2.0.0/16");

        Assert.Equal(before, Json(a));                    // original intacto, tambiÃ©n al cancelar
        Assert.Equal(entries, vault.Entries.Count);
        Assert.NotEqual(a.Id, copy.Id);
        Assert.NotEqual(a.Name, copy.Name);
        Assert.Equal("", copy.Identity);
        Assert.Null(copy.Owner);
        Assert.Equal((a.Server, a.Transport, a.TcpPort, a.LocalId, a.PfsGroup), (copy.Server, copy.Transport, copy.TcpPort, copy.LocalId, copy.PfsGroup));
        Assert.Equal(a.GetIkeSuite(), copy.GetIkeSuite());
        Assert.Equal(a.GetEspSuite(), copy.GetEspSuite());

        copy.Identity = "nuevo";
        Assert.Throws<ProfileValidationException>(() => ProfileStore.Save(vault, copy, null, null));   // exige credenciales nuevas
        ProfileStore.Save(vault, copy, new byte[] { 7 }, new byte[] { 8, 0 });
        Assert.Equal(2, ProfileStore.LoadAll(vault).Count);
    }

    [Fact]
    public void Duplicate_Names_Are_Unique_And_Bounded()
    {
        var p = new VpnProfile { Name = new string('n', VpnProfile.MaxNameLength), Server = "192.0.2.1", Identity = "u" };
        var names = new List<string> { p.Name };
        for (int i = 0; i < 12; i++)
        {
            var d = p.Duplicate(names);
            Assert.DoesNotContain(d.Name, names);
            Assert.InRange(d.Name.Length, 1, VpnProfile.MaxNameLength);
            names.Add(d.Name);
        }
    }

    private static VpnProfile Copy(VpnProfile p) => new() { Id = p.Id, Name = p.Name, Server = p.Server, Identity = p.Identity };

    [Fact]
    public void Nouveau_serveur_sans_secrets_ils_sont_effaces_avant_le_profil()
    {
        var (vault, p) = Stored();
        var moved = Copy(p);
        moved.Server = "198.51.100.7";

        Assert.True(ProfileStore.Save(vault, moved, null, null));   // secrets effacés : à ressaisir

        Assert.Equal(new[] { "delete psk", "delete eap", "write profil" }, vault.Operations);
        Assert.False(vault.Exists("FortiVpnClient:psk:" + p.Id));
        Assert.False(vault.Exists("FortiVpnClient:eap:" + p.Id));
        Assert.Equal(1, vault.ForgottenPins);
    }

    [Fact]
    public void Nouvel_identifiant_avec_nouveaux_secrets_anciens_effaces_d_abord()
    {
        var (vault, p) = Stored();
        var moved = Copy(p);
        moved.Identity = "bob";

        Assert.False(ProfileStore.Save(vault, moved, new byte[] { 9 }, new byte[] { 8, 0 }));

        Assert.Equal(new[] { "delete psk", "delete eap", "write profil", "write psk", "write eap" }, vault.Operations);
        Assert.Equal(new byte[] { 9 }, vault.Read("FortiVpnClient:psk:" + p.Id));
    }

    [Fact]
    public void Arret_au_milieu_les_anciens_secrets_ne_suivent_jamais_la_nouvelle_cible()
    {
        var (vault, p) = Stored();
        var moved = Copy(p);
        moved.Server = "198.51.100.7";
        vault.FailOnWritePrefix = "FortiVpnClient:profil:";

        Assert.Throws<IOException>(() => ProfileStore.Save(vault, moved, null, null));

        // Profil inchangé (ancien serveur) et secrets effacés : rien de l'ancienne cible ne part vers la nouvelle
        Assert.False(vault.Exists("FortiVpnClient:psk:" + p.Id));
        Assert.False(vault.Exists("FortiVpnClient:eap:" + p.Id));
        Assert.Equal("192.0.2.1", ProfileStore.LoadAll(vault).Single().Server);
    }

    [Fact]
    public void Meme_cible_secrets_gardes()
    {
        var (vault, p) = Stored();
        var renamed = Copy(p);
        renamed.Name = "Site renommé";

        Assert.False(ProfileStore.Save(vault, renamed, null, null));

        Assert.Equal(new[] { "write profil" }, vault.Operations);
        Assert.True(vault.Exists("FortiVpnClient:psk:" + p.Id));
        Assert.Equal(0, vault.ForgottenPins);
    }
}
