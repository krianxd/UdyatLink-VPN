using FortiVpnClient.Core.Ike;
using FortiVpnClient.Core.Localization;
using FortiVpnClient.Core.Profiles;
using FortiVpnClient.Core.Session;

namespace FortiVpnClient.Tests.Localization;

// La langue est globale : ces tests ne tournent pas en parallèle des autres (collection dédiée)
[CollectionDefinition("Langue", DisableParallelization = true)]
public class LanguageCollection { }

[Collection("Langue")]
public class LocalizationTests
{
    [Fact]
    public void Diagnostic_en_anglais_puis_retour_en_francais()
    {
        try
        {
            Loc.Language = UiLanguage.En;
            var d = ConnectionDiagnostics.Explain(ConnectStage.Contact, new TimeoutException());
            Assert.Contains("does not respond", d.Cause);
            Assert.Equal("Reaching the server", d.StageLabel);
            Assert.Contains("The name is required.", new VpnProfile().Validate());
        }
        finally
        {
            Loc.Language = UiLanguage.Fr;
        }
        Assert.Contains("ne répond pas", ConnectionDiagnostics.Explain(ConnectStage.Contact, new TimeoutException()).Cause);
    }

    [Fact]
    public void Espanol_completo_y_con_los_mismos_parametros()
    {
        static string[] Args(string s) => System.Text.RegularExpressions.Regex.Matches(s, @"\{\d+\}").Select(m => m.Value).Distinct().Order().ToArray();
        var texts = FortiVpnClient.App.Localization.Tr.AllTexts().ToList();
        Assert.NotEmpty(texts);
        Assert.Empty(texts.Where(t => string.IsNullOrWhiteSpace(t.Es)).Select(t => t.Key));
        Assert.Empty(FortiVpnClient.App.Localization.Tr.SpanishKeys.Except(texts.Select(t => t.Key)));
        Assert.All(texts, t => Assert.Equal(Args(t.En), Args(t.Es!)));
    }

    [Fact]
    public void Mensajes_en_espanol_y_reserva_en_ingles()
    {
        try
        {
            Loc.Language = UiLanguage.Es;
            Assert.Equal("es", Loc.Code);
            Assert.Contains("El nombre es obligatorio.", new VpnProfile().Validate());
            Assert.Contains("no responde", ConnectionDiagnostics.Explain(ConnectStage.Contact, new TimeoutException()).Cause);
            Assert.Contains("grupo DH", ConnectionDiagnostics.Explain(ConnectStage.Contact, new TimeoutException()).Advice);
            Assert.Equal("english", Loc.T("franÃ§ais", "english"));
        }
        finally
        {
            Loc.Language = UiLanguage.Fr;
        }
    }

    [Theory]
    [InlineData("es", UiLanguage.Es)]
    [InlineData("en", UiLanguage.En)]
    [InlineData("EN", UiLanguage.En)]
    [InlineData("fr", UiLanguage.Fr)]
    [InlineData(null, UiLanguage.Fr)]
    [InlineData("de", UiLanguage.Fr)]
    public void Code_de_langue(string? code, UiLanguage expected) => Assert.Equal(expected, Loc.Parse(code));
}
