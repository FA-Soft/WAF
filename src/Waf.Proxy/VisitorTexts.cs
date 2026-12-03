using System.Collections.Frozen;
using System.Globalization;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Core;

namespace FASoft.Waf.Proxy;

/// <summary>
/// The texts website visitors get from the gateway itself (error pages and short refusals), in English, Dutch, French
/// and German. The language comes from the visitor's <c>Accept-Language</c> (visitors have no profile), with English as
/// the fallback. The key is the English text.
/// </summary>
/// <remarks>Like the admin UI's translations, these are unreviewed by native speakers (see docs/translations.md).</remarks>
public static class VisitorTexts
{
    /// <summary>English text → (Dutch, French, German).</summary>
    internal static readonly FrozenDictionary<string, (string Nl, string Fr, string De)> Translations = new Dictionary<string, (string, string, string)>(StringComparer.Ordinal)
    {
        // Error responses when no backend answers.
        ["Service Unavailable"] = ("Dienst niet beschikbaar", "Service indisponible", "Dienst nicht verfügbar"),
        ["Bad Gateway"] = ("Ongeldige gateway", "Passerelle incorrecte", "Fehlerhaftes Gateway"),
        ["Gateway Timeout"] = ("Time-out van de gateway", "Délai de la passerelle dépassé", "Gateway-Zeitüberschreitung"),
        ["No server is available to handle this request. Please try again later."] = (
            "Er is geen server beschikbaar om dit verzoek te behandelen. Probeer het later opnieuw.",
            "Aucun serveur n'est disponible pour traiter cette requête. Veuillez réessayer plus tard.",
            "Kein Server ist verfügbar, um diese Anfrage zu bearbeiten. Bitte versuchen Sie es später erneut."),
        ["The server behind the gateway did not answer in time. Please try again later."] = (
            "De server achter de gateway antwoordde niet op tijd. Probeer het later opnieuw.",
            "Le serveur derrière la passerelle n'a pas répondu à temps. Veuillez réessayer plus tard.",
            "Der Server hinter dem Gateway hat nicht rechtzeitig geantwortet. Bitte versuchen Sie es später erneut."),
        ["The server behind the gateway did not give a valid answer. Please try again later."] = (
            "De server achter de gateway gaf geen geldig antwoord. Probeer het later opnieuw.",
            "Le serveur derrière la passerelle n'a pas donné de réponse valide. Veuillez réessayer plus tard.",
            "Der Server hinter dem Gateway hat keine gültige Antwort gegeben. Bitte versuchen Sie es später erneut."),
        ["This site is temporarily unavailable."] = (
            "Deze site is tijdelijk niet beschikbaar.", "Ce site est temporairement indisponible.", "Diese Website ist vorübergehend nicht verfügbar."),
        ["Please try again in a few minutes."] = (
            "Probeer het over een paar minuten opnieuw.", "Veuillez réessayer dans quelques minutes.", "Bitte versuchen Sie es in ein paar Minuten erneut."),
        ["Error {0} · {1}"] = ("Fout {0} · {1}", "Erreur {0} · {1}", "Fehler {0} · {1}"),

        // Answers to requests that break a route's API contract (step 79).
        ["Bad request. The request does not match what this API accepts."] = (
            "Ongeldig verzoek. Het verzoek komt niet overeen met wat deze API aanvaardt.",
            "Requête incorrecte. La requête ne correspond pas à ce que cette API accepte.",
            "Ungültige Anfrage. Die Anfrage entspricht nicht dem, was diese API annimmt."),
        ["Unsupported media type. This API does not accept this type of content."] = (
            "Niet-ondersteund mediatype. Deze API aanvaardt dit soort inhoud niet.",
            "Type de média non pris en charge. Cette API n'accepte pas ce type de contenu.",
            "Nicht unterstützter Medientyp. Diese API nimmt diese Art von Inhalt nicht an."),
        ["Not found."] = ("Niet gevonden.", "Introuvable.", "Nicht gefunden."),

        // The answer to a GraphQL request over its route's limits (step 81), in a GraphQL error body.
        ["Query refused by the gateway"] = ("Query geweigerd door de gateway", "Requête refusée par la passerelle", "Abfrage vom Gateway abgelehnt"),

        // Answers to requests without a valid bearer token (step 80).
        ["Unauthorized. A valid access token is required."] = (
            "Niet geautoriseerd. Een geldig toegangstoken is vereist.",
            "Non autorisé. Un jeton d'accès valide est requis.",
            "Nicht autorisiert. Ein gültiges Zugriffstoken ist erforderlich."),
        ["Forbidden. The access token does not grant access to this resource."] = (
            "Verboden. Het toegangstoken geeft geen toegang tot deze bron.",
            "Interdit. Le jeton d'accès ne donne pas accès à cette ressource.",
            "Verboten. Das Zugriffstoken gewährt keinen Zugriff auf diese Ressource."),
        ["Request ID {0} · {1}"] = ("Verzoek-ID {0} · {1}", "ID de requête {0} · {1}", "Anfrage-ID {0} · {1}"),
        ["{0}: {1}"] = ("{0}: {1}", "{0} : {1}", "{0}: {1}"),

        // The sign-in of protected routes.
        ["Sign-in required"] = ("Aanmelding vereist", "Connexion requise", "Anmeldung erforderlich"),
        ["Sign in to open this route."] = ("Meld u aan om deze route te openen.", "Connectez-vous pour ouvrir cette route.", "Melden Sie sich an, um diese Route zu öffnen."),
        ["User name"] = ("Gebruikersnaam", "Nom d'utilisateur", "Benutzername"),
        ["Password"] = ("Wachtwoord", "Mot de passe", "Passwort"),
        ["Sign in"] = ("Aanmelden", "Se connecter", "Anmelden"),
        ["Code"] = ("Code", "Code", "Code"),
        ["Continue"] = ("Doorgaan", "Continuer", "Weiter"),
        ["Enter the 6-digit code from your authenticator app, or a recovery code."] = (
            "Voer de code van 6 cijfers uit uw authenticator-app in, of een herstelcode.",
            "Saisissez le code à 6 chiffres de votre application d'authentification, ou un code de récupération.",
            "Geben Sie den 6-stelligen Code aus Ihrer Authenticator-App oder einen Wiederherstellungscode ein."),
        ["The user name, password or code is not correct."] = (
            "De gebruikersnaam, het wachtwoord of de code is niet juist.",
            "Le nom d'utilisateur, le mot de passe ou le code n'est pas correct.",
            "Benutzername, Passwort oder Code ist nicht korrekt."),
        ["This account is locked for a while after too many wrong attempts. Try again later."] = (
            "Dit account is een tijdje vergrendeld na te veel foute pogingen. Probeer het later opnieuw.",
            "Ce compte est verrouillé pour un moment après trop de tentatives incorrectes. Réessayez plus tard.",
            "Dieses Konto ist nach zu vielen falschen Versuchen für eine Weile gesperrt. Versuchen Sie es später erneut."),
        ["Too many attempts. Try again in a few minutes."] = (
            "Te veel pogingen. Probeer het over een paar minuten opnieuw.",
            "Trop de tentatives. Réessayez dans quelques minutes.",
            "Zu viele Versuche. Versuchen Sie es in ein paar Minuten erneut."),
        ["This account may not open this page."] = (
            "Dit account mag deze pagina niet openen.", "Ce compte n'a pas le droit d'ouvrir cette page.", "Dieses Konto darf diese Seite nicht öffnen."),
        ["Finish setting up your account first: choose your own password and set up two-factor sign-in on the administration page."] = (
            "Rond eerst de instelling van uw account af: kies een eigen wachtwoord en stel tweestapsaanmelding in op de beheerpagina.",
            "Terminez d'abord la configuration de votre compte : choisissez votre propre mot de passe et configurez la connexion en deux étapes sur la page d'administration.",
            "Schließen Sie zuerst die Einrichtung Ihres Kontos ab: Wählen Sie ein eigenes Passwort und richten Sie die Zwei-Faktor-Anmeldung auf der Verwaltungsseite ein."),
        ["Signing in is not possible now. Try again later."] = (
            "Aanmelden is nu niet mogelijk. Probeer het later opnieuw.", "La connexion est impossible pour le moment. Réessayez plus tard.", "Die Anmeldung ist jetzt nicht möglich. Versuchen Sie es später erneut."),
        ["How long you stay signed in"] = ("Hoe lang u aangemeld blijft", "Durée de votre connexion", "Wie lange Sie angemeldet bleiben"),
        ["Minutes without activity"] = ("Minuten zonder activiteit", "Minutes sans activité", "Minuten ohne Aktivität"),
        ["1 to 60. Empty: no limit."] = ("1 tot 60. Leeg: geen limiet.", "1 à 60. Vide : pas de limite.", "1 bis 60. Leer: keine Begrenzung."),
        ["At most (hours)"] = ("Hoogstens (uren)", "Au maximum (heures)", "Höchstens (Stunden)"),
        ["1 to 12. Empty: no limit. Whichever comes first signs you out; set at least one."] = (
            "1 tot 12. Leeg: geen limiet. Wat het eerst komt, meldt u af; vul er minstens één in.",
            "1 à 12. Vide : pas de limite. Le premier atteint vous déconnecte ; remplissez-en au moins un.",
            "1 bis 12. Leer: keine Begrenzung. Was zuerst eintritt, meldet Sie ab; füllen Sie mindestens eines aus."),
        ["Choose an idle time of 1 to 60 minutes, a maximum time of 1 to 12 hours, or both."] = (
            "Kies een inactiviteitstijd van 1 tot 60 minuten, een maximale tijd van 1 tot 12 uur, of beide.",
            "Choisissez un temps d'inactivité de 1 à 60 minutes, une durée maximale de 1 à 12 heures, ou les deux.",
            "Wählen Sie eine Leerlaufzeit von 1 bis 60 Minuten, eine Höchstdauer von 1 bis 12 Stunden oder beides."),
        ["You are signed out."] = ("U bent afgemeld.", "Vous êtes déconnecté.", "Sie sind abgemeldet."),
        ["Sign in again"] = ("Opnieuw aanmelden", "Se reconnecter", "Erneut anmelden"),
        // The sign-in through an identity provider (step 80.2).
        ["This sign-in took too long or was already used. Open the page again to sign in."] = (
            "Deze aanmelding duurde te lang of werd al gebruikt. Open de pagina opnieuw om u aan te melden.",
            "Cette connexion a pris trop de temps ou a déjà été utilisée. Rouvrez la page pour vous connecter.",
            "Diese Anmeldung hat zu lange gedauert oder wurde bereits verwendet. Öffnen Sie die Seite erneut, um sich anzumelden."),
        ["The identity provider did not sign you in."] = (
            "De identiteitsprovider heeft u niet aangemeld.",
            "Le fournisseur d'identité ne vous a pas connecté.",
            "Der Identitätsanbieter hat Sie nicht angemeldet."),
        ["Signing in through the identity provider did not work."] = (
            "Aanmelden via de identiteitsprovider is niet gelukt.",
            "La connexion via le fournisseur d'identité n'a pas fonctionné.",
            "Die Anmeldung über den Identitätsanbieter hat nicht funktioniert."),
        ["No access"] = ("Geen toegang", "Pas d'accès", "Kein Zugriff"),
        ["You are signed in, but your account may not open this page. Ask the administrator for access."] = (
            "U bent aangemeld, maar uw account mag deze pagina niet openen. Vraag de beheerder om toegang.",
            "Vous êtes connecté, mais votre compte ne peut pas ouvrir cette page. Demandez l'accès à l'administrateur.",
            "Sie sind angemeldet, aber Ihr Konto darf diese Seite nicht öffnen. Bitten Sie den Administrator um Zugriff."),
        ["Sign in with another account"] = ("Aanmelden met een ander account", "Se connecter avec un autre compte", "Mit einem anderen Konto anmelden"),

        // The gateway's own short answers.
        ["Forbidden. The request was blocked by the web application firewall."] = (
            "Verboden. Het verzoek is geblokkeerd door de webapplicatiefirewall.",
            "Interdit. La requête a été bloquée par le pare-feu applicatif web.",
            "Verboten. Die Anfrage wurde von der Web Application Firewall blockiert."),
        ["Request too large. The web application firewall cannot inspect a body of this size."] = (
            "Verzoek te groot. De webapplicatiefirewall kan een body van deze grootte niet controleren.",
            "Requête trop volumineuse. Le pare-feu applicatif web ne peut pas inspecter un corps de cette taille.",
            "Anfrage zu groß. Die Web Application Firewall kann einen Body dieser Größe nicht prüfen."),
        ["Too many requests. Please slow down."] = (
            "Te veel verzoeken. Doe het wat rustiger aan.", "Trop de requêtes. Veuillez ralentir.", "Zu viele Anfragen. Bitte etwas langsamer."),
        ["A browser check is needed. Open this address in a web browser."] = (
            "Een browsercontrole is nodig. Open dit adres in een webbrowser.",
            "Une vérification du navigateur est nécessaire. Ouvrez cette adresse dans un navigateur web.",
            "Eine Browserprüfung ist erforderlich. Öffnen Sie diese Adresse in einem Webbrowser."),

        // The browser check (step 71).
        ["Checking your browser"] = ("Uw browser wordt gecontroleerd", "Vérification de votre navigateur", "Ihr Browser wird geprüft"),
        ["This site checks that you are a person using a browser. This takes a few seconds and needs no action."] = (
            "Deze site controleert of u een persoon met een browser bent. Dit duurt enkele seconden en u hoeft niets te doen.",
            "Ce site vérifie que vous êtes une personne utilisant un navigateur. Cela prend quelques secondes et ne demande aucune action.",
            "Diese Website prüft, ob Sie eine Person mit einem Browser sind. Das dauert einige Sekunden und erfordert keine Aktion."),
        ["Turn on JavaScript to continue: the check runs in your browser."] = (
            "Zet JavaScript aan om verder te gaan: de controle loopt in uw browser.",
            "Activez JavaScript pour continuer : la vérification s'exécute dans votre navigateur.",
            "Aktivieren Sie JavaScript, um fortzufahren: Die Prüfung läuft in Ihrem Browser."),
        ["Done. You are being sent on."] = ("Klaar. U wordt doorgestuurd.", "Terminé. Vous êtes redirigé.", "Fertig. Sie werden weitergeleitet."),
        ["The browser check failed"] = ("De browsercontrole is mislukt", "La vérification du navigateur a échoué", "Die Browserprüfung ist fehlgeschlagen"),
        ["The check took too long, was already used, or came from another network or browser."] = (
            "De controle duurde te lang, was al gebruikt, of kwam van een ander netwerk of een andere browser.",
            "La vérification a pris trop de temps, a déjà été utilisée, ou provient d'un autre réseau ou navigateur.",
            "Die Prüfung hat zu lange gedauert, wurde bereits verwendet oder kam aus einem anderen Netzwerk oder Browser."),
        ["Try again"] = ("Opnieuw proberen", "Réessayer", "Erneut versuchen"),

        ["Service unavailable. Too many open connections; try again in a moment."] = (
            "Dienst niet beschikbaar. Te veel open verbindingen; probeer het zo opnieuw.",
            "Service indisponible. Trop de connexions ouvertes ; réessayez dans un instant.",
            "Dienst nicht verfügbar. Zu viele offene Verbindungen; versuchen Sie es gleich erneut."),
        ["Service unavailable. The web application firewall is not ready."] = (
            "Dienst niet beschikbaar. De webapplicatiefirewall is niet klaar.",
            "Service indisponible. Le pare-feu applicatif web n'est pas prêt.",
            "Dienst nicht verfügbar. Die Web Application Firewall ist nicht bereit."),
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>The visitor's language: the first supported one of the request's <c>Accept-Language</c>, else English.</summary>
    public static string LanguageOf(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Languages.For(request.Headers.AcceptLanguage);
    }

    /// <summary><paramref name="english"/> in <paramref name="language"/>; English for an unknown text or language.</summary>
    public static string Get(string language, string english)
    {
        ArgumentNullException.ThrowIfNull(english);
        if (!Translations.TryGetValue(english, out var texts))
        {
            return english;
        }

        return language switch
        {
            "nl" => texts.Nl,
            "fr" => texts.Fr,
            "de" => texts.De,
            _ => english,
        };
    }

    /// <summary><paramref name="english"/> in <paramref name="language"/>, with <paramref name="args"/> in its placeholders.</summary>
    public static string Format(string language, string english, params object?[] args) =>
        string.Format(CultureInfo.InvariantCulture, Get(language, english), args);

    /// <summary>
    /// Says which language the answer is in, and that it depends on <c>Accept-Language</c> (so a cache never gives a
    /// visitor another visitor's language).
    /// </summary>
    public static void MarkLanguage(HttpResponse response, string language)
    {
        ArgumentNullException.ThrowIfNull(response);
        response.Headers.ContentLanguage = language;
        response.Headers.Append(Microsoft.Net.Http.Headers.HeaderNames.Vary, "Accept-Language");
    }

    /// <summary>A short plain-text answer of the gateway itself (403, 429, 503) in the visitor's language.</summary>
    internal static Task WritePlainAsync(HttpContext context, string english)
    {
        var language = LanguageOf(context.Request);
        context.Response.ContentType = "text/plain; charset=utf-8";
        MarkLanguage(context.Response, language);
        return context.Response.WriteAsync(Get(language, english), context.RequestAborted);
    }
}
