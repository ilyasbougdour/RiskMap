using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using RiskMap.Analysis.Scoring;
using RiskMap.Core.Models;
using RiskMap.Core.Settings;

namespace RiskMap.Analysis.Ai;

/// <summary>Un texte de synthèse et qui l'a rédigé.</summary>
/// <param name="Source">Ex. « IA locale · llama3.2 (localhost) ».</param>
/// <param name="SentOutside">Vrai si les données du scan ont quitté l'ordinateur pour le rédiger.</param>
public sealed record AiText(string Text, string Source, bool SentOutside);

/// <summary>
/// Rédige la synthèse d'une machine et du réseau. Implémentations : modèle local, API externe, et les deux en cascade.
/// Le reste du programme ne sait pas laquelle est utilisée : elle est choisie dans les paramètres.
/// </summary>
public interface ISummaryProvider
{
    /// <summary>Nom affiché dans l'interface, ex. « IA locale · llama3.2 (localhost) ».</summary>
    string Name { get; }

    /// <summary>true si les données du scan quittent l'ordinateur (l'interface doit le signaler).</summary>
    bool SendsDataOutside { get; }

    Task<AiText> SummarizeAsync(Host host, CancellationToken ct);

    Task<AiText> SummarizeNetworkAsync(ScanResult result, CancellationToken ct);
}

/// <summary>L'IA n'a pas pu répondre (serveur arrêté, clé refusée, délai dépassé...).</summary>
public class AiUnavailableException : Exception
{
    public AiUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>
/// Client d'une API « compatible OpenAI » (POST …/chat/completions) : c'est le format commun à Ollama, LM Studio,
/// llama.cpp, vLLM, OpenAI, Mistral, Groq, OpenRouter, DeepSeek, Gemini...
/// </summary>
public abstract class ChatSummaryProvider : ISummaryProvider
{
    private static readonly HttpClient Http = new() { Timeout = Timeout.InfiniteTimeSpan }; // délai géré par requête

    private readonly string? _apiKey;
    private readonly TimeSpan _timeout;
    private readonly RiskRules? _rules;
    private readonly RiskScorer _scorer;
    private string? _unavailable; // après une panne de connexion, on n'insiste pas pour chaque machine

    protected ChatSummaryProvider(string endpoint, string model, string? apiKey, TimeSpan timeout, RiskRules? rules)
    {
        Endpoint = NormalizeEndpoint(endpoint);
        Model = string.IsNullOrWhiteSpace(model) ? throw new ArgumentException("Aucun modèle d'IA indiqué.") : model.Trim();
        _apiKey = string.IsNullOrWhiteSpace(apiKey) ? null : apiKey.Trim();
        _timeout = timeout;
        _rules = rules;
        _scorer = new RiskScorer(rules ?? RiskRules.Default());
    }

    /// <summary>URL complète, ex. « http://localhost:11434/v1/chat/completions ».</summary>
    public Uri Endpoint { get; }

    public string Model { get; }

    /// <summary>« IA locale » ou « API externe ».</summary>
    protected abstract string Kind { get; }

    public string Name => $"{Kind} · {Model} ({Endpoint.Host})";

    /// <summary>Les données sortent de l'ordinateur dès que le serveur n'est pas cette machine (même sur le réseau local).</summary>
    public bool SendsDataOutside => !Endpoint.IsLoopback;

    public async Task<AiText> SummarizeAsync(Host host, CancellationToken ct)
    {
        var prompt = PromptBuilder.ForHost(host, _rules);
        var answer = await CompleteAsync(prompt.System, prompt.User, ct);
        return new AiText(SummaryGuard.Clean(answer, prompt.AllowedCves).Text, Name, SendsDataOutside);
    }

    public async Task<AiText> SummarizeNetworkAsync(ScanResult result, CancellationToken ct)
    {
        var prompt = PromptBuilder.ForNetwork(result, _scorer);
        var answer = await CompleteAsync(prompt.System, prompt.User, ct);
        return new AiText(SummaryGuard.Clean(answer, prompt.AllowedCves).Text, Name, SendsDataOutside);
    }

    /// <summary>Essai de connexion pour l'écran des paramètres : renvoie la réponse et le temps mis.</summary>
    public async Task<(string Answer, TimeSpan Elapsed)> TestAsync(CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        var answer = await CompleteAsync("Tu réponds en un seul mot.", "Réponds uniquement : OK", ct);
        return (answer.Trim(), watch.Elapsed);
    }

    /// <summary>Envoie les consignes et les données, renvoie le texte de la réponse.</summary>
    public async Task<string> CompleteAsync(string system, string user, CancellationToken ct)
    {
        if (_unavailable != null) throw new AiUnavailableException(_unavailable);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(_timeout);
        try
        {
            try
            {
                return await PostAsync(system, user, withTemperature: true, timeout.Token);
            }
            catch (AiUnavailableException ex) when (ex.Message.Contains("temperature", StringComparison.OrdinalIgnoreCase))
            {
                // Certains modèles (ex. modèles « de raisonnement ») refusent ce paramètre : on réessaie sans.
                return await PostAsync(system, user, withTemperature: false, timeout.Token);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            _unavailable = $"pas de réponse de {Endpoint.Host} en {_timeout.TotalSeconds:0} s";
            throw new AiUnavailableException(_unavailable);
        }
        catch (HttpRequestException ex)
        {
            _unavailable = Endpoint.IsLoopback && ex.HttpRequestError == HttpRequestError.ConnectionError
                ? $"aucun serveur d'IA ne répond sur {Endpoint.Authority} (Ollama ou LM Studio est-il lancé ?)"
                : $"{Endpoint.Authority} injoignable ({ex.Message})";
            throw new AiUnavailableException(_unavailable, ex);
        }
    }

    private async Task<string> PostAsync(string system, string user, bool withTemperature, CancellationToken ct)
    {
        var body = new JsonObject
        {
            ["model"] = Model,
            ["messages"] = new JsonArray
            {
                new JsonObject { ["role"] = "system", ["content"] = system },
                new JsonObject { ["role"] = "user", ["content"] = user },
            },
            ["stream"] = false,
        };
        if (withTemperature) body["temperature"] = 0.2;

        using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint) { Content = JsonContent.Create(body) };
        if (_apiKey != null) request.Headers.Authorization = new("Bearer", _apiKey);

        using var response = await Http.SendAsync(request, ct);
        var text = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            var detail = ErrorMessage(text);
            var problem = response.StatusCode switch
            {
                HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "clé d'API manquante ou refusée",
                HttpStatusCode.NotFound => "adresse ou modèle introuvable",
                HttpStatusCode.TooManyRequests => "trop de requêtes ou quota épuisé",
                _ => "erreur du serveur",
            };
            var message = $"{Endpoint.Host} : {problem} (HTTP {(int)response.StatusCode}{(detail != null ? $", {detail}" : "")})";
            // Une erreur de clé, d'adresse ou de quota ne se réglera pas à la machine suivante.
            if ((int)response.StatusCode is 401 or 403 or 404 or 429) _unavailable = message;
            throw new AiUnavailableException(message);
        }

        var content = ReadContent(text);
        if (string.IsNullOrWhiteSpace(content))
            throw new AiUnavailableException($"{Endpoint.Host} : réponse vide ou dans un format inattendu.");
        return content;
    }

    /// <summary>Lit choices[0].message.content (texte, ou liste de morceaux de texte selon les serveurs).</summary>
    private static string? ReadContent(string json)
    {
        try
        {
            var root = JsonNode.Parse(json);
            var content = root?["choices"]?[0]?["message"]?["content"];
            return content switch
            {
                JsonValue value => value.GetValue<string>(),
                JsonArray parts => string.Concat(parts.Select(p => p?["text"]?.GetValue<string>() ?? "")),
                _ => null,
            };
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    private static string? ErrorMessage(string body)
    {
        try
        {
            var root = JsonNode.Parse(body);
            var message = root?["error"]?["message"]?.GetValue<string>()
                          ?? (root?["error"] is JsonValue e ? e.GetValue<string>() : null)
                          ?? root?["message"]?.GetValue<string>();
            return message?.Length > 200 ? message[..200] + "…" : message;
        }
        catch (Exception)
        {
            return body.Length == 0 ? null : body.Length > 120 ? body[..120] + "…" : body;
        }
    }

    /// <summary>
    /// Accepte l'adresse sous toutes ses formes habituelles :
    /// « http://localhost:11434 », « https://api.openai.com/v1 », « …/v1/chat/completions ».
    /// </summary>
    public static Uri NormalizeEndpoint(string endpoint)
    {
        var text = (endpoint ?? "").Trim();
        if (text.Length == 0) throw new ArgumentException("Aucune adresse d'IA indiquée.");
        if (!text.Contains("://")) text = "http://" + text;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https"))
            throw new ArgumentException($"Adresse d'IA invalide : « {endpoint} ».");

        var path = uri.AbsolutePath.TrimEnd('/');
        if (path.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase)) return new Uri(uri.GetLeftPart(UriPartial.Path).TrimEnd('/'));
        if (path.Length == 0) path = "/v1";
        return new UriBuilder(uri) { Path = path + "/chat/completions", Query = "" }.Uri;
    }
}

/// <summary>Modèle local (Ollama, LM Studio...) : l'inventaire du réseau ne quitte pas l'ordinateur.</summary>
public sealed class LocalSummaryProvider : ChatSummaryProvider
{
    public LocalSummaryProvider(string endpoint, string model, TimeSpan timeout, RiskRules? rules = null)
        : base(endpoint, model, apiKey: null, timeout, rules) { }

    protected override string Kind => "IA locale";
}

/// <summary>
/// Solution de secours : un modèle en ligne compatible OpenAI. L'inventaire est alors envoyé à un service externe,
/// ce que l'interface signale avant le scan et dans le rapport.
/// </summary>
public sealed class ApiSummaryProvider : ChatSummaryProvider
{
    public ApiSummaryProvider(string endpoint, string model, string? apiKey, TimeSpan timeout, RiskRules? rules = null)
        : base(endpoint, model, apiKey, timeout, rules) { }

    protected override string Kind => "API externe";
}

/// <summary>Essaie le modèle local, et passe à l'API s'il ne répond pas.</summary>
public sealed class FallbackSummaryProvider : ISummaryProvider
{
    private readonly ISummaryProvider _primary;
    private readonly ISummaryProvider _fallback;

    public FallbackSummaryProvider(ISummaryProvider primary, ISummaryProvider fallback)
    {
        _primary = primary;
        _fallback = fallback;
    }

    public string Name => $"{_primary.Name}, sinon {_fallback.Name}";

    /// <summary>Vrai si le secours peut envoyer les données dehors : on prévient avant, au cas où.</summary>
    public bool SendsDataOutside => _primary.SendsDataOutside || _fallback.SendsDataOutside;

    public Task<AiText> SummarizeAsync(Host host, CancellationToken ct) =>
        WithFallback(p => p.SummarizeAsync(host, ct), ct);

    public Task<AiText> SummarizeNetworkAsync(ScanResult result, CancellationToken ct) =>
        WithFallback(p => p.SummarizeNetworkAsync(result, ct), ct);

    private async Task<AiText> WithFallback(Func<ISummaryProvider, Task<AiText>> call, CancellationToken ct)
    {
        try
        {
            return await call(_primary);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is AiUnavailableException or HttpRequestException)
        {
            var answer = await call(_fallback);
            return answer with { Source = $"{answer.Source}, car l'IA locale n'a pas répondu" };
        }
    }
}

/// <summary>Crée la bonne implémentation selon les paramètres.</summary>
public static class SummaryProviderFactory
{
    /// <returns>Null si l'IA est désactivée (la synthèse automatique par règles est alors utilisée).</returns>
    public static ISummaryProvider? Create(AiSettings ai, string? apiKey, RiskRules? rules = null)
    {
        var timeout = TimeSpan.FromSeconds(Math.Clamp(ai.TimeoutSeconds, 10, 900));
        return ai.Mode switch
        {
            AiMode.Local => new LocalSummaryProvider(ai.LocalEndpoint, ai.LocalModel, timeout, rules),
            AiMode.Api => new ApiSummaryProvider(ai.ApiEndpoint, ai.ApiModel, apiKey, timeout, rules),
            AiMode.LocalThenApi => new FallbackSummaryProvider(
                new LocalSummaryProvider(ai.LocalEndpoint, ai.LocalModel, timeout, rules),
                new ApiSummaryProvider(ai.ApiEndpoint, ai.ApiModel, apiKey, timeout, rules)),
            _ => null,
        };
    }
}
