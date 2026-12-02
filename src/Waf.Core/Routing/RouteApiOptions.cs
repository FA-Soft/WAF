namespace FASoft.Waf.Core.Routing;

/// <summary>What the gateway does with a route's API contract (step 79).</summary>
public enum ApiContractMode
{
    /// <summary>Not checked (the document is kept).</summary>
    Off,

    /// <summary>Checked; a request that breaks the contract is forwarded and logged as "would be refused". The default after an upload.</summary>
    LogOnly,

    /// <summary>Checked; a request that breaks the contract is refused.</summary>
    Enforce,
}

/// <summary>What a request for an endpoint that is not in the contract gets.</summary>
public enum UnknownEndpointAnswer
{
    /// <summary>404 Not Found: as if the endpoint does not exist (it does not, for the API).</summary>
    NotFound,

    /// <summary>403 Forbidden.</summary>
    Forbidden,
}

/// <summary>What happens to a query parameter the operation does not describe.</summary>
public enum UnknownQueryParameters
{
    Allow,

    /// <summary>Forwarded and logged.</summary>
    Log,

    /// <summary>Refused (in Enforce mode).</summary>
    Refuse,
}

/// <summary>
/// The contract of the API behind a route (step 79): its OpenAPI 3.x description, against which every request is
/// checked before it reaches the backend (a positive security model). Part of the configuration, so versioned, audited,
/// exported and restorable like the rest. The document must be self-contained: references to other files are refused.
/// </summary>
public sealed class RouteApiOptions
{
    /// <summary>The largest document accepted (characters).</summary>
    public const int MaxDocumentLength = 5 * 1024 * 1024;

    public const int MaxAllowedPaths = 50;

    /// <summary>The OpenAPI document, JSON or YAML, as uploaded.</summary>
    public string Document { get; set; } = string.Empty;

    /// <summary>The name of the uploaded file, for the admin UI.</summary>
    public string? FileName { get; set; }

    /// <summary>When the document was uploaded.</summary>
    public DateTime? UploadedAtUtc { get; set; }

    public ApiContractMode Mode { get; set; } = ApiContractMode.LogOnly;

    /// <summary>
    /// The path the document's paths are under, e.g. <c>/api/v1</c>; null: from the document's first server URL (its
    /// path), or none.
    /// </summary>
    public string? BasePath { get; set; }

    public UnknownEndpointAnswer UnknownEndpoint { get; set; } = UnknownEndpointAnswer.NotFound;

    public UnknownQueryParameters UnknownQuery { get; set; } = UnknownQueryParameters.Allow;

    /// <summary>Paths outside the contract that are let through anyway (a path and everything below it), e.g. <c>/health</c>, <c>/.well-known</c>.</summary>
    public IList<string> AllowedPaths { get; } = [];

    /// <summary>The problems of these options (not of the document itself: the engine checks that when it compiles it).</summary>
    public IEnumerable<string> Validate(string label)
    {
        if (string.IsNullOrWhiteSpace(Document))
        {
            yield return $"{label}: the API contract has no OpenAPI document.";
        }
        else if (Document.Length > MaxDocumentLength)
        {
            yield return $"{label}: the OpenAPI document is larger than 5 MB.";
        }

        if (!Enum.IsDefined(Mode) || !Enum.IsDefined(UnknownEndpoint) || !Enum.IsDefined(UnknownQuery))
        {
            yield return $"{label}: the API contract has an unknown mode or answer.";
        }

        if (BasePath is { } basePath && (!basePath.StartsWith('/') || basePath.Contains('?', StringComparison.Ordinal) || basePath.Any(char.IsWhiteSpace)))
        {
            yield return $"{label}: the base path of the API contract must start with '/', e.g. /api/v1.";
        }

        if (AllowedPaths.Count > MaxAllowedPaths)
        {
            yield return $"{label}: at most {MaxAllowedPaths} paths outside the API contract.";
        }

        foreach (var path in AllowedPaths)
        {
            if (string.IsNullOrWhiteSpace(path) || !path.StartsWith('/') || path.Any(char.IsWhiteSpace))
            {
                yield return $"{label}: '{path}' is not a path outside the API contract: it must start with '/'.";
            }
        }
    }
}
