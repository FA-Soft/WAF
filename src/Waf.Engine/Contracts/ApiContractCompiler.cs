using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.OpenApi;
using Microsoft.OpenApi.Reader;
using FASoft.Waf.Core.Routing;

namespace FASoft.Waf.Engine.Contracts;

/// <summary>
/// What compiling a route's OpenAPI document gave: the contract (null when the document cannot be used), and the summary
/// the route editor shows.
/// </summary>
/// <param name="Contract">The compiled contract; null when <paramref name="Errors"/> is not empty.</param>
/// <param name="Version">The OpenAPI version of the document, e.g. "3.1".</param>
/// <param name="Title">The API's title (info.title).</param>
/// <param name="BasePath">The base path used: set on the route, or from the first server.</param>
/// <param name="Servers">The servers of the document.</param>
/// <param name="Operations">The operations, e.g. "GET /pets/{petId}".</param>
/// <param name="Warnings">What is accepted but not (fully) checked.</param>
/// <param name="Errors">Why the document cannot be used.</param>
public sealed record ContractCompilation(
    ApiContract? Contract, string? Version, string? Title, string BasePath, IReadOnlyList<string> Servers, IReadOnlyList<string> Operations,
    IReadOnlyList<string> Warnings, IReadOnlyList<string> Errors);

/// <summary>
/// Compiles a route's OpenAPI 3.x document (JSON or YAML) into an <see cref="ApiContract"/> (step 79), when the engine is
/// built: never on the request path. The document must be self-contained: references to other files are not fetched
/// (the configuration check makes no network requests). Patterns run on the non-backtracking engine; one it cannot run
/// is reported and not checked.
/// </summary>
public static class ApiContractCompiler
{
    private static readonly TimeSpan PatternTimeout = TimeSpan.FromMilliseconds(100);

    /// <summary>The contract, or an <see cref="ArgumentException"/> naming the route and why the document cannot be used.</summary>
    public static ApiContract CompileOrThrow(string routeName, RouteApiOptions options)
    {
        var compiled = Compile(routeName, options);
        return compiled.Contract
            ?? throw new ArgumentException($"Route '{routeName}': the API contract cannot be used: {string.Join(" ", compiled.Errors.Take(5))}");
    }

    public static ContractCompilation Compile(string routeName, RouteApiOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var errors = new List<string>();
        var warnings = new Warnings();
        if (string.IsNullOrWhiteSpace(options.Document))
        {
            return Failed("The document is empty.");
        }

        if (options.Document.Length > RouteApiOptions.MaxDocumentLength)
        {
            return Failed("The document is larger than 5 MB.");
        }

        ReadResult result;
        try
        {
            var settings = new OpenApiReaderSettings { LoadExternalRefs = false };
            settings.AddYamlReader();
            var format = options.Document.TrimStart().StartsWith('{') ? "json" : "yaml";
            result = OpenApiDocument.Parse(options.Document, format, settings);
        }
#pragma warning disable CA1031 // Any reader failure means the document cannot be used; the message is shown.
        catch (Exception ex) when (ex is not OutOfMemoryException)
#pragma warning restore CA1031
        {
            return Failed($"The document could not be read: {ex.Message}");
        }

        var version = result.Diagnostic?.SpecificationVersion.ToString();
        foreach (var error in result.Diagnostic?.Errors ?? [])
        {
            errors.Add(string.IsNullOrEmpty(error.Pointer) ? error.Message : $"{error.Pointer}: {error.Message}");
        }

        if (result.Document is not { } document)
        {
            return Failed(errors.Count > 0 ? [.. errors] : ["The document is not an OpenAPI description."]);
        }

        if (version is null || !version.StartsWith("OpenApi3", StringComparison.Ordinal))
        {
            errors.Add($"Only OpenAPI 3.0, 3.1 and 3.2 are supported, not {version?.Replace("OpenApi", string.Empty, StringComparison.Ordinal).Replace('_', '.') ?? "this format"} (convert a Swagger 2.0 document first).");
        }

        var servers = (document.Servers ?? []).Select(s => s.Url ?? string.Empty).Where(u => u.Length > 0).ToList();
        var basePath = NormalizeBasePath(options.BasePath ?? BasePathOf(document.Servers?.FirstOrDefault()));
        var context = new Context(warnings, errors);
        var operations = new List<ContractOperation>();
        foreach (var (template, pathItem) in document.Paths ?? [])
        {
            if (Unresolved(pathItem) is { } pathReference)
            {
                errors.Add(Unbundled(template, pathReference));
                continue;
            }

            if (pathItem?.Operations is not { } byMethod)
            {
                continue;
            }

            foreach (var (method, operation) in byMethod)
            {
                operations.Add(CompileOperation(document, template, pathItem, method.Method.ToUpperInvariant(), operation, context));
            }
        }

        if (operations.Count == 0 && errors.Count == 0)
        {
            errors.Add("The document has no operations (paths with methods).");
        }

        var versionText = version?.Replace("OpenApi", string.Empty, StringComparison.Ordinal).Replace('_', '.');
        if (errors.Count > 0)
        {
            return new(null, versionText, document.Info?.Title, basePath, servers, [.. operations.Select(o => o.Display)], warnings.ToList(), errors);
        }

        if (context.OpenObjects > 0)
        {
            warnings.Add(string.Create(CultureInfo.InvariantCulture,
                $"{context.OpenObjects} object schema(s) allow properties they do not describe (additionalProperties is not false): extra fields in those objects are not refused."));
        }

        var contract = new ApiContract(routeName, options, basePath, operations);
        return new(contract, versionText, document.Info?.Title, basePath, servers, [.. operations.Select(o => o.Display)], warnings.ToList(), []);

        static ContractCompilation Failed(params string[] reasons) => new(null, null, null, string.Empty, [], [], [], reasons);
    }

    private static ContractOperation CompileOperation(
        OpenApiDocument document, string template, IOpenApiPathItem pathItem, string method, OpenApiOperation operation, Context context)
    {
        var display = $"{method} {template}";

        // The path item's parameters, overridden by the operation's (same name and location).
        var parameters = new Dictionary<(string, ParameterLocation), IOpenApiParameter>();
        foreach (var parameter in (pathItem.Parameters ?? []).Concat(operation.Parameters ?? []))
        {
            if (Unresolved(parameter) is { } parameterReference)
            {
                context.Errors.Add(Unbundled(display, parameterReference));
            }
            else if (parameter?.Name is { } name && parameter.In is { } location)
            {
                parameters[(name, location)] = parameter;
            }
        }

        var rules = new List<ParameterRule>();
        foreach (var ((name, location), parameter) in parameters)
        {
            if (location == ParameterLocation.QueryString)
            {
                context.Warnings.Add($"{display}: the query string parameter `{name}` is not checked.");
                continue;
            }

            var where = location switch
            {
                ParameterLocation.Path => ParameterIn.Path,
                ParameterLocation.Header => ParameterIn.Header,
                ParameterLocation.Cookie => ParameterIn.Cookie,
                _ => ParameterIn.Query,
            };

            SchemaCheck? schema = null;
            SchemaCheck? items = null;
            if (parameter.Schema is { } parameterSchema)
            {
                var types = ToTypes(parameterSchema.Type);
                if ((types & JsonTypes.Object) != 0)
                {
                    context.Warnings.Add($"{display}: the object parameter `{name}` is only checked for being present.");
                }
                else
                {
                    schema = context.Compile(parameterSchema, display);
                    if ((types & JsonTypes.Array) != 0 && parameterSchema.Items is { } itemSchema)
                    {
                        items = context.Compile(itemSchema, display);
                    }
                }
            }
            else if (parameter.Content is { Count: > 0 })
            {
                context.Warnings.Add($"{display}: the parameter `{name}` is described by content, not a schema, and only checked for being present.");
            }

            rules.Add(new ParameterRule(name, where, parameter.Required || where == ParameterIn.Path, schema, items, parameter.Explode));
        }

        IReadOnlyList<MediaRule>? media = null;
        var bodyRequired = false;
        if (Unresolved(operation.RequestBody) is { } bodyReference)
        {
            context.Errors.Add(Unbundled(display, bodyReference));
        }
        else if (operation.RequestBody is { } body)
        {
            bodyRequired = body.Required;
            var list = new List<MediaRule>();
            foreach (var (mediaType, content) in body.Content ?? new Dictionary<string, IOpenApiMediaType>())
            {
                var (type, subType) = ApiContract.SplitMediaType(mediaType);
                var kind = subType.Equals("json", StringComparison.OrdinalIgnoreCase) || subType.EndsWith("+json", StringComparison.OrdinalIgnoreCase)
                    ? BodyKind.Json
                    : string.Equals($"{type}/{subType}", "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ? BodyKind.Form : BodyKind.Other;
                SchemaCheck? schema = null;
                if (content?.Schema is { } bodySchema && kind != BodyKind.Other)
                {
                    schema = context.Compile(bodySchema, display);
                }
                else if (kind != BodyKind.Other)
                {
                    context.Warnings.Add($"{display}: the {mediaType} body has no schema; only its content type is checked.");
                }
                else
                {
                    context.Warnings.Add($"{display}: {mediaType} bodies are only checked for their content type.");
                }

                list.Add(new MediaRule(type, subType, kind, schema));
            }

            media = list.Count > 0 ? list : null;
        }

        return new ContractOperation
        {
            Method = method,
            PathTemplate = template,
            Parameters = rules,
            BodyRequired = bodyRequired,
            Media = media,
            Security = CompileSecurity(operation.Security ?? document.Security, display, context),
            Responses = CompileResponses(operation, display, context),
            Deprecated = operation.Deprecated,
        };
    }

    /// <summary>The responses of an operation (step 79.2), each status with its media types; JSON ones with their schema.</summary>
    private static List<ResponseRule> CompileResponses(OpenApiOperation operation, string display, Context context)
    {
        var rules = new List<ResponseRule>();
        foreach (var (status, response) in operation.Responses ?? [])
        {
            if (Unresolved(response) is { } reference)
            {
                context.Errors.Add(Unbundled(display, reference));
                continue;
            }

            var media = new List<MediaRule>();
            foreach (var (mediaType, content) in response?.Content ?? new Dictionary<string, IOpenApiMediaType>())
            {
                var (type, subType) = ApiContract.SplitMediaType(mediaType);
                var json = subType.Equals("json", StringComparison.OrdinalIgnoreCase) || subType.EndsWith("+json", StringComparison.OrdinalIgnoreCase);
                media.Add(new MediaRule(type, subType, json ? BodyKind.Json : BodyKind.Other, json && content?.Schema is { } schema ? context.Compile(schema, display) : null));
            }

            rules.Add(new ResponseRule(status, media));
        }

        return rules;
    }

    private static List<IReadOnlyList<CredentialRule>> CompileSecurity(IList<OpenApiSecurityRequirement>? requirements, string display, Context context)
    {
        if (requirements is not { Count: > 0 })
        {
            return [];
        }

        var alternatives = new List<IReadOnlyList<CredentialRule>>();
        foreach (var requirement in requirements)
        {
            if (requirement.Count == 0)
            {
                return []; // an empty requirement: anonymous access is one of the alternatives
            }

            var all = new List<CredentialRule>();
            foreach (var scheme in requirement.Keys)
            {
                if (Unresolved(scheme) is { } schemeReference)
                {
                    context.Errors.Add(Unbundled(display, schemeReference));
                    return [];
                }

                CredentialRule? rule = scheme.Type switch
                {
                    SecuritySchemeType.ApiKey when scheme.Name is { Length: > 0 } name => scheme.In switch
                    {
                        ParameterLocation.Query => new CredentialRule(ParameterIn.Query, name),
                        ParameterLocation.Cookie => new CredentialRule(ParameterIn.Cookie, name),
                        _ => new CredentialRule(ParameterIn.Header, name),
                    },
                    SecuritySchemeType.Http when scheme.Scheme is { Length: > 0 } http =>
                        new CredentialRule(ParameterIn.Header, "Authorization", char.ToUpperInvariant(http[0]) + http[1..].ToLowerInvariant()),
                    SecuritySchemeType.OAuth2 or SecuritySchemeType.OpenIdConnect => new CredentialRule(ParameterIn.Header, "Authorization", "Bearer"),
                    _ => null,
                };

                if (rule is null)
                {
                    context.Warnings.Add($"{display}: the security scheme {scheme.Type?.ToString() ?? "(unknown)"} cannot be checked; its credentials are not required.");
                    return [];
                }

                all.Add(rule);
            }

            alternatives.Add(all);
        }

        return alternatives;
    }

    /// <summary>The reference of an element that refers to something the document does not contain; null when it is resolved (or not a reference).</summary>
    private static string? Unresolved(object? element) => element switch
    {
        OpenApiPathItemReference r when r.Target is null => r.Reference?.ReferenceV3 ?? "(unknown)",
        OpenApiParameterReference r when r.Target is null => r.Reference?.ReferenceV3 ?? "(unknown)",
        OpenApiRequestBodyReference r when r.Target is null => r.Reference?.ReferenceV3 ?? "(unknown)",
        OpenApiSecuritySchemeReference r when r.Target is null => r.Reference?.ReferenceV3 ?? "(unknown)",
        OpenApiSchemaReference r when r.Target is null => r.Reference?.ReferenceV3 ?? "(unknown)",
        OpenApiResponseReference r when r.Target is null => r.Reference?.ReferenceV3 ?? "(unknown)",
        _ => null,
    };

    private static string Unbundled(string where, string reference) =>
        $"{where}: the reference {reference} cannot be resolved: the document must contain everything it refers to (bundle other files into it).";

    /// <summary>The path of a server URL ("https://api.example.com/v1" → "/v1"), with its variables' defaults.</summary>
    private static string? BasePathOf(OpenApiServer? server)
    {
        if (server?.Url is not { Length: > 0 } url)
        {
            return null;
        }

        foreach (var (name, variable) in server.Variables ?? new Dictionary<string, OpenApiServerVariable>())
        {
            url = url.Replace("{" + name + "}", variable?.Default ?? string.Empty, StringComparison.Ordinal);
        }

        return Uri.TryCreate(url, UriKind.Absolute, out var absolute) ? absolute.AbsolutePath : url.StartsWith('/') ? url.Split('?')[0] : null;
    }

    private static string NormalizeBasePath(string? path) =>
        string.IsNullOrWhiteSpace(path) || path == "/" ? string.Empty : "/" + path.Trim().Trim('/');

    private static JsonTypes ToTypes(JsonSchemaType? type)
    {
        if (type is not { } t)
        {
            return JsonTypes.None;
        }

        var types = JsonTypes.None;
        if (t.HasFlag(JsonSchemaType.Null)) { types |= JsonTypes.Null; }
        if (t.HasFlag(JsonSchemaType.Boolean)) { types |= JsonTypes.Boolean; }
        if (t.HasFlag(JsonSchemaType.Integer)) { types |= JsonTypes.Integer; }
        if (t.HasFlag(JsonSchemaType.Number)) { types |= JsonTypes.Number; }
        if (t.HasFlag(JsonSchemaType.String)) { types |= JsonTypes.String; }
        if (t.HasFlag(JsonSchemaType.Object)) { types |= JsonTypes.Object; }
        if (t.HasFlag(JsonSchemaType.Array)) { types |= JsonTypes.Array; }
        return types;
    }

    /// <summary>The warnings, each once, with how often it came up.</summary>
    private sealed class Warnings
    {
        private readonly Dictionary<string, int> _counts = new(StringComparer.Ordinal);

        public void Add(string warning) => _counts[warning] = _counts.GetValueOrDefault(warning) + 1;

        public List<string> ToList() => [.. _counts.Select(w => w.Value == 1 ? w.Key : string.Create(CultureInfo.InvariantCulture, $"{w.Key} ({w.Value} times)"))];
    }

    /// <summary>Compiles schemas once each (by the schema they refer to, so a schema that refers to itself ends).</summary>
    private sealed class Context(Warnings warnings, List<string> errors)
    {
        public List<string> Errors { get; } = errors;

        private readonly Dictionary<IOpenApiSchema, SchemaCheck> _done = new(ReferenceEqualityComparer.Instance);

        public Warnings Warnings { get; } = warnings;

        public int OpenObjects { get; private set; }

        public SchemaCheck Compile(IOpenApiSchema schema, string display)
        {
            var target = schema;
            if (schema is OpenApiSchemaReference reference)
            {
                if (reference.Target is not { } resolved)
                {
                    Errors.Add(Unbundled(display, reference.Reference?.ReferenceV3 ?? "(unknown)"));
                    return new SchemaCheck();
                }

                target = resolved;
            }

            if (_done.TryGetValue(target, out var existing))
            {
                return existing;
            }

            var check = new SchemaCheck();
            _done[target] = check;
            Fill(check, target, display);
            return check;
        }

        private void Fill(SchemaCheck check, IOpenApiSchema schema, string display)
        {
            check.Types = ToTypes(schema.Type);
            check.WriteOnly = schema.WriteOnly;
            if (schema.Enum is { Count: > 0 } values)
            {
                check.Enum = [.. values.Select(v => v is null ? JsonElement.Parse("null") : JsonSerializer.SerializeToElement(v))];
            }
            else if (schema.Const is { } constant)
            {
                check.Enum = [JsonSerializer.SerializeToElement(constant)];
            }

            if (schema.Format is { Length: > 0 } format)
            {
                if (Formats.Checked.Contains(format))
                {
                    check.Format = format;
                }
                else if (!Formats.Unchecked.Contains(format))
                {
                    Warnings.Add($"The format `{format}` is not checked (any value of the type is accepted).");
                }
            }

            if (schema.Pattern is { Length: > 0 } pattern)
            {
                try
                {
                    check.Pattern = new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, PatternTimeout);
                }
                catch (Exception ex) when (ex is NotSupportedException or ArgumentException)
                {
                    Warnings.Add($"The pattern `{(pattern.Length <= 80 ? pattern : pattern[..80] + "…")}` cannot run on the non-backtracking engine ({ex.GetType().Name}) and is not checked.");
                }
            }

            check.MinLength = schema.MinLength;
            check.MaxLength = schema.MaxLength;
            check.Minimum = Number(schema.Minimum);
            check.Maximum = Number(schema.Maximum);
            if (Number(schema.ExclusiveMinimum) is { } exclusiveMinimum)
            {
                (check.Minimum, check.ExclusiveMinimum) = (exclusiveMinimum, true);
            }
            else if (string.Equals(schema.ExclusiveMinimum, "true", StringComparison.OrdinalIgnoreCase))
            {
                check.ExclusiveMinimum = true;
            }

            if (Number(schema.ExclusiveMaximum) is { } exclusiveMaximum)
            {
                (check.Maximum, check.ExclusiveMaximum) = (exclusiveMaximum, true);
            }
            else if (string.Equals(schema.ExclusiveMaximum, "true", StringComparison.OrdinalIgnoreCase))
            {
                check.ExclusiveMaximum = true;
            }

            check.MultipleOf = schema.MultipleOf;

            if (schema.Properties is { Count: > 0 } properties)
            {
                check.Properties = properties.ToDictionary(p => p.Key, p => Compile(p.Value, display), StringComparer.Ordinal);
            }

            // Read-only properties are not required in a request (OpenAPI).
            if (schema.Required is { Count: > 0 } required)
            {
                check.Required = [.. required.Where(name => !(schema.Properties is { } all && all.TryGetValue(name, out var property) && property.ReadOnly))];
            }

            check.AdditionalAllowed = schema.AdditionalPropertiesAllowed;
            if (schema.AdditionalProperties is { } additional)
            {
                check.AdditionalSchema = Compile(additional, display);
            }
            else if (check.AdditionalAllowed && check.Properties is not null)
            {
                OpenObjects++;
            }

            check.MinProperties = schema.MinProperties;
            check.MaxProperties = schema.MaxProperties;
            if (schema.Items is { } items)
            {
                check.Items = Compile(items, display);
            }

            check.MinItems = schema.MinItems;
            check.MaxItems = schema.MaxItems;
            check.UniqueItems = schema.UniqueItems == true;
            check.AllOf = schema.AllOf is { Count: > 0 } allOf ? [.. allOf.Select(s => Compile(s, display))] : null;
            check.AnyOf = schema.AnyOf is { Count: > 0 } anyOf ? [.. anyOf.Select(s => Compile(s, display))] : null;
            check.OneOf = schema.OneOf is { Count: > 0 } oneOf ? [.. oneOf.Select(s => Compile(s, display))] : null;
            check.Not = schema.Not is { } not ? Compile(not, display) : null;

            if (schema.PatternProperties is { Count: > 0 })
            {
                Warnings.Add("patternProperties is not checked.");
            }

            if (schema.DependentRequired is { Count: > 0 })
            {
                Warnings.Add("dependentRequired is not checked.");
            }
        }

        private static decimal? Number(string? text) =>
            decimal.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) ? value : null;
    }
}
