using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace FASoft.Waf.Engine.Contracts;

/// <summary>The JSON types a schema allows (several at once in OpenAPI 3.1, or with <c>nullable</c> in 3.0).</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1720:Identifier contains type name", Justification = "JSON Schema's own type names.")]
[Flags]
public enum JsonTypes
{
    None = 0,
    Null = 1,
    Boolean = 2,
    Integer = 4,
    Number = 8,
    String = 16,
    Object = 32,
    Array = 64,
}

/// <summary>How strictly a value is checked.</summary>
public enum CheckMode
{
    /// <summary>A request: properties the schema does not describe are allowed unless additionalProperties says otherwise.</summary>
    Request,

    /// <summary>
    /// A response (step 79.2, log only): also a property the schema does not describe is reported, unless the schema
    /// allows extra properties with a schema of its own or describes no properties at all (a free-form object); and a
    /// write-only property (a password) must never be in it.
    /// </summary>
    Response,

    /// <summary>A part of an allOf, anyOf or oneOf in a response: the whole schema checks for undeclared properties.</summary>
    ResponsePart,
}

/// <summary>
/// One JSON schema of an API contract, compiled when the engine is built (step 79): the keywords that request schemas
/// use, checked without allocating more than the messages. Immutable once compiled; schemas that refer to themselves
/// (a tree of categories) are the same object.
/// </summary>
/// <remarks>
/// Messages name where the problem is (<c>$.items[2].price</c>) and what is wrong, but never repeat a string from the
/// request (it could be a password or a token); numbers only for parameters, never for a body.
/// </remarks>
public sealed class SchemaCheck
{
    /// <summary>The deepest nesting checked; deeper JSON is refused.</summary>
    public const int MaxDepth = 64;

    /// <summary>Arrays longer than this are not checked for unique items (the check is quadratic).</summary>
    private const int MaxUniqueCheck = 1000;

    public JsonTypes Types { get; set; }

    public IReadOnlyList<JsonElement>? Enum { get; set; }

    public string? Format { get; set; }

    public Regex? Pattern { get; set; }

    public int? MinLength { get; set; }

    public int? MaxLength { get; set; }

    public decimal? Minimum { get; set; }

    public decimal? Maximum { get; set; }

    public bool ExclusiveMinimum { get; set; }

    public bool ExclusiveMaximum { get; set; }

    public decimal? MultipleOf { get; set; }

    public Dictionary<string, SchemaCheck>? Properties { get; set; }

    public HashSet<string>? Required { get; set; }

    /// <summary>Properties that are not in <see cref="Properties"/>: allowed (true by JSON Schema's default) or not.</summary>
    public bool AdditionalAllowed { get; set; } = true;

    public SchemaCheck? AdditionalSchema { get; set; }

    public int? MinProperties { get; set; }

    public int? MaxProperties { get; set; }

    public SchemaCheck? Items { get; set; }

    public int? MinItems { get; set; }

    public int? MaxItems { get; set; }

    public bool UniqueItems { get; set; }

    public IReadOnlyList<SchemaCheck>? AllOf { get; set; }

    public IReadOnlyList<SchemaCheck>? AnyOf { get; set; }

    public IReadOnlyList<SchemaCheck>? OneOf { get; set; }

    public SchemaCheck? Not { get; set; }

    /// <summary>Only sent by the client, never in a response (a password).</summary>
    public bool WriteOnly { get; set; }

    private HashSet<string>? _declared;

    /// <summary>The properties this schema describes, with those of its allOf, anyOf and oneOf parts.</summary>
    public IReadOnlySet<string> DeclaredNames => _declared ??= Declared([]);

    private HashSet<string> Declared(HashSet<SchemaCheck> visiting)
    {
        var names = Properties is null ? new HashSet<string>(StringComparer.Ordinal) : new HashSet<string>(Properties.Keys, StringComparer.Ordinal);
        if (!visiting.Add(this))
        {
            return names;
        }

        foreach (var part in (AllOf ?? []).Concat(AnyOf ?? []).Concat(OneOf ?? []))
        {
            names.UnionWith(part.Declared(visiting));
        }

        return names;
    }

    /// <summary>The first problem of a JSON value; null when it matches.</summary>
    public string? Check(JsonElement value, string at, int depth = 0, CheckMode mode = CheckMode.Request)
    {
        if (depth > MaxDepth)
        {
            return $"{at}: nested more than {MaxDepth} levels deep";
        }

        var kind = KindOf(value);
        if (Types != JsonTypes.None && (Types & kind) == 0 && !(kind == JsonTypes.Integer && (Types & JsonTypes.Number) != 0))
        {
            return $"{at}: must be {Describe(Types)}, not {Describe(kind == JsonTypes.Integer ? JsonTypes.Number : kind)}";
        }

        if (Enum is { } allowed && !Matches(allowed, value))
        {
            return $"{at}: is not one of the allowed values";
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                if (CheckString(value.GetString()!, at) is { } stringProblem)
                {
                    return stringProblem;
                }

                break;
            case JsonValueKind.Number:
                if (CheckNumber(value.TryGetDecimal(out var number) ? number : (decimal?)null, at, showValue: false) is { } numberProblem)
                {
                    return numberProblem;
                }

                break;
            case JsonValueKind.Object:
                if (CheckObject(value, at, depth, mode) is { } objectProblem)
                {
                    return objectProblem;
                }

                break;
            case JsonValueKind.Array:
                if (CheckArray(value, at, depth, mode) is { } arrayProblem)
                {
                    return arrayProblem;
                }

                break;
        }

        return CheckCombinations(value, at, depth, mode == CheckMode.Request ? CheckMode.Request : CheckMode.ResponsePart);
    }

    /// <summary>
    /// The first problem of a parameter's text (a path, query, header or cookie value), read as the type the schema
    /// says; null when it matches.
    /// </summary>
    public string? CheckText(string text, string at)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (Types == JsonTypes.None || (Types & JsonTypes.String) != 0)
        {
            return EnumOfText(text, at) ?? CheckString(text, at);
        }

        if ((Types & (JsonTypes.Integer | JsonTypes.Number)) != 0)
        {
            var integerOnly = (Types & JsonTypes.Number) == 0;
            if (!decimal.TryParse(text, NumberStyles.AllowLeadingSign | (integerOnly ? NumberStyles.None : NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent),
                    CultureInfo.InvariantCulture, out var number))
            {
                return $"{at}: must be {(integerOnly ? "a whole number" : "a number")}";
            }

            return EnumOfText(text, at) ?? CheckNumber(number, at, showValue: true);
        }

        if ((Types & JsonTypes.Boolean) != 0)
        {
            return text is "true" or "false" ? EnumOfText(text, at) : $"{at}: must be true or false";
        }

        return null; // objects and arrays in a parameter are checked by their parts (see ApiContract)
    }

    private string? EnumOfText(string text, string at)
    {
        if (Enum is not { } allowed)
        {
            return null;
        }

        foreach (var option in allowed)
        {
            var match = option.ValueKind switch
            {
                JsonValueKind.String => option.GetString() == text,
                JsonValueKind.Number => decimal.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var n) && option.TryGetDecimal(out var o) && n == o,
                JsonValueKind.True => text == "true",
                JsonValueKind.False => text == "false",
                _ => false,
            };
            if (match)
            {
                return null;
            }
        }

        return $"{at}: is not one of the allowed values";
    }

    private string? CheckString(string text, string at)
    {
        if (MinLength is not null || MaxLength is not null)
        {
            var length = CountCharacters(text);
            if (length < MinLength)
            {
                return $"{at}: is shorter than the minimum length {MinLength}";
            }

            if (length > MaxLength)
            {
                return $"{at}: is longer than the maximum length {MaxLength}";
            }
        }

        if (Pattern is { } pattern && !pattern.IsMatch(text))
        {
            return $"{at}: does not match the pattern {pattern}";
        }

        return Format is { } format && !Formats.IsValid(format, text) ? $"{at}: is not a valid {format}" : null;
    }

    private string? CheckNumber(decimal? number, string at, bool showValue)
    {
        if (number is not { } n)
        {
            return Minimum is not null || Maximum is not null || MultipleOf is not null ? $"{at}: is too large a number" : null;
        }

        var shown = showValue ? n.ToString(CultureInfo.InvariantCulture) + " " : string.Empty;
        if (Minimum is { } min && (ExclusiveMinimum ? n <= min : n < min))
        {
            return $"{at}: {shown}is below the {(ExclusiveMinimum ? "exclusive " : string.Empty)}minimum {min.ToString(CultureInfo.InvariantCulture)}";
        }

        if (Maximum is { } max && (ExclusiveMaximum ? n >= max : n > max))
        {
            return $"{at}: {shown}is above the {(ExclusiveMaximum ? "exclusive " : string.Empty)}maximum {max.ToString(CultureInfo.InvariantCulture)}";
        }

        if (MultipleOf is { } step && step != 0 && n % step != 0)
        {
            return $"{at}: {shown}is not a multiple of {step.ToString(CultureInfo.InvariantCulture)}";
        }

        if (Format is "int32" && n is < int.MinValue or > int.MaxValue || Format is "int64" && n is < long.MinValue or > long.MaxValue)
        {
            return $"{at}: {shown}does not fit in {Format}";
        }

        return null;
    }

    private string? CheckObject(JsonElement value, string at, int depth, CheckMode mode)
    {
        var count = 0;
        var response = mode != CheckMode.Request;
        var childMode = response ? CheckMode.Response : CheckMode.Request;
        foreach (var property in value.EnumerateObject())
        {
            count++;
            if (Properties is not null && Properties.TryGetValue(property.Name, out var child))
            {
                if (response && child.WriteOnly)
                {
                    return $"{at}: property `{Truncate(property.Name)}` is write-only and must not be in a response";
                }

                if (child.Check(property.Value, string.Concat(at, ".", property.Name), depth + 1, childMode) is { } problem)
                {
                    return problem;
                }
            }
            else if (!AdditionalAllowed)
            {
                return $"{at}: property `{Truncate(property.Name)}` is {(response ? "not in the response schema" : "not allowed")}";
            }
            else if (AdditionalSchema is { } additional)
            {
                if (additional.Check(property.Value, string.Concat(at, ".", property.Name), depth + 1, childMode) is { } problem)
                {
                    return problem;
                }
            }
            else if (mode == CheckMode.Response && DeclaredNames.Count > 0 && !DeclaredNames.Contains(property.Name))
            {
                return $"{at}: property `{Truncate(property.Name)}` is not in the response schema";
            }
        }

        if (Required is not null)
        {
            foreach (var name in Required)
            {
                if (!value.TryGetProperty(name, out _))
                {
                    return $"{at}: property `{name}` is required";
                }
            }
        }

        if (count < MinProperties)
        {
            return $"{at}: has fewer than {MinProperties} properties";
        }

        return count > MaxProperties ? $"{at}: has more than {MaxProperties} properties" : null;
    }

    private string? CheckArray(JsonElement value, string at, int depth, CheckMode mode)
    {
        var length = value.GetArrayLength();
        if (length < MinItems)
        {
            return $"{at}: has fewer than {MinItems} items";
        }

        if (length > MaxItems)
        {
            return $"{at}: has more than {MaxItems} items";
        }

        if (Items is { } items)
        {
            var index = 0;
            foreach (var item in value.EnumerateArray())
            {
                if (items.Check(item, string.Create(CultureInfo.InvariantCulture, $"{at}[{index}]"), depth + 1, mode == CheckMode.Request ? CheckMode.Request : CheckMode.Response) is { } problem)
                {
                    return problem;
                }

                index++;
            }
        }

        if (UniqueItems && length is > 1 and <= MaxUniqueCheck)
        {
            for (var i = 0; i < length; i++)
            {
                for (var j = i + 1; j < length; j++)
                {
                    if (JsonElement.DeepEquals(value[i], value[j]))
                    {
                        return string.Create(CultureInfo.InvariantCulture, $"{at}: items {i} and {j} are the same, but must be unique");
                    }
                }
            }
        }

        return null;
    }

    private string? CheckCombinations(JsonElement value, string at, int depth, CheckMode mode)
    {
        if (AllOf is { } all)
        {
            foreach (var part in all)
            {
                if (part.Check(value, at, depth, mode) is { } problem)
                {
                    return problem;
                }
            }
        }

        if (AnyOf is { } any && !any.Any(part => part.Check(value, at, depth, mode) is null))
        {
            return $"{at}: matches none of the allowed forms (anyOf)";
        }

        if (OneOf is { } one)
        {
            var matching = one.Count(part => part.Check(value, at, depth, mode) is null);
            if (matching != 1)
            {
                return matching == 0 ? $"{at}: matches none of the allowed forms (oneOf)" : $"{at}: matches more than one of the forms, but must match exactly one (oneOf)";
            }
        }

        return Not is { } not && not.Check(value, at, depth, mode) is null ? $"{at}: matches a form that is not allowed (not)" : null;
    }

    private static bool Matches(IReadOnlyList<JsonElement> allowed, JsonElement value)
    {
        foreach (var option in allowed)
        {
            if (option.ValueKind == JsonValueKind.Number && value.ValueKind == JsonValueKind.Number
                ? option.TryGetDecimal(out var a) && value.TryGetDecimal(out var b) && a == b
                : JsonElement.DeepEquals(option, value))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The JSON type of a value; a number without a fraction is an integer.</summary>
    private static JsonTypes KindOf(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null => JsonTypes.Null,
        JsonValueKind.True or JsonValueKind.False => JsonTypes.Boolean,
        JsonValueKind.Number => value.TryGetDecimal(out var n) && n == decimal.Truncate(n) ? JsonTypes.Integer : JsonTypes.Number,
        JsonValueKind.String => JsonTypes.String,
        JsonValueKind.Object => JsonTypes.Object,
        JsonValueKind.Array => JsonTypes.Array,
        _ => JsonTypes.None,
    };

    /// <summary>"a string or null", "a whole number".</summary>
    public static string Describe(JsonTypes types)
    {
        var names = new List<string>();
        if ((types & JsonTypes.Object) != 0) { names.Add("an object"); }
        if ((types & JsonTypes.Array) != 0) { names.Add("an array"); }
        if ((types & JsonTypes.String) != 0) { names.Add("a string"); }
        if ((types & JsonTypes.Number) != 0) { names.Add("a number"); }
        else if ((types & JsonTypes.Integer) != 0) { names.Add("a whole number"); }
        if ((types & JsonTypes.Boolean) != 0) { names.Add("true or false"); }
        if ((types & JsonTypes.Null) != 0) { names.Add("null"); }
        return names.Count switch
        {
            0 => "nothing",
            1 => names[0],
            _ => string.Join(", ", names.Take(names.Count - 1)) + " or " + names[^1],
        };
    }

    /// <summary>Characters as JSON Schema counts them: Unicode code points, not UTF-16 units.</summary>
    private static int CountCharacters(string text)
    {
        var count = 0;
        foreach (var _ in text.EnumerateRunes())
        {
            count++;
        }

        return count;
    }

    private static string Truncate(string name) => name.Length <= 64 ? name : name[..64] + "…";
}

/// <summary>The formats the gateway checks; others are accepted as any string (and listed in the contract's warnings).</summary>
public static class Formats
{
    /// <summary>Formats that need no check (they say how a string is meant, not what it may contain).</summary>
    public static readonly IReadOnlySet<string> Unchecked = new HashSet<string>(StringComparer.Ordinal) { "password", "binary", "float", "double" };

    public static readonly IReadOnlySet<string> Checked = new HashSet<string>(StringComparer.Ordinal)
    {
        "date-time", "date", "time", "uuid", "email", "uri", "ipv4", "ipv6", "hostname", "byte", "int32", "int64",
    };

    private static readonly string[] DateTimeFormats =
        ["yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", "yyyy-MM-dd't'HH:mm:ssK", "yyyy-MM-dd't'HH:mm:ss.FFFFFFFK"];

    private static readonly string[] TimeFormats = ["HH:mm:ssK", "HH:mm:ss.FFFFFFFK", "HH:mm:ss", "HH:mm:ss.FFFFFFF"];

    /// <summary>Whether <paramref name="text"/> is valid for <paramref name="format"/>; true for formats that are not checked.</summary>
    public static bool IsValid(string format, string text) => format switch
    {
        "date-time" => DateTimeOffset.TryParseExact(text, DateTimeFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
        "date" => DateOnly.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
        "time" => DateTimeOffset.TryParseExact(text, TimeFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
        "uuid" => text.Length == 36 && Guid.TryParseExact(text, "D", out _),
        "email" => IsEmail(text),
        "uri" => Uri.TryCreate(text, UriKind.Absolute, out _),
        "ipv4" => IPAddress.TryParse(text, out var v4) && v4.AddressFamily == AddressFamily.InterNetwork && text.Count(c => c == '.') == 3,
        "ipv6" => IPAddress.TryParse(text, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6,
        "hostname" => text.Length is > 0 and <= 253 && Uri.CheckHostName(text) == UriHostNameType.Dns,
        "byte" => text.Length % 4 == 0 && Convert.TryFromBase64String(text, new byte[text.Length], out _),
        _ => true,
    };

    /// <summary>One <c>@</c>, something on both sides, a dot in the domain, no spaces or control characters.</summary>
    private static bool IsEmail(string text)
    {
        var at = text.IndexOf('@', StringComparison.Ordinal);
        return at > 0 && at == text.LastIndexOf('@') && at < text.Length - 3 && text.IndexOf('.', at) > at + 1 && !text.EndsWith('.')
            && !text.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) && text.Length <= 254;
    }
}
