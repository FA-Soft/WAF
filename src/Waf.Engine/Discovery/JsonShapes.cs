using System.Text.Json;
using System.Text.RegularExpressions;

namespace FASoft.Waf.Engine.Discovery;

/// <summary>A property of a learned JSON shape: how often it was there, its types, and whether it looks like personal data.</summary>
public sealed class PropertyData
{
    public long Count { get; set; }

    public ValueTypes Types { get; set; }

    /// <summary>What kind of sensitive data it holds (email, card, iban, password, token, national id, phone); null: none seen.</summary>
    public string? Sensitive { get; set; }
}

/// <summary>The shape of the JSON bodies of an endpoint (step 82): every property path with its types, merged over the samples.</summary>
public sealed class ShapeData
{
    public long Samples { get; set; }

    /// <summary>By path: <c>customer.email</c>, <c>lines[].quantity</c>; <c>[]</c> for the items of a top-level array.</summary>
    public Dictionary<string, PropertyData> Properties { get; set; } = new(StringComparer.Ordinal);
}

/// <summary>
/// Learns the shape of JSON bodies (step 82) without keeping a value: property names and JSON types, and a verdict on
/// whether a property holds sensitive data, from its name (email, iban, password, …) or its value (a card number that
/// passes the Luhn check, a valid IBAN, an e-mail address). Bounded: 64 KB, 300 properties, 12 levels.
/// </summary>
public static partial class JsonShapes
{
    public const int MaxBytes = 64 * 1024;
    public const int MaxProperties = 300;
    public const int MaxDepth = 12;

    /// <summary>Adds the shape of <paramref name="json"/> to <paramref name="shape"/>; false when it is not JSON (nothing is added).</summary>
    public static bool Learn(ShapeData shape, ReadOnlySpan<byte> json)
    {
        ArgumentNullException.ThrowIfNull(shape);
        if (json.Length == 0 || json.Length > MaxBytes)
        {
            return false;
        }

        var seen = new Dictionary<string, (ValueTypes Types, string? Sensitive)>(StringComparer.Ordinal);
        try
        {
            var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 64, CommentHandling = JsonCommentHandling.Skip });
            var path = new List<string>();
            string? property = null;
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.PropertyName:
                        property = reader.GetString();
                        continue;
                    case JsonTokenType.StartObject:
                    case JsonTokenType.StartArray:
                        var at = Here(path, property);
                        if (at is not null)
                        {
                            Note(seen, at, reader.TokenType == JsonTokenType.StartObject ? ValueTypes.Object : ValueTypes.Array, Name(property));
                        }

                        path.Add(reader.TokenType == JsonTokenType.StartArray ? (property ?? string.Empty) + "[]" : property ?? string.Empty);
                        property = null;
                        if (path.Count > MaxDepth)
                        {
                            reader.Skip();
                            path.RemoveAt(path.Count - 1);
                        }

                        continue;
                    case JsonTokenType.EndObject:
                    case JsonTokenType.EndArray:
                        path.RemoveAt(path.Count - 1);
                        continue;
                }

                var here = Here(path, property);
                if (here is not null)
                {
                    var (type, sensitive) = reader.TokenType switch
                    {
                        JsonTokenType.String => (ValueTypes.String, Name(property) ?? Value(reader.GetString()!)),
                        JsonTokenType.Number => (reader.TryGetInt64(out _) ? ValueTypes.Integer : ValueTypes.Number, Name(property)),
                        JsonTokenType.True or JsonTokenType.False => (ValueTypes.Boolean, Name(property)),
                        _ => (ValueTypes.Null, Name(property)),
                    };
                    Note(seen, here, type, sensitive);
                }

                property = null;
            }
        }
        catch (JsonException)
        {
            return false;
        }

        shape.Samples++;
        foreach (var (at, (types, sensitive)) in seen)
        {
            if (!shape.Properties.TryGetValue(at, out var data))
            {
                if (shape.Properties.Count >= MaxProperties)
                {
                    continue;
                }

                data = new PropertyData();
                shape.Properties[at] = data;
            }

            data.Count++;
            data.Types |= types;
            data.Sensitive ??= sensitive;
        }

        return true;
    }

    /// <summary>Adds <paramref name="other"/> to <paramref name="shape"/> (endpoints merged into one template).</summary>
    public static void Merge(ShapeData shape, ShapeData other)
    {
        ArgumentNullException.ThrowIfNull(shape);
        ArgumentNullException.ThrowIfNull(other);
        shape.Samples += other.Samples;
        foreach (var (at, data) in other.Properties)
        {
            if (shape.Properties.TryGetValue(at, out var mine))
            {
                mine.Count += data.Count;
                mine.Types |= data.Types;
                mine.Sensitive ??= data.Sensitive;
            }
            else if (shape.Properties.Count < MaxProperties)
            {
                shape.Properties[at] = new PropertyData { Count = data.Count, Types = data.Types, Sensitive = data.Sensitive };
            }
        }
    }

    /// <summary>What a property or parameter name says it holds; null for an ordinary name.</summary>
    public static string? Name(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return null;
        }

        var plain = new string([.. name.Where(char.IsAsciiLetterOrDigit).Select(char.ToLowerInvariant)]);
        return plain switch
        {
            _ when plain.Contains("email", StringComparison.Ordinal) || plain is "mail" => "email",
            _ when plain.Contains("iban", StringComparison.Ordinal) => "iban",
            _ when plain.Contains("cardnumber", StringComparison.Ordinal) || plain.Contains("creditcard", StringComparison.Ordinal)
                || plain is "pan" or "cvv" or "cvc" or "card" or "ccnumber" => "card",
            _ when plain.Contains("password", StringComparison.Ordinal) || plain.Contains("passwd", StringComparison.Ordinal) || plain is "pwd" or "secret" or "clientsecret" => "password",
            _ when plain.Contains("token", StringComparison.Ordinal) || plain.Contains("apikey", StringComparison.Ordinal) => "token",
            _ when plain.Contains("ssn", StringComparison.Ordinal) || plain.Contains("socialsecurity", StringComparison.Ordinal) || plain.Contains("nationalid", StringComparison.Ordinal)
                || plain.Contains("rijksregister", StringComparison.Ordinal) || plain.Contains("taxid", StringComparison.Ordinal) => "national id",
            _ when plain.Contains("phone", StringComparison.Ordinal) || plain.Contains("mobile", StringComparison.Ordinal) || plain is "tel" or "gsm" => "phone",
            _ => null,
        };
    }

    /// <summary>What a string value looks like (a card number, an IBAN, an e-mail address); null otherwise. Only the verdict is kept.</summary>
    public static string? Value(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length is < 6 or > 64)
        {
            return null;
        }

        if (Email().IsMatch(value))
        {
            return "email";
        }

        var compact = value.Replace(" ", string.Empty, StringComparison.Ordinal).Replace("-", string.Empty, StringComparison.Ordinal);
        if (compact.Length is >= 13 and <= 19 && compact.All(char.IsAsciiDigit) && compact.Distinct().Count() > 1 && Luhn(compact))
        {
            return "card";
        }

        return compact.Length is >= 15 and <= 34 && IsIban(compact) ? "iban" : null;
    }

    private static string? Here(List<string> path, string? property)
    {
        if (path.Count == 0)
        {
            return null; // the document itself
        }

        var parent = string.Join('.', path.Where(p => p.Length > 0));
        var top = path[^1];
        if (top.EndsWith("[]", StringComparison.Ordinal))
        {
            return parent.Length == 0 ? "[]" : parent; // an item of an array: the array's path
        }

        return property is null ? null : parent.Length == 0 ? property : $"{parent}.{property}";
    }

    private static void Note(Dictionary<string, (ValueTypes Types, string? Sensitive)> seen, string at, ValueTypes type, string? sensitive)
    {
        if (at.Length > 300 || seen.Count >= MaxProperties && !seen.ContainsKey(at))
        {
            return;
        }

        seen.TryGetValue(at, out var known);
        seen[at] = (known.Types | type, known.Sensitive ?? sensitive);
    }

    private static bool Luhn(string digits)
    {
        var sum = 0;
        for (var i = 0; i < digits.Length; i++)
        {
            var digit = digits[digits.Length - 1 - i] - '0';
            if (i % 2 == 1)
            {
                digit = digit * 2 > 9 ? digit * 2 - 9 : digit * 2;
            }

            sum += digit;
        }

        return sum % 10 == 0;
    }

    private static bool IsIban(string text)
    {
        var iban = text.ToUpperInvariant();
        if (!char.IsAsciiLetterUpper(iban[0]) || !char.IsAsciiLetterUpper(iban[1]) || !char.IsAsciiDigit(iban[2]) || !char.IsAsciiDigit(iban[3])
            || !iban.All(char.IsAsciiLetterOrDigit))
        {
            return false;
        }

        var remainder = 0;
        foreach (var c in iban[4..] + iban[..4])
        {
            var value = char.IsAsciiDigit(c) ? c - '0' : c - 'A' + 10;
            remainder = value < 10 ? (remainder * 10 + value) % 97 : (remainder * 100 + value) % 97;
        }

        return remainder == 1;
    }

    [GeneratedRegex(@"^[^@\s]{1,64}@[^@\s.]{1,63}(\.[^@\s.]{1,63})+$", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Email();
}
