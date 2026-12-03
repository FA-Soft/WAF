using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace FASoft.Waf.Engine.GraphQl;

/// <summary>
/// Removes the "Did you mean …?" suggestions from the error messages of a GraphQL response (step 81.2). A GraphQL server
/// answers a query for a field it does not have with the names of similar fields, so even with introspection off an
/// attacker can learn the schema by guessing ("pasword" → "password"). Only <c>errors[].message</c> changes.
/// </summary>
public static partial class FieldSuggestions
{
    /// <summary>
    /// The response without suggestions; null when it has none (or is not a GraphQL JSON response), so it is sent unchanged.
    /// </summary>
    public static byte[]? Remove(ReadOnlySpan<byte> json)
    {
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 64 });
        }
        catch (JsonException)
        {
            return null;
        }

        var changed = false;
        if (root is JsonArray batch)
        {
            foreach (var item in batch)
            {
                changed |= RemoveFrom(item as JsonObject);
            }
        }
        else
        {
            changed = RemoveFrom(root as JsonObject);
        }

        return changed ? JsonSerializer.SerializeToUtf8Bytes(root) : null;
    }

    /// <summary>The message without its suggestion: "Cannot query field 'pasword' on type 'User'." for "…. Did you mean 'password'?".</summary>
    public static string Strip(string message) => Suggestion().Replace(message, string.Empty);

    private static bool RemoveFrom(JsonObject? response)
    {
        if (response?["errors"] is not JsonArray errors)
        {
            return false;
        }

        var changed = false;
        foreach (var error in errors.OfType<JsonObject>())
        {
            if (error["message"] is JsonValue value && value.TryGetValue<string>(out var message) && Strip(message) is var stripped && stripped != message)
            {
                error["message"] = stripped;
                changed = true;
            }
        }

        return changed;
    }

    /// <summary>"Did you mean …?" with the white space before it: graphql-js, Apollo, Hot Chocolate and graphql-dotnet phrase it this way.</summary>
    [GeneratedRegex(@"\s*Did you mean\b[^?]{0,1000}\?", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Suggestion();
}
