using System.Globalization;
using GraphQLParser;
using GraphQLParser.AST;
using GraphQLParser.Exceptions;

namespace FASoft.Waf.Engine.GraphQl;

/// <summary>A field of a schema type: the type it returns (lists and non-null removed), its arguments and its cost, if the schema gives one.</summary>
public sealed record GraphQlSchemaField(string Type, IReadOnlySet<string> Arguments, int? Cost);

/// <summary>
/// The types of a GraphQL API (step 81.2), read from its schema (SDL) when the engine is built: which fields each type
/// has, with their arguments, and the root types of queries, mutations and subscriptions. Only what a request can name
/// is kept; descriptions, directives other than <c>@cost</c>, and input types' fields are not needed.
/// </summary>
public sealed class GraphQlSchema
{
    private static readonly string[] BuiltInScalars = ["String", "Int", "Float", "Boolean", "ID"];

    private readonly Dictionary<string, Dictionary<string, GraphQlSchemaField>> _fields = new(StringComparer.Ordinal);
    private readonly HashSet<string> _types = new(BuiltInScalars, StringComparer.Ordinal);

    private GraphQlSchema()
    {
    }

    /// <summary>The root type of an operation kind; null when the schema has none (e.g. no mutations).</summary>
    public string? RootType(OperationType operation) => operation switch
    {
        OperationType.Query => QueryType,
        OperationType.Mutation => MutationType,
        _ => SubscriptionType,
    };

    public string? QueryType { get; private set; }

    public string? MutationType { get; private set; }

    public string? SubscriptionType { get; private set; }

    /// <summary>The number of types (built-in scalars included), for the admin UI.</summary>
    public int TypeCount => _types.Count;

    /// <summary>True when the schema has a type of this name (any kind).</summary>
    public bool HasType(string name) => _types.Contains(name);

    /// <summary>True when the type has fields that can be selected (an object or interface type).</summary>
    public bool HasFields(string type) => _fields.ContainsKey(type);

    /// <summary>The field <paramref name="name"/> of <paramref name="type"/>; null when the type does not have it.</summary>
    public GraphQlSchemaField? Field(string type, string name) =>
        _fields.TryGetValue(type, out var fields) && fields.TryGetValue(name, out var field) ? field : null;

    /// <summary>Reads a schema; the error, in plain words, when it cannot be used.</summary>
    public static (GraphQlSchema? Schema, string? Error) Parse(string sdl)
    {
        if (string.IsNullOrWhiteSpace(sdl))
        {
            return (null, "The schema is empty.");
        }

        GraphQLDocument document;
        try
        {
            document = Parser.Parse(sdl, new ParserOptions { Ignore = IgnoreOptions.All, MaxDepth = 64 });
        }
        catch (GraphQLMaxDepthExceededException)
        {
            return (null, "The schema nests too deeply.");
        }
        catch (GraphQLParserException ex)
        {
            return (null, $"The schema is not GraphQL SDL: {ex.Message}");
        }

        var schema = new GraphQlSchema();
        var explicitRoots = false;
        foreach (var definition in document.Definitions)
        {
            switch (definition)
            {
                case GraphQLSchemaDefinition root:
                    explicitRoots = true;
                    schema.SetRoots(root.OperationTypes);
                    break;
                case GraphQLSchemaExtension root when root.OperationTypes is { } types:
                    explicitRoots = true;
                    schema.SetRoots(types);
                    break;
                case GraphQLObjectTypeDefinition type:
                    schema.AddFields(type.Name.StringValue, type.Fields);
                    break;
                case GraphQLObjectTypeExtension type:
                    schema.AddFields(type.Name.StringValue, type.Fields);
                    break;
                case GraphQLInterfaceTypeDefinition type:
                    schema.AddFields(type.Name.StringValue, type.Fields);
                    break;
                case GraphQLInterfaceTypeExtension type:
                    schema.AddFields(type.Name.StringValue, type.Fields);
                    break;
                case GraphQLTypeDefinition type:
                    schema._types.Add(type.Name.StringValue); // unions, enums, scalars and input types
                    break;
                case GraphQLTypeExtension type:
                    schema._types.Add(type.Name.StringValue);
                    break;
                case GraphQLExecutableDefinition:
                    return (null, "The schema contains a query or fragment: upload the type definitions (SDL) only.");
            }
        }

        if (!explicitRoots)
        {
            schema.QueryType = schema._fields.ContainsKey("Query") ? "Query" : null;
            schema.MutationType = schema._fields.ContainsKey("Mutation") ? "Mutation" : null;
            schema.SubscriptionType = schema._fields.ContainsKey("Subscription") ? "Subscription" : null;
        }

        if (schema.QueryType is null || !schema._fields.ContainsKey(schema.QueryType))
        {
            return (null, "The schema has no query type (type Query, or schema { query: … }).");
        }

        foreach (var root in new[] { schema.MutationType, schema.SubscriptionType }.OfType<string>())
        {
            if (!schema._fields.ContainsKey(root))
            {
                return (null, $"The schema names {root} as a root type, but does not define it.");
            }
        }

        return (schema, null);
    }

    private void SetRoots(List<GraphQLRootOperationTypeDefinition> roots)
    {
        foreach (var root in roots)
        {
            var name = root.Type!.Name.StringValue;
            switch (root.Operation)
            {
                case OperationType.Query:
                    QueryType = name;
                    break;
                case OperationType.Mutation:
                    MutationType = name;
                    break;
                default:
                    SubscriptionType = name;
                    break;
            }
        }
    }

    private void AddFields(string typeName, GraphQLFieldsDefinition? fields)
    {
        _types.Add(typeName);
        if (!_fields.TryGetValue(typeName, out var known))
        {
            known = new Dictionary<string, GraphQlSchemaField>(StringComparer.Ordinal);
            _fields[typeName] = known;
        }

        foreach (var field in fields?.Items ?? [])
        {
            var arguments = new HashSet<string>((field.Arguments?.Items ?? []).Select(a => a.Name.StringValue), StringComparer.Ordinal);
            known[field.Name.StringValue] = new GraphQlSchemaField(NamedType(field.Type), arguments, Cost(field.Directives));
        }
    }

    private static string NamedType(GraphQLType type)
    {
        while (true)
        {
            switch (type)
            {
                case GraphQLNamedType named:
                    return named.Name.StringValue;
                case GraphQLListType list:
                    type = list.Type;
                    break;
                case GraphQLNonNullType nonNull:
                    type = nonNull.Type;
                    break;
                default:
                    return string.Empty;
            }
        }
    }

    /// <summary>The weight of a <c>@cost(weight: 5)</c> (or <c>"5"</c>, as in the IBM cost specification) directive; null without one.</summary>
    private static int? Cost(GraphQLDirectives? directives)
    {
        foreach (var directive in directives?.Items ?? [])
        {
            if (directive.Name.StringValue != "cost")
            {
                continue;
            }

            foreach (var argument in directive.Arguments?.Items ?? [])
            {
                var text = argument.Value switch
                {
                    GraphQLIntValue number => new string(number.Value.Span),
                    GraphQLFloatValue number => new string(number.Value.Span),
                    GraphQLStringValue value => new string(value.Value.Span),
                    _ => null,
                };
                if (argument.Name.StringValue is "weight" or "complexity"
                    && double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var weight) && weight >= 0)
                {
                    return (int)Math.Min(Math.Ceiling(weight), 1_000_000);
                }
            }
        }

        return null;
    }
}
