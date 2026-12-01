using System.Buffers;
using System.Net;
using System.Text.RegularExpressions;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;

namespace FASoft.Waf.Engine;

/// <summary>A condition prepared for fast evaluation.</summary>
internal abstract class CompiledCondition(bool negate)
{
    public virtual bool Matches(IWafRequest request) => Test(request) != negate;

    protected abstract bool Test(IWafRequest request);

    public static CompiledCondition Compile(RuleCondition condition) => Compile(condition, null);

    /// <param name="lists">Where <see cref="ConditionField.IpList"/> conditions find their lists (step 70).</param>
    public static CompiledCondition Compile(RuleCondition condition, IIpListSource? lists)
    {
        if (condition.Field == ConditionField.IpList)
        {
            return new IpListCondition(condition, lists);
        }

        if (condition.Field == ConditionField.ClientIp)
        {
            return new IpCondition(condition);
        }

        if (condition.Field == ConditionField.VerifiedSearchEngine)
        {
            return new VerifiedSearchEngineCondition(condition);
        }

        if (condition.Field.IsLocation())
        {
            return new LocationCondition(condition);
        }

        Func<IWafRequest, string?> selector = condition.Field switch
        {
            ConditionField.Host => r => r.Host,
            ConditionField.Path => r => r.Path,
            ConditionField.QueryString => r => r.QueryString,
            ConditionField.Method => r => r.Method,
            ConditionField.UserAgent => r => r.GetHeader("User-Agent"),
            ConditionField.Header => HeaderSelector(condition.HeaderName!),
            _ => throw new ArgumentOutOfRangeException(nameof(condition), condition.Field, "Unknown field."),
        };

        return condition.Operator == ConditionOperator.Regex
            ? new RegexCondition(condition, selector)
            : new TextCondition(condition, selector);
    }

    private static Func<IWafRequest, string?> HeaderSelector(string name) => r => r.GetHeader(name);
}

/// <summary>Client IP in one of a set of networks.</summary>
internal sealed class IpCondition : CompiledCondition
{
    private readonly IPNetwork[] _networks;

    public IpCondition(RuleCondition condition)
        : base(condition.Negate)
    {
        _networks = [.. condition.Values.Select(v => StrictCidr.TryParse(v, out var network)
            ? network
            : throw new ArgumentException($"'{v}' is not a valid IP address or range.", nameof(condition)))];
    }

    protected override bool Test(IWafRequest request)
    {
        var ip = ClientIpResolver.Normalize(request.ClientIp);
        foreach (var network in _networks)
        {
            if (network.Contains(ip))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// Client IP on one of the named IP lists (step 70). The lists are looked up on every request, so a refreshed list
/// counts at once; a list that was not downloaded yet holds nothing.
/// </summary>
internal sealed class IpListCondition(RuleCondition condition, IIpListSource? lists) : CompiledCondition(condition.Negate)
{
    private readonly string[] _names = [.. condition.Values];

    /// <summary>The names of the lists.</summary>
    public IReadOnlyList<string> Names => _names;

    protected override bool Test(IWafRequest request) => ListOf(request) is not null;

    /// <summary>The first of the lists the client is on; null when none.</summary>
    public string? ListOf(IWafRequest request)
    {
        if (lists is null)
        {
            return null;
        }

        var ip = ClientIpResolver.Normalize(request.ClientIp);
        foreach (var name in _names)
        {
            if (lists.Find(name)?.Contains(ip) == true)
            {
                return name;
            }
        }

        return null;
    }
}

/// <summary>Equals / StartsWith / EndsWith / Contains on a text field. A missing value never matches.</summary>
internal sealed class TextCondition : CompiledCondition
{
    private readonly Func<IWafRequest, string?> _selector;
    private readonly ConditionOperator _operator;
    private readonly StringComparison _comparison;
    private readonly string[] _values;
    private readonly HashSet<string>? _exact;
    private readonly SearchValues<string>? _contains;

    public TextCondition(RuleCondition condition, Func<IWafRequest, string?> selector)
        : base(condition.Negate)
    {
        _selector = selector;
        _operator = condition.Operator;
        _comparison = condition.CaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        _values = [.. condition.Values];

        if (_operator == ConditionOperator.Equals)
        {
            _exact = new HashSet<string>(_values, condition.CaseSensitive ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase);
        }
        else if (_operator == ConditionOperator.Contains)
        {
            _contains = SearchValues.Create(_values, _comparison);
        }
    }

    protected override bool Test(IWafRequest request)
    {
        var value = _selector(request);
        if (value is null)
        {
            return false;
        }

        switch (_operator)
        {
            case ConditionOperator.Equals:
                return _exact!.Contains(value);

            case ConditionOperator.Contains:
                return value.AsSpan().ContainsAny(_contains!);

            case ConditionOperator.StartsWith:
                foreach (var candidate in _values)
                {
                    if (value.StartsWith(candidate, _comparison))
                    {
                        return true;
                    }
                }

                return false;

            case ConditionOperator.EndsWith:
                foreach (var candidate in _values)
                {
                    if (value.EndsWith(candidate, _comparison))
                    {
                        return true;
                    }
                }

                return false;

            default:
                throw new InvalidOperationException($"Operator {_operator} is not a text operator.");
        }
    }
}

/// <summary>
/// Regular expressions, combined into one alternation and run on the non-backtracking engine
/// (linear time in the input, so no ReDoS). A missing value never matches.
/// </summary>
internal sealed class RegexCondition : CompiledCondition
{
    private readonly Func<IWafRequest, string?> _selector;
    private readonly Regex _regex;

    public RegexCondition(RuleCondition condition, Func<IWafRequest, string?> selector)
        : base(condition.Negate)
    {
        _selector = selector;
        var options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
        if (!condition.CaseSensitive)
        {
            options |= RegexOptions.IgnoreCase;
        }

        var pattern = condition.Values.Count == 1
            ? condition.Values[0]
            : string.Join('|', condition.Values.Select(v => $"(?:{v})"));
        _regex = new Regex(pattern, options);
    }

    protected override bool Test(IWafRequest request) =>
        _selector(request) is { } value && _regex.IsMatch(value);
}

/// <summary>
/// A test on the client's location (country, region, network, proxy). Two cases decide on their own, whatever
/// <see cref="RuleCondition.Negate"/> says: a local network address never matches, and a location that is not known
/// (yet) matches only when <see cref="RuleCondition.MatchUnknownLocation"/> is set.
/// </summary>
internal sealed class LocationCondition : CompiledCondition
{
    private readonly ConditionField _field;
    private readonly bool _negate;
    private readonly bool _matchUnknown;
    private readonly CompiledCondition _test;

    public LocationCondition(RuleCondition condition)
        : base(condition.Negate)
    {
        _field = condition.Field;
        _negate = condition.Negate;
        _matchUnknown = condition.MatchUnknownLocation;
        var plain = new RuleCondition
        {
            Field = condition.Field,
            Operator = condition.Operator,
            // Codes, numbers and true/false compare case-insensitively; a region as the rule says.
            CaseSensitive = condition.Field == ConditionField.Region && condition.CaseSensitive,
        };
        foreach (var value in condition.Values)
        {
            plain.Values.Add(value.Trim());
        }

        Func<IWafRequest, string?> selector = r => ValueOf(r.Location);
        _test = condition.Operator == ConditionOperator.Regex ? new RegexCondition(plain, selector) : new TextCondition(plain, selector);
    }

    public override bool Matches(IWafRequest request)
    {
        var location = request.Location;
        if (location?.IsLocal == true)
        {
            return false;
        }

        return ValueOf(location) is null ? _matchUnknown : _test.Matches(request) != _negate;
    }

    protected override bool Test(IWafRequest request) => _test.Matches(request);

    /// <summary>The tested value; null when it is not known.</summary>
    private string? ValueOf(ClientLocation? location) => location is null ? null : _field switch
    {
        ConditionField.Country => location.CountryCode,
        ConditionField.Region => location.Region,
        ConditionField.Asn => location.Asn?.ToString(System.Globalization.CultureInfo.InvariantCulture),
        // Only the location service knows proxies; a country from the offline file says nothing about them.
        ConditionField.IsProxy => location.LookedUpAt is null ? null : location.IsProxy ? "true" : "false",
        _ => null,
    };
}

/// <summary>
/// Whether the client is a verified search engine crawler (step 71). A client that is not verified (yet) counts as
/// "false": a crawler is only trusted after its reverse and forward DNS lookups agree.
/// </summary>
internal sealed class VerifiedSearchEngineCondition(RuleCondition condition) : CompiledCondition(condition.Negate)
{
    private readonly bool[] _wanted =
        [.. condition.Values.Select(v => v.Trim().Equals("true", StringComparison.OrdinalIgnoreCase)).Distinct()];

    protected override bool Test(IWafRequest request) => Array.IndexOf(_wanted, request.IsVerifiedSearchEngine == true) >= 0;
}
