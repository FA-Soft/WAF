using System.Text.RegularExpressions;

namespace FASoft.Waf.UnitTests.Web;

/// <summary>
/// No field of an admin form is named like a property of the form element (action, method, target, submit, …): in the
/// browser such a field hides the property, and Blazor's enhanced form post then goes to a wrong address (a field named
/// "action" made the Identity providers page post to /[object RadioNodeList]).
/// </summary>
public sealed partial class FormFieldNameTests
{
    private static readonly string[] Reserved = ["action", "method", "target", "submit", "reset", "elements", "enctype", "encoding"];

    [Fact]
    public void No_form_field_hides_a_property_of_its_form()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "WafGateway.sln")))
        {
            root = root.Parent;
        }

        var problems = Directory.EnumerateFiles(Path.Combine(root!.FullName, "src", "Waf.Web"), "*.razor", SearchOption.AllDirectories)
            .SelectMany(file => FieldName().Matches(File.ReadAllText(file))
                .Where(m => Reserved.Contains(m.Groups["name"].Value, StringComparer.OrdinalIgnoreCase))
                .Select(m => $"{Path.GetFileName(file)}: {m.Value}"))
            .ToList();

        Assert.True(problems.Count == 0, "Rename these fields:\n" + string.Join("\n", problems));
    }

    [GeneratedRegex("""<(?:input|button|select|textarea)\b[^>]*\bname="(?<name>[^"@]+)"[^>]*>""", RegexOptions.IgnoreCase)]
    private static partial Regex FieldName();
}
