namespace FASoft.Waf.Web.Components;

/// <summary>The actions of a list row shown as an icon (<see cref="ActionIcon"/>).</summary>
public enum ActionIconKind
{
    /// <summary>A pencil: open the editor.</summary>
    Edit,

    /// <summary>A bin: delete (a page that asks first, or at once when nothing depends on it).</summary>
    Delete,

    /// <summary>A bin: take it out of a list.</summary>
    Remove,
}
