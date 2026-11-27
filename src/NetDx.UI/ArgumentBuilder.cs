namespace NetDx.UI;

/// <summary>The current values of the workbench form fields for one tool.</summary>
public sealed record WorkbenchFieldValues(
    IReadOnlyDictionary<string, string> Values,
    IReadOnlyDictionary<string, bool> Toggles)
{
    public static readonly WorkbenchFieldValues Empty = new(
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
        new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase));
}

/// <summary>
/// Builds the tbndx argument vector for a tool form. Pure and shell-free so release
/// fixtures can compare vectors without running active operations; the authorization
/// acknowledgement is forwarded only for tools that require it.
/// </summary>
public static class ArgumentBuilder
{
    public static IReadOnlyList<string> Build(
        ToolDefinition tool,
        WorkbenchFieldValues fields,
        bool includeJson,
        bool acknowledged)
    {
        var arguments = new List<string> { tool.Command };
        if (tool.Command == "route") arguments.Add("get");
        foreach (var parameter in tool.Parameters)
        {
            if (parameter.Kind == FieldKind.Toggle)
            {
                if (fields.Toggles.TryGetValue(parameter.Name, out var enabled) && enabled)
                    arguments.Add("--" + parameter.Name);
                continue;
            }
            if (!fields.Values.TryGetValue(parameter.Name, out var raw) || string.IsNullOrWhiteSpace(raw)) continue;
            var value = raw.Trim();
            if (value.Length == 0) continue;
            if (parameter.Positional) arguments.Add(value);
            else
            {
                arguments.Add("--" + parameter.Name);
                arguments.Add(value);
            }
        }
        if (tool.RequiresAuthorization && acknowledged) arguments.Add("--ack-authorized");
        if (includeJson) arguments.Add("--json");
        return arguments;
    }
}
