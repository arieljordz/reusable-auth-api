using System.Text.Json;

namespace ReusableAuth.Application.Common.Models;

/// <summary>Formats property paths the way they appear in JSON request bodies.</summary>
public static class FieldName
{
    /// <summary>Converts "Address.PostalCode" to "address.postalCode". Returns null for an empty path.</summary>
    public static string? ToCamelCase(string? propertyPath)
    {
        if (string.IsNullOrWhiteSpace(propertyPath))
        {
            return null;
        }

        var segments = propertyPath.Split('.');
        for (var i = 0; i < segments.Length; i++)
        {
            segments[i] = JsonNamingPolicy.CamelCase.ConvertName(segments[i]);
        }

        return string.Join('.', segments);
    }
}
