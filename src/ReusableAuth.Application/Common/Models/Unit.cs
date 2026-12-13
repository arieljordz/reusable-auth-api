namespace ReusableAuth.Application.Common.Models;

/// <summary>Result type for commands that return nothing.</summary>
public readonly record struct Unit
{
    public static readonly Unit Value = default;
}
