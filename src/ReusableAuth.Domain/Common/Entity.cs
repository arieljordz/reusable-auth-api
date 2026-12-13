namespace ReusableAuth.Domain.Common;

/// <summary>
/// Base type for domain entities that are identified by a key.
/// Identity users and roles derive from ASP.NET Core Identity types instead.
/// </summary>
public abstract class Entity<TId>
    where TId : notnull
{
    public TId Id { get; protected set; } = default!;
}
