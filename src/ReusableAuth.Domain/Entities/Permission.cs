using System.Text.RegularExpressions;
using ReusableAuth.Domain.Common;

namespace ReusableAuth.Domain.Entities;

/// <summary>
/// Something a user may do. A permission either belongs to ReusableAuth itself (<see cref="ClientId"/> is null; see
/// <see cref="Constants.PlatformPermissions"/>) or to one client application, which receives it in access tokens and
/// enforces it. Permissions reach users through roles (<see cref="RolePermission"/>) or directly (<see cref="UserPermission"/>).
/// </summary>
public sealed partial class Permission : Entity<Guid>, IAuditableEntity
{
    public const int NameMaxLength = 128;
    public const int DescriptionMaxLength = 256;
    public const int ClientIdMaxLength = 100;

    private Permission()
    {
    }

    /// <summary>Dot-separated segments, for example "Products.View" or "Orders.Refund.Approve".</summary>
    public string Name { get; private set; } = string.Empty;

    public string? Description { get; private set; }

    /// <summary>Client application the permission belongs to; null for ReusableAuth's own platform permissions.</summary>
    public string? ClientId { get; private set; }

    public bool IsPlatform => ClientId is null;

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? UpdatedAtUtc { get; set; }

    public static bool IsValidName(string? name) =>
        name is { Length: > 0 and <= NameMaxLength } && NamePattern().IsMatch(name);

    /// <summary>Creates a permission of a client application. Platform permissions are only created by migrations.</summary>
    public static Permission CreateForClient(string clientId, string name, string? description)
    {
        if (string.IsNullOrWhiteSpace(clientId) || clientId.Length > ClientIdMaxLength)
        {
            throw new ArgumentException("An application permission needs a valid client id.", nameof(clientId));
        }

        var permission = new Permission { Id = Guid.NewGuid(), ClientId = clientId };
        permission.Update(name, description);
        return permission;
    }

    public void Update(string name, string? description)
    {
        if (IsPlatform)
        {
            throw new InvalidOperationException("Platform permissions are defined by ReusableAuth and cannot be changed.");
        }

        if (!IsValidName(name))
        {
            throw new ArgumentException("The permission name is not valid.", nameof(name));
        }

        if (description is { Length: > DescriptionMaxLength })
        {
            throw new ArgumentException("The description is too long.", nameof(description));
        }

        Name = name;
        Description = string.IsNullOrWhiteSpace(description) ? null : description.Trim();
    }

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z][A-Za-z0-9_-]*)+$", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();
}

/// <summary>A permission granted to everyone in a role.</summary>
public sealed class RolePermission(Guid roleId, Guid permissionId)
{
    public Guid RoleId { get; private set; } = roleId;

    public Guid PermissionId { get; private set; } = permissionId;
}

/// <summary>A permission granted to one user directly, on top of their roles.</summary>
public sealed class UserPermission(Guid userId, Guid permissionId)
{
    public Guid UserId { get; private set; } = userId;

    public Guid PermissionId { get; private set; } = permissionId;
}
