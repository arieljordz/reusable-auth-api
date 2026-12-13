using Microsoft.AspNetCore.Identity;
using ReusableAuth.Domain.Common;

namespace ReusableAuth.Infrastructure.Identity;

/// <summary>Identity role stored in AspNetRoles.</summary>
public class ApplicationRole : IdentityRole<Guid>, IAuditableEntity
{
    public ApplicationRole()
    {
    }

    public ApplicationRole(string roleName)
        : base(roleName)
    {
    }

    public string? Description { get; set; }

    /// <summary>Platform-defined role (SuperAdmin, Admin, Manager, User). System roles cannot be deleted or renamed.</summary>
    public bool IsSystemRole { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? UpdatedAtUtc { get; set; }
}
