using Microsoft.AspNetCore.Identity;
using ReusableAuth.Domain.Common;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Infrastructure.Identity;

/// <summary>
/// Identity user stored in AspNetUsers. Lives in Infrastructure because it derives from ASP.NET Core Identity;
/// Application code works with it through interfaces and DTOs.
/// </summary>
public class ApplicationUser : IdentityUser<Guid>, IAuditableEntity
{
    public string? FirstName { get; set; }

    public string? LastName { get; set; }

    public AccountStatus Status { get; set; } = AccountStatus.Active;

    public DateTimeOffset? LastLoginAtUtc { get; set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? UpdatedAtUtc { get; set; }
}
