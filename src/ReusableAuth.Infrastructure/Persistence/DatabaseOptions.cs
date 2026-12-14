using System.ComponentModel.DataAnnotations;

namespace ReusableAuth.Infrastructure.Persistence;

/// <summary>
/// Database settings bound from the "Database" section. The connection string itself comes from
/// ConnectionStrings:DefaultConnection, supplied by user secrets, environment variables or a secret manager.
/// </summary>
public sealed class DatabaseOptions
{
    public const string SectionName = "Database";
    public const string ConnectionStringName = "DefaultConnection";

    [Required(AllowEmptyStrings = false, ErrorMessage = "ConnectionStrings:DefaultConnection is not configured.")]
    public string ConnectionString { get; set; } = string.Empty;

    [Range(1, 600)]
    public int CommandTimeoutSeconds { get; set; } = 30;

    [Range(0, 10)]
    public int MaxRetryCount { get; set; } = 5;

    /// <summary>Apply pending migrations at startup. Keep off in production; migrate as a deployment step instead.</summary>
    public bool ApplyMigrationsOnStartup { get; set; }

    /// <summary>
    /// Create or update the OpenID Connect scopes and the clients listed under "OpenIddict:Clients" at startup.
    /// Needs the schema to be migrated already.
    /// </summary>
    public bool SeedOnStartup { get; set; } = true;

    /// <summary>Logs parameter values. Development only: it can write personal data to the logs.</summary>
    public bool EnableSensitiveDataLogging { get; set; }
}
