namespace ReusableAuth.Domain.Constants;

/// <summary>Values of <see cref="Entities.AuditLog.TargetType"/>: what an audit event acted on besides the user.</summary>
public static class AuditTargets
{
    public const string Session = "Session";
    public const string Role = "Role";
    public const string Permission = "Permission";
    public const string Client = "Client";
    public const string Endpoint = "Endpoint";
}
