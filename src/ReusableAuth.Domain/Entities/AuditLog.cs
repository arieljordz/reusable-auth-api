using ReusableAuth.Domain.Common;

namespace ReusableAuth.Domain.Entities;

/// <summary>
/// One security-relevant event. Append-only: entries are never changed, only removed by the retention job. Holds
/// identifiers and non-sensitive metadata only: never passwords, tokens, secrets or the email typed into a failed login.
/// </summary>
public sealed class AuditLog : Entity<Guid>
{
    public const int EventTypeMaxLength = 64;
    public const int ClientIdMaxLength = 100;
    public const int IpAddressMaxLength = 45;
    public const int UserAgentMaxLength = 256;
    public const int TargetTypeMaxLength = 32;
    public const int TargetIdMaxLength = 128;
    public const int DetailsMaxLength = 2000;

    private AuditLog()
    {
    }

    public DateTimeOffset OccurredAtUtc { get; private set; }

    /// <summary>One of <see cref="Constants.AuditEvents"/>.</summary>
    public string EventType { get; private set; } = null!;

    public bool Succeeded { get; private set; }

    /// <summary>The account the event is about (the user signing in, the user added to a role), when there is one.</summary>
    public Guid? UserId { get; private set; }

    /// <summary>The signed-in user who caused the event, when different from an anonymous caller.</summary>
    public Guid? ActorId { get; private set; }

    /// <summary>The client application involved, when there is one.</summary>
    public string? ClientId { get; private set; }

    public string? IpAddress { get; private set; }

    public string? UserAgent { get; private set; }

    /// <summary>What was acted on besides the user: "Role", "Permission", "Client", "Session".</summary>
    public string? TargetType { get; private set; }

    public string? TargetId { get; private set; }

    /// <summary>Small JSON object of non-sensitive metadata (a reason, a role name, a permission name).</summary>
    public string? Details { get; private set; }

    public static AuditLog Record(
        DateTimeOffset occurredAtUtc,
        string eventType,
        bool succeeded,
        Guid? userId = null,
        Guid? actorId = null,
        string? clientId = null,
        string? ipAddress = null,
        string? userAgent = null,
        string? targetType = null,
        string? targetId = null,
        string? details = null)
    {
        if (string.IsNullOrWhiteSpace(eventType) || eventType.Length > EventTypeMaxLength)
        {
            throw new ArgumentException($"An audit event type of 1-{EventTypeMaxLength} characters is required.", nameof(eventType));
        }

        return new AuditLog
        {
            // Time-ordered ids keep inserts at the end of the clustered index.
            Id = Guid.CreateVersion7(occurredAtUtc),
            OccurredAtUtc = occurredAtUtc,
            EventType = eventType,
            Succeeded = succeeded,
            UserId = userId,
            ActorId = actorId,
            ClientId = Truncate(clientId, ClientIdMaxLength),
            IpAddress = Truncate(ipAddress, IpAddressMaxLength),
            UserAgent = Truncate(userAgent, UserAgentMaxLength),
            TargetType = Truncate(targetType, TargetTypeMaxLength),
            TargetId = Truncate(targetId, TargetIdMaxLength),
            // Details are written whole or not at all: a cut-off JSON document would not parse.
            Details = details is { Length: <= DetailsMaxLength } ? details : null,
        };
    }

    private static string? Truncate(string? value, int maxLength) =>
        string.IsNullOrEmpty(value) ? null : value.Length <= maxLength ? value : value[..maxLength];
}
