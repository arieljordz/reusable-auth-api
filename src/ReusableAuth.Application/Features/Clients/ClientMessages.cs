namespace ReusableAuth.Application.Features.Clients;

public static class ClientMessages
{
    public const string NotFound = "Client application not found.";
    public const string DuplicateClientId = "A client application with this client id already exists.";

    public const string ManagedByConfiguration =
        "This client application is managed by configuration (OpenIddict:Clients) and is re-applied at every startup. " +
        "Change it there, or remove it from configuration to manage it here.";

    public const string PublicClientHasNoSecret = "Public client applications have no secret.";
    public const string Created = "Client application registered.";
    public const string Updated = "Client application updated.";
    public const string UpdatedAndRevoked = "Client application updated. Its access was reduced, so its tokens were revoked.";
    public const string Enabled = "Client application enabled.";
    public const string Disabled = "Client application disabled and its tokens revoked.";
    public const string StatusUnchanged = "The client application already has this status.";
    public const string SecretRotated = "Client secret replaced. Store it now: it cannot be shown again.";
    public const string Deleted = "Client application deleted with its tokens and permissions.";
}
