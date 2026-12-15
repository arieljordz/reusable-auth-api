using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Clients;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Persistence.Context;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// Client management on top of OpenIddict's application manager, which hashes secrets and keeps its cache current.
/// Lists are read from the applications table directly; every change goes through the manager.
/// </summary>
internal sealed class ClientService(
    IOpenIddictApplicationManager applications,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    ApplicationDbContext db,
    ClientDirectory directory,
    IOptions<OidcClientRegistrationOptions> registrations,
    TimeProvider timeProvider) : IClientService
{
    private const int SecretBytes = 32;

    public IReadOnlyList<ApiError> Validate(string clientId, ClientType clientType, ClientSettings settings)
    {
        // The API generates confidential secrets itself, so the secret rule is satisfied by construction here.
        var placeholderSecret = clientType == ClientType.Confidential ? new string('x', OidcClientRules.MinimumSecretLength) : null;
        return
        [
            .. OidcClientRules.Check(
                    clientId, ToDefinition(clientType, settings, placeholderSecret), registrations.Value.ApiScopes.Keys.ToHashSet())
                .Select(violation => new ApiError(violation.Field, violation.Message)),
        ];
    }

    public async Task<PagedResult<ClientInfo>> ListAsync(string? search, PageRequest page, CancellationToken cancellationToken)
    {
        var query = db.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>().AsNoTracking();
        if (!string.IsNullOrEmpty(search))
        {
            query = query.Where(application => application.ClientId!.StartsWith(search) || application.DisplayName!.StartsWith(search));
        }

        var total = await query.CountAsync(cancellationToken);
        var entities = await query.OrderBy(application => application.ClientId)
            .Skip(page.Skip).Take(page.PageSize)
            .ToListAsync(cancellationToken);

        var items = new List<ClientInfo>(entities.Count);
        foreach (var entity in entities)
        {
            items.Add(await DescribeAsync(entity, cancellationToken));
        }

        return new PagedResult<ClientInfo>(items, page.Page, page.PageSize, total);
    }

    public async Task<ClientInfo?> FindAsync(string clientId, CancellationToken cancellationToken) =>
        await applications.FindByClientIdAsync(clientId, cancellationToken) is { } application
            ? await DescribeAsync(application, cancellationToken)
            : null;

    public async Task<string?> CreateAsync(
        string clientId, ClientType clientType, ClientSettings settings, CancellationToken cancellationToken)
    {
        if (await applications.FindByClientIdAsync(clientId, cancellationToken) is not null)
        {
            return null;
        }

        var secret = clientType == ClientType.Confidential ? GenerateSecret() : string.Empty;
        var descriptor = OidcClientRules.ToDescriptor(clientId, ToDefinition(clientType, settings, secret));
        ClientProperties.SetManagedBy(descriptor, ClientManagedBy.Api);
        ClientProperties.SetStatus(descriptor, ClientStatus.Active);
        ClientProperties.SetTimestamp(descriptor, ClientProperties.CreatedAt, timeProvider.GetUtcNow());

        try
        {
            await applications.CreateAsync(descriptor, cancellationToken);
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqlException { Number: 2601 or 2627 })
        {
            return null; // Registered concurrently under the same client id.
        }

        directory.InvalidateOrigins();
        return secret;
    }

    public async Task<bool> UpdateAsync(string clientId, ClientSettings settings, CancellationToken cancellationToken)
    {
        var (application, current) = await LoadAsync(clientId, cancellationToken);
        var clientType = current.ClientType == ClientTypes.Public ? ClientType.Public : ClientType.Confidential;

        var updated = OidcClientRules.ToDescriptor(clientId, ToDefinition(clientType, settings, secret: null));
        updated.ClientSecret = current.ClientSecret; // The stored hash: unchanged, so the manager does not re-hash it.
        foreach (var (key, value) in current.Properties)
        {
            updated.Properties[key] = value;
        }

        ClientProperties.SetTimestamp(updated, ClientProperties.UpdatedAt, timeProvider.GetUtcNow());

        // Anything the client could do before and cannot now: tokens already issued under it must not outlive it.
        var accessReduced = current.Permissions.Except(updated.Permissions).Any();

        await applications.UpdateAsync(application, updated, cancellationToken);
        if (accessReduced)
        {
            await RevokeAllAsync(application, cancellationToken);
        }

        directory.InvalidateOrigins();
        return accessReduced;
    }

    public async Task SetStatusAsync(string clientId, ClientStatus status, CancellationToken cancellationToken)
    {
        var (application, descriptor) = await LoadAsync(clientId, cancellationToken);
        ClientProperties.SetStatus(descriptor, status);
        ClientProperties.SetTimestamp(descriptor, ClientProperties.UpdatedAt, timeProvider.GetUtcNow());

        await applications.UpdateAsync(application, descriptor, cancellationToken);
        if (status == ClientStatus.Disabled)
        {
            await RevokeAllAsync(application, cancellationToken);
        }

        directory.InvalidateOrigins();
    }

    public async Task<string> RotateSecretAsync(string clientId, CancellationToken cancellationToken)
    {
        var (application, descriptor) = await LoadAsync(clientId, cancellationToken);
        var secret = GenerateSecret();

        // A plain secret that differs from the stored hash: the manager hashes it before saving.
        descriptor.ClientSecret = secret;
        ClientProperties.SetTimestamp(descriptor, ClientProperties.UpdatedAt, timeProvider.GetUtcNow());
        await applications.UpdateAsync(application, descriptor, cancellationToken);

        return secret;
    }

    public async Task DeleteAsync(string clientId, CancellationToken cancellationToken)
    {
        var strategy = db.Database.CreateExecutionStrategy();
        await strategy.ExecuteAsync(async () =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);

            var application = await applications.FindByClientIdAsync(clientId, cancellationToken)
                ?? throw new NotFoundException(ClientMessages.NotFound);

            // Role and user grants of these permissions cascade in the database.
            await db.Permissions.Where(permission => permission.ClientId == clientId).ExecuteDeleteAsync(cancellationToken);

            // OpenIddict removes the client's authorizations and tokens with it, inside this transaction.
            await applications.DeleteAsync(application, cancellationToken);

            await transaction.CommitAsync(cancellationToken);
        });

        directory.InvalidateOrigins();
    }

    private async Task<(object Application, OpenIddictApplicationDescriptor Descriptor)> LoadAsync(
        string clientId, CancellationToken cancellationToken)
    {
        var application = await applications.FindByClientIdAsync(clientId, cancellationToken)
            ?? throw new NotFoundException(ClientMessages.NotFound);
        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        return (application, descriptor);
    }

    private async Task<ClientInfo> DescribeAsync(object application, CancellationToken cancellationToken)
    {
        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        return ClientProperties.ToClientInfo(descriptor);
    }

    private async Task RevokeAllAsync(object application, CancellationToken cancellationToken)
    {
        var id = await applications.GetIdAsync(application, cancellationToken)
            ?? throw new InvalidOperationException("The client application has no identifier.");
        await tokens.RevokeByApplicationIdAsync(id, cancellationToken);
        await authorizations.RevokeByApplicationIdAsync(id, cancellationToken);
    }

    private static OidcClientDefinition ToDefinition(ClientType clientType, ClientSettings settings, string? secret) => new()
    {
        DisplayName = settings.DisplayName,
        ClientType = clientType,
        ClientSecret = secret,
        ConsentType = settings.ConsentType,
        GrantTypes = [.. settings.GrantTypes],
        RedirectUris = [.. settings.RedirectUris],
        PostLogoutRedirectUris = [.. settings.PostLogoutRedirectUris],
        Scopes = [.. settings.Scopes],
    };

    /// <summary>256 random bits, base64url: 43 characters, above the 32-character minimum for configured secrets.</summary>
    private static string GenerateSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(SecretBytes));
}
