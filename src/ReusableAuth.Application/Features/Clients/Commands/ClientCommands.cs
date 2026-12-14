using Mapster;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Clients.DTOs;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Clients.Commands;

/// <summary>Registers a client application. Confidential clients get a generated secret, returned once.</summary>
public sealed record CreateClientCommand(
    string ClientId,
    ClientType ClientType,
    string? DisplayName,
    ClientConsentType ConsentType,
    IReadOnlyList<ClientGrantType>? GrantTypes,
    IReadOnlyList<string>? RedirectUris,
    IReadOnlyList<string>? PostLogoutRedirectUris,
    IReadOnlyList<string>? Scopes) : ICommand<RegisteredClientDto>, IClientSettingsRequest;

/// <summary>Replaces a client's settings; the client id and client type cannot change.</summary>
public sealed record UpdateClientCommand(
    string ClientId,
    string? DisplayName,
    ClientConsentType ConsentType,
    IReadOnlyList<ClientGrantType>? GrantTypes,
    IReadOnlyList<string>? RedirectUris,
    IReadOnlyList<string>? PostLogoutRedirectUris,
    IReadOnlyList<string>? Scopes) : ICommand<ClientCommandResult>, IClientSettingsRequest;

public sealed record SetClientStatusCommand(string ClientId, ClientStatus Status) : ICommand<ClientCommandResult>;

public sealed record RotateClientSecretCommand(string ClientId) : ICommand<ClientSecretDto>;

public sealed record DeleteClientCommand(string ClientId) : ICommand;

/// <summary>The client after a change, and what happened (for the response message).</summary>
public sealed record ClientCommandResult(ClientDto Client, string Message);

/// <summary>The settings part of create and update requests, validated the same way.</summary>
public interface IClientSettingsRequest
{
    string ClientId { get; }

    string? DisplayName { get; }

    ClientConsentType ConsentType { get; }

    IReadOnlyList<ClientGrantType>? GrantTypes { get; }

    IReadOnlyList<string>? RedirectUris { get; }

    IReadOnlyList<string>? PostLogoutRedirectUris { get; }

    IReadOnlyList<string>? Scopes { get; }
}

internal static class ClientAudit
{
    public static AuditEntry Entry(string eventType, string clientId, params (string Key, string? Value)[] details) =>
        new(eventType)
        {
            ClientId = clientId,
            TargetType = AuditTargets.Client,
            TargetId = clientId,
            Details = details.Length == 0 ? null : details.ToDictionary(d => d.Key, d => d.Value),
        };
}

internal static class ClientCommandExtensions
{
    /// <summary>Trimmed, de-duplicated settings. Redirect URIs keep their case: they are compared exactly.</summary>
    public static ClientSettings ToSettings(this IClientSettingsRequest request) => new(
        string.IsNullOrWhiteSpace(request.DisplayName) ? null : request.DisplayName.Trim(),
        request.ConsentType,
        [.. (request.GrantTypes ?? []).Distinct()],
        [.. (request.RedirectUris ?? []).Select(uri => uri.Trim()).Distinct(StringComparer.Ordinal)],
        [.. (request.PostLogoutRedirectUris ?? []).Select(uri => uri.Trim()).Distinct(StringComparer.Ordinal)],
        [.. (request.Scopes ?? []).Select(scope => scope.Trim()).Distinct(StringComparer.Ordinal)]);

    /// <summary>The client, if the API may change it: 404 when it does not exist, 409 when configuration owns it.</summary>
    public static async Task<ClientInfo> FindManageableAsync(this IClientService clients, string clientId, CancellationToken cancellationToken)
    {
        var client = await clients.FindAsync(clientId, cancellationToken) ?? throw new NotFoundException(ClientMessages.NotFound);
        return client.ManagedBy == ClientManagedBy.Configuration
            ? throw new ConflictException(ClientMessages.ManagedByConfiguration)
            : client;
    }

    public static void ThrowIfInvalid(this IClientService clients, string clientId, ClientType clientType, ClientSettings settings)
    {
        var errors = clients.Validate(clientId, clientType, settings);
        if (errors.Count > 0)
        {
            throw new ValidationException(errors);
        }
    }
}

internal sealed class CreateClientCommandHandler(
    IAuditLog auditLog,
    IClientService clients,
    IRequestContext requestContext,
    TypeAdapterConfig mapping,
    ILogger<CreateClientCommandHandler> logger) : ICommandHandler<CreateClientCommand, RegisteredClientDto>
{
    public async Task<RegisteredClientDto> Handle(CreateClientCommand request, CancellationToken cancellationToken)
    {
        var settings = request.ToSettings();
        clients.ThrowIfInvalid(request.ClientId, request.ClientType, settings);

        var secret = await clients.CreateAsync(request.ClientId, request.ClientType, settings, cancellationToken)
            ?? throw new ConflictException(ClientMessages.DuplicateClientId);

        var client = await clients.FindAsync(request.ClientId, cancellationToken)
            ?? throw new InvalidOperationException("The client was created but cannot be read back.");

        logger.LogInformation("User {ActorId} registered {ClientType} client {ClientId}.",
            requestContext.UserId, client.ClientType, client.ClientId);
        await auditLog.RecordAsync(
            ClientAudit.Entry(AuditEvents.ClientCreated, client.ClientId, ("clientType", client.ClientType.ToString())), cancellationToken);
        return new RegisteredClientDto(client.Adapt<ClientDto>(mapping), secret.Length == 0 ? null : secret);
    }
}

internal sealed class UpdateClientCommandHandler(
    IAuditLog auditLog,
    IClientService clients,
    IRequestContext requestContext,
    TypeAdapterConfig mapping,
    ILogger<UpdateClientCommandHandler> logger) : ICommandHandler<UpdateClientCommand, ClientCommandResult>
{
    public async Task<ClientCommandResult> Handle(UpdateClientCommand request, CancellationToken cancellationToken)
    {
        var existing = await clients.FindManageableAsync(request.ClientId, cancellationToken);
        var settings = request.ToSettings();
        clients.ThrowIfInvalid(existing.ClientId, existing.ClientType, settings);

        var revoked = await clients.UpdateAsync(existing.ClientId, settings, cancellationToken);

        logger.LogInformation("User {ActorId} updated client {ClientId} (tokens revoked: {TokensRevoked}).",
            requestContext.UserId, existing.ClientId, revoked);
        await auditLog.RecordAsync(
            ClientAudit.Entry(AuditEvents.ClientUpdated, existing.ClientId, ("tokensRevoked", revoked ? "true" : "false")), cancellationToken);
        var client = (await clients.FindAsync(existing.ClientId, cancellationToken))!;
        return new ClientCommandResult(
            client.Adapt<ClientDto>(mapping), revoked ? ClientMessages.UpdatedAndRevoked : ClientMessages.Updated);
    }
}

internal sealed class SetClientStatusCommandHandler(
    IAuditLog auditLog,
    IClientService clients,
    IRequestContext requestContext,
    TypeAdapterConfig mapping,
    ILogger<SetClientStatusCommandHandler> logger) : ICommandHandler<SetClientStatusCommand, ClientCommandResult>
{
    public async Task<ClientCommandResult> Handle(SetClientStatusCommand request, CancellationToken cancellationToken)
    {
        var client = await clients.FindManageableAsync(request.ClientId, cancellationToken);
        if (client.Status == request.Status)
        {
            return new ClientCommandResult(client.Adapt<ClientDto>(mapping), ClientMessages.StatusUnchanged);
        }

        await clients.SetStatusAsync(client.ClientId, request.Status, cancellationToken);

        logger.LogInformation("User {ActorId} set client {ClientId} to {Status}.", requestContext.UserId, client.ClientId, request.Status);
        await auditLog.RecordAsync(
            ClientAudit.Entry(AuditEvents.ClientStatusChanged, client.ClientId, ("status", request.Status.ToString())), cancellationToken);
        client = (await clients.FindAsync(client.ClientId, cancellationToken))!;
        return new ClientCommandResult(
            client.Adapt<ClientDto>(mapping),
            request.Status == ClientStatus.Disabled ? ClientMessages.Disabled : ClientMessages.Enabled);
    }
}

internal sealed class RotateClientSecretCommandHandler(
    IAuditLog auditLog,
    IClientService clients,
    IRequestContext requestContext,
    ILogger<RotateClientSecretCommandHandler> logger) : ICommandHandler<RotateClientSecretCommand, ClientSecretDto>
{
    public async Task<ClientSecretDto> Handle(RotateClientSecretCommand request, CancellationToken cancellationToken)
    {
        var client = await clients.FindManageableAsync(request.ClientId, cancellationToken);
        if (client.ClientType != ClientType.Confidential)
        {
            throw new ConflictException(ClientMessages.PublicClientHasNoSecret);
        }

        var secret = await clients.RotateSecretAsync(client.ClientId, cancellationToken);

        logger.LogInformation("User {ActorId} rotated the secret of client {ClientId}.", requestContext.UserId, client.ClientId);
        await auditLog.RecordAsync(ClientAudit.Entry(AuditEvents.ClientSecretRotated, client.ClientId), cancellationToken);
        return new ClientSecretDto(client.ClientId, secret);
    }
}

internal sealed class DeleteClientCommandHandler(
    IAuditLog auditLog,
    IClientService clients,
    IRequestContext requestContext,
    ILogger<DeleteClientCommandHandler> logger) : ICommandHandler<DeleteClientCommand>
{
    public async Task<Unit> Handle(DeleteClientCommand request, CancellationToken cancellationToken)
    {
        var client = await clients.FindManageableAsync(request.ClientId, cancellationToken);
        await clients.DeleteAsync(client.ClientId, cancellationToken);

        logger.LogInformation("User {ActorId} deleted client {ClientId}.", requestContext.UserId, client.ClientId);
        await auditLog.RecordAsync(ClientAudit.Entry(AuditEvents.ClientDeleted, client.ClientId), cancellationToken);
        return Unit.Value;
    }
}
