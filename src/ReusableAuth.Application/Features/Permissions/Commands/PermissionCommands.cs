using Mapster;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Authorization;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Application.Features.Permissions.Commands;

/// <summary>Creates a permission of a registered client application. Platform permissions cannot be created.</summary>
public sealed record CreatePermissionCommand(string ClientId, string Name, string? Description) : ICommand<PermissionDto>;

/// <summary>Renames an application permission or changes its description.</summary>
public sealed record UpdatePermissionCommand(Guid PermissionId, string Name, string? Description) : ICommand<PermissionDto>;

/// <summary>Grants a permission to a role. Returns false when the role already had it.</summary>
public sealed record GrantRolePermissionCommand(Guid RoleId, Guid PermissionId) : ICommand<bool>;

public sealed record RevokeRolePermissionCommand(Guid RoleId, Guid PermissionId) : ICommand;

/// <summary>Grants a permission to one user directly. Returns false when the user already had it directly.</summary>
public sealed record GrantUserPermissionCommand(Guid UserId, Guid PermissionId) : ICommand<bool>;

public sealed record RevokeUserPermissionCommand(Guid UserId, Guid PermissionId) : ICommand;

internal sealed class CreatePermissionCommandHandler(
    IAuditLog auditLog,
    IPermissionRepository permissions,
    IClientDirectory clients,
    IRequestContext requestContext,
    TypeAdapterConfig mapping,
    ILogger<CreatePermissionCommandHandler> logger) : ICommandHandler<CreatePermissionCommand, PermissionDto>
{
    public async Task<PermissionDto> Handle(CreatePermissionCommand request, CancellationToken cancellationToken)
    {
        if (!await clients.ExistsAsync(request.ClientId, cancellationToken))
        {
            throw ValidationException.For("clientId", PermissionMessages.UnknownClient);
        }

        if (await permissions.NameExistsAsync(request.ClientId, request.Name, null, cancellationToken))
        {
            throw new ConflictException(PermissionMessages.DuplicatePermission);
        }

        var permission = Permission.CreateForClient(request.ClientId, request.Name, request.Description);
        permissions.Add(permission);
        await permissions.SaveChangesAsync(cancellationToken);

        logger.LogInformation("User {ActorId} created permission {Permission} ({PermissionId}) for client {ClientId}.",
            requestContext.UserId, permission.Name, permission.Id, permission.ClientId);
        await auditLog.RecordAsync(PermissionAudit.Entry(AuditEvents.PermissionCreated, permission), cancellationToken);
        return permission.Adapt<PermissionDto>(mapping);
    }
}

internal sealed class UpdatePermissionCommandHandler(
    IAuditLog auditLog,
    IPermissionRepository permissions,
    IRequestContext requestContext,
    TypeAdapterConfig mapping,
    ILogger<UpdatePermissionCommandHandler> logger) : ICommandHandler<UpdatePermissionCommand, PermissionDto>
{
    public async Task<PermissionDto> Handle(UpdatePermissionCommand request, CancellationToken cancellationToken)
    {
        var permission = await permissions.GetAsync(request.PermissionId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.PermissionNotFound);

        if (permission.IsPlatform)
        {
            throw new ConflictException(PermissionMessages.PlatformPermissionReadOnly);
        }

        if (await permissions.NameExistsAsync(permission.ClientId, request.Name, permission.Id, cancellationToken))
        {
            throw new ConflictException(PermissionMessages.DuplicatePermission);
        }

        var previousName = permission.Name;
        permission.Update(request.Name, request.Description);
        await permissions.SaveChangesAsync(cancellationToken);

        logger.LogInformation("User {ActorId} updated permission {PermissionId} of client {ClientId} ({PreviousName} -> {Permission}).",
            requestContext.UserId, permission.Id, permission.ClientId, previousName, permission.Name);
        await auditLog.RecordAsync(
            PermissionAudit.Entry(AuditEvents.PermissionUpdated, permission, ("previousName", previousName)), cancellationToken);
        return permission.Adapt<PermissionDto>(mapping);
    }
}

internal sealed class GrantRolePermissionCommandHandler(
    IAuditLog auditLog,
    IRoleService roles,
    IPermissionRepository permissions,
    AdministrationGuard guard,
    IRequestContext requestContext,
    ILogger<GrantRolePermissionCommandHandler> logger) : ICommandHandler<GrantRolePermissionCommand, bool>
{
    public async Task<bool> Handle(GrantRolePermissionCommand request, CancellationToken cancellationToken)
    {
        var (role, permission) = await RolePermissionLookup.LoadAsync(roles, permissions, request.RoleId, request.PermissionId, cancellationToken);
        await guard.EnsureCanChangeRolePermissionAsync(role, permission, cancellationToken);

        var granted = await permissions.GrantToRoleAsync(role.Id, permission.Id, cancellationToken);
        if (granted)
        {
            logger.LogInformation("User {ActorId} granted permission {Permission} ({PermissionId}) to role {Role}.",
                requestContext.UserId, permission.Name, permission.Id, role.Name);
            await auditLog.RecordAsync(
                PermissionAudit.Entry(AuditEvents.PermissionGranted, permission, ("role", role.Name), ("roleId", role.Id.ToString())),
                cancellationToken);
        }

        return granted;
    }
}

internal sealed class RevokeRolePermissionCommandHandler(
    IAuditLog auditLog,
    IRoleService roles,
    IPermissionRepository permissions,
    AdministrationGuard guard,
    IRequestContext requestContext,
    ILogger<RevokeRolePermissionCommandHandler> logger) : ICommandHandler<RevokeRolePermissionCommand>
{
    public async Task<Unit> Handle(RevokeRolePermissionCommand request, CancellationToken cancellationToken)
    {
        var (role, permission) = await RolePermissionLookup.LoadAsync(roles, permissions, request.RoleId, request.PermissionId, cancellationToken);
        await guard.EnsureCanChangeRolePermissionAsync(role, permission, cancellationToken);

        if (!await permissions.RevokeFromRoleAsync(role.Id, permission.Id, cancellationToken))
        {
            throw new NotFoundException("The role does not have this permission.");
        }

        logger.LogInformation("User {ActorId} revoked permission {Permission} ({PermissionId}) from role {Role}.",
            requestContext.UserId, permission.Name, permission.Id, role.Name);
        await auditLog.RecordAsync(
            PermissionAudit.Entry(AuditEvents.PermissionRevoked, permission, ("role", role.Name), ("roleId", role.Id.ToString())),
            cancellationToken);
        return Unit.Value;
    }
}

internal sealed class GrantUserPermissionCommandHandler(
    IAuditLog auditLog,
    IIdentityService identityService,
    IPermissionRepository permissions,
    AdministrationGuard guard,
    IRequestContext requestContext,
    ILogger<GrantUserPermissionCommandHandler> logger) : ICommandHandler<GrantUserPermissionCommand, bool>
{
    public async Task<bool> Handle(GrantUserPermissionCommand request, CancellationToken cancellationToken)
    {
        var permission = await UserPermissionLookup.LoadAsync(identityService, permissions, request.UserId, request.PermissionId, cancellationToken);
        await guard.EnsureCanChangeUserPermissionAsync(request.UserId, permission, cancellationToken);

        var granted = await permissions.GrantToUserAsync(request.UserId, permission.Id, cancellationToken);
        if (granted)
        {
            logger.LogInformation("User {ActorId} granted permission {Permission} ({PermissionId}) to user {UserId}.",
                requestContext.UserId, permission.Name, permission.Id, request.UserId);
            await auditLog.RecordAsync(
                PermissionAudit.Entry(AuditEvents.PermissionGranted, permission) with { UserId = request.UserId }, cancellationToken);
        }

        return granted;
    }
}

internal sealed class RevokeUserPermissionCommandHandler(
    IAuditLog auditLog,
    IIdentityService identityService,
    IPermissionRepository permissions,
    AdministrationGuard guard,
    IRequestContext requestContext,
    ILogger<RevokeUserPermissionCommandHandler> logger) : ICommandHandler<RevokeUserPermissionCommand>
{
    public async Task<Unit> Handle(RevokeUserPermissionCommand request, CancellationToken cancellationToken)
    {
        var permission = await UserPermissionLookup.LoadAsync(identityService, permissions, request.UserId, request.PermissionId, cancellationToken);
        await guard.EnsureCanChangeUserPermissionAsync(request.UserId, permission, cancellationToken);

        if (!await permissions.RevokeFromUserAsync(request.UserId, permission.Id, cancellationToken))
        {
            throw new NotFoundException("The user does not have this permission directly.");
        }

        logger.LogInformation("User {ActorId} revoked permission {Permission} ({PermissionId}) from user {UserId}.",
            requestContext.UserId, permission.Name, permission.Id, request.UserId);
        await auditLog.RecordAsync(
            PermissionAudit.Entry(AuditEvents.PermissionRevoked, permission) with { UserId = request.UserId }, cancellationToken);
        return Unit.Value;
    }
}

internal static class PermissionAudit
{
    public static AuditEntry Entry(string eventType, Permission permission, params (string Key, string? Value)[] details) =>
        new(eventType)
        {
            ClientId = permission.ClientId,
            TargetType = AuditTargets.Permission,
            TargetId = permission.Id.ToString(),
            Details = details.Prepend((Key: "permission", Value: (string?)permission.Name)).ToDictionary(d => d.Key, d => d.Value),
        };
}

internal static class RolePermissionLookup
{
    public static async Task<(RoleInfo Role, Permission Permission)> LoadAsync(
        IRoleService roles,
        IPermissionRepository permissions,
        Guid roleId,
        Guid permissionId,
        CancellationToken cancellationToken)
    {
        var role = await roles.FindAsync(roleId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.RoleNotFound);
        var permission = await permissions.GetAsync(permissionId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.PermissionNotFound);
        return (role, permission);
    }
}

internal static class UserPermissionLookup
{
    public static async Task<Permission> LoadAsync(
        IIdentityService identityService,
        IPermissionRepository permissions,
        Guid userId,
        Guid permissionId,
        CancellationToken cancellationToken)
    {
        _ = await identityService.FindByIdAsync(userId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.UserNotFound);
        return await permissions.GetAsync(permissionId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.PermissionNotFound);
    }
}
