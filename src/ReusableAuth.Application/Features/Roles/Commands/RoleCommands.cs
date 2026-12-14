using Mapster;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Authorization;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions;
using ReusableAuth.Application.Features.Roles.DTOs;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.Application.Features.Roles.Commands;

public sealed record CreateRoleCommand(string Name, string? Description) : ICommand<RoleDto>;

/// <summary>Renames a role or changes its description. System roles keep their name.</summary>
public sealed record UpdateRoleCommand(Guid RoleId, string Name, string? Description) : ICommand<RoleDto>;

/// <summary>Deletes a role that is not a system role and has no members. Its permission grants go with it.</summary>
public sealed record DeleteRoleCommand(Guid RoleId) : ICommand;

/// <summary>Adds a user to a role. Returns false when the user already had it.</summary>
public sealed record AddRoleMemberCommand(Guid RoleId, Guid UserId) : ICommand<bool>;

public sealed record RemoveRoleMemberCommand(Guid RoleId, Guid UserId) : ICommand;

internal sealed class CreateRoleCommandHandler(
    IAuditLog auditLog,
    IRoleService roles,
    IRequestContext requestContext,
    TypeAdapterConfig mapping,
    ILogger<CreateRoleCommandHandler> logger) : ICommandHandler<CreateRoleCommand, RoleDto>
{
    public async Task<RoleDto> Handle(CreateRoleCommand request, CancellationToken cancellationToken)
    {
        var (result, roleId) = await roles.CreateAsync(request.Name.Trim(), request.Description, cancellationToken);
        RoleErrors.ThrowIfFailed(result);

        var role = await roles.FindAsync(roleId, cancellationToken)
            ?? throw new InvalidOperationException("The role was created but cannot be read back.");
        logger.LogInformation("User {ActorId} created role {Role} ({RoleId}).", requestContext.UserId, role.Name, role.Id);
        await auditLog.RecordAsync(RoleAudit.Entry(AuditEvents.RoleCreated, role.Id, ("name", role.Name)), cancellationToken);
        return role.Adapt<RoleDto>(mapping);
    }
}

internal sealed class UpdateRoleCommandHandler(
    IAuditLog auditLog,
    IRoleService roles,
    AdministrationGuard guard,
    IRequestContext requestContext,
    TypeAdapterConfig mapping,
    ILogger<UpdateRoleCommandHandler> logger) : ICommandHandler<UpdateRoleCommand, RoleDto>
{
    public async Task<RoleDto> Handle(UpdateRoleCommand request, CancellationToken cancellationToken)
    {
        var role = await roles.FindAsync(request.RoleId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.RoleNotFound);
        var name = request.Name.Trim();

        if (role.IsSystemRole && !string.Equals(role.Name, name, StringComparison.Ordinal))
        {
            throw new ConflictException(PermissionMessages.SystemRoleRename);
        }

        await guard.EnsureCanManageRoleAsync(role, cancellationToken);

        RoleErrors.ThrowIfFailed(await roles.UpdateAsync(role.Id, name, request.Description, cancellationToken));

        logger.LogInformation("User {ActorId} updated role {RoleId} ({PreviousName} -> {Role}).",
            requestContext.UserId, role.Id, role.Name, name);
        await auditLog.RecordAsync(
            RoleAudit.Entry(AuditEvents.RoleUpdated, role.Id, ("previousName", role.Name), ("name", name)), cancellationToken);
        return (await roles.FindAsync(role.Id, cancellationToken))!.Adapt<RoleDto>(mapping);
    }
}

internal sealed class DeleteRoleCommandHandler(
    IAuditLog auditLog,
    IRoleService roles,
    IRequestContext requestContext,
    ILogger<DeleteRoleCommandHandler> logger) : ICommandHandler<DeleteRoleCommand>
{
    public async Task<Unit> Handle(DeleteRoleCommand request, CancellationToken cancellationToken)
    {
        var role = await roles.FindAsync(request.RoleId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.RoleNotFound);

        if (role.IsSystemRole)
        {
            throw new ConflictException(PermissionMessages.SystemRoleDelete);
        }

        // Checked and deleted in one statement, so a member added in the meantime still blocks the delete.
        if (!await roles.DeleteIfUnusedAsync(role.Id, cancellationToken))
        {
            throw new ConflictException(PermissionMessages.RoleHasMembers);
        }

        logger.LogInformation("User {ActorId} deleted role {Role} ({RoleId}).", requestContext.UserId, role.Name, role.Id);
        await auditLog.RecordAsync(RoleAudit.Entry(AuditEvents.RoleDeleted, role.Id, ("name", role.Name)), cancellationToken);
        return Unit.Value;
    }
}

internal sealed class AddRoleMemberCommandHandler(
    IAuditLog auditLog,
    IRoleService roles,
    IIdentityService identityService,
    AdministrationGuard guard,
    IRequestContext requestContext,
    ILogger<AddRoleMemberCommandHandler> logger) : ICommandHandler<AddRoleMemberCommand, bool>
{
    public async Task<bool> Handle(AddRoleMemberCommand request, CancellationToken cancellationToken)
    {
        var role = await RoleMembership.LoadAsync(roles, identityService, request.RoleId, request.UserId, cancellationToken);
        await guard.EnsureCanChangeMembershipAsync(role, request.UserId, cancellationToken);

        var change = await roles.AddMemberAsync(role.Id, request.UserId, cancellationToken);
        if (change == RoleMembershipChange.Done)
        {
            logger.LogInformation("User {ActorId} added user {UserId} to role {Role}.", requestContext.UserId, request.UserId, role.Name);
            await auditLog.RecordAsync(
                RoleAudit.Entry(AuditEvents.RoleMemberAdded, role.Id, ("role", role.Name)) with { UserId = request.UserId }, cancellationToken);
        }

        return change == RoleMembershipChange.Done;
    }
}

internal sealed class RemoveRoleMemberCommandHandler(
    IAuditLog auditLog,
    IRoleService roles,
    IIdentityService identityService,
    AdministrationGuard guard,
    IRequestContext requestContext,
    ILogger<RemoveRoleMemberCommandHandler> logger) : ICommandHandler<RemoveRoleMemberCommand>
{
    public async Task<Unit> Handle(RemoveRoleMemberCommand request, CancellationToken cancellationToken)
    {
        var role = await RoleMembership.LoadAsync(roles, identityService, request.RoleId, request.UserId, cancellationToken);
        await guard.EnsureCanChangeMembershipAsync(role, request.UserId, cancellationToken);

        // The platform must always keep someone who can administer it.
        var keepLastMember = role.Name == SystemRoles.SuperAdmin;
        switch (await roles.RemoveMemberAsync(role.Id, request.UserId, keepLastMember, cancellationToken))
        {
            case RoleMembershipChange.NothingToDo:
                throw new NotFoundException("The user does not have this role.");
            case RoleMembershipChange.LastMember:
                throw new ConflictException(PermissionMessages.LastSuperAdmin);
        }

        logger.LogInformation("User {ActorId} removed user {UserId} from role {Role}.", requestContext.UserId, request.UserId, role.Name);
        await auditLog.RecordAsync(
            RoleAudit.Entry(AuditEvents.RoleMemberRemoved, role.Id, ("role", role.Name)) with { UserId = request.UserId }, cancellationToken);
        return Unit.Value;
    }
}

internal static class RoleAudit
{
    public static AuditEntry Entry(string eventType, Guid roleId, params (string Key, string? Value)[] details) =>
        new(eventType)
        {
            TargetType = AuditTargets.Role,
            TargetId = roleId.ToString(),
            Details = details.ToDictionary(d => d.Key, d => d.Value),
        };
}

internal static class RoleMembership
{
    public static async Task<RoleInfo> LoadAsync(
        IRoleService roles,
        IIdentityService identityService,
        Guid roleId,
        Guid userId,
        CancellationToken cancellationToken)
    {
        var role = await roles.FindAsync(roleId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.RoleNotFound);
        _ = await identityService.FindByIdAsync(userId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.UserNotFound);
        return role;
    }
}

internal static class RoleErrors
{
    public static void ThrowIfFailed(IdentityOperationResult result)
    {
        if (result.Succeeded)
        {
            return;
        }

        if (result.Errors.Any(e => e.Code == IRoleService.DuplicateRoleNameCode))
        {
            throw new ConflictException(PermissionMessages.DuplicateRole);
        }

        throw new ValidationException([.. result.Errors.Select(e => new ApiError("name", e.Description))]);
    }
}
