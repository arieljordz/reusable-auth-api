namespace ReusableAuth.Application.Features.Permissions;

/// <summary>Messages returned to clients by the role, permission and user administration features.</summary>
public static class PermissionMessages
{
    public const string PermissionNotFound = "Permission was not found.";
    public const string RoleNotFound = "Role was not found.";
    public const string UserNotFound = "User was not found.";
    public const string DuplicatePermission = "This application already has a permission with this name.";
    public const string PlatformPermissionReadOnly = "Platform permissions are defined by ReusableAuth and cannot be changed.";
    public const string UnknownClient = "No client application with this id is registered.";
    public const string DuplicateRole = "A role with this name already exists.";
    public const string SystemRoleRename = "System roles cannot be renamed.";
    public const string SystemRoleDelete = "System roles cannot be deleted.";
    public const string RoleHasMembers = "The role still has members. Remove them before deleting the role.";
    public const string LastSuperAdmin = "The last SuperAdmin cannot be removed from the role.";
}
