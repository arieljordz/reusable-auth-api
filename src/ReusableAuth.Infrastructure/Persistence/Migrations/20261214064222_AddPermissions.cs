using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

#pragma warning disable CA1814 // Prefer jagged arrays over multidimensional

namespace ReusableAuth.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPermissions : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "Permissions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Name = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    Description = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true),
                    ClientId = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: true),
                    CreatedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    UpdatedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Permissions", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "RolePermissions",
                columns: table => new
                {
                    RoleId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    PermissionId = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RolePermissions", x => new { x.RoleId, x.PermissionId });
                    table.ForeignKey(
                        name: "FK_RolePermissions_AspNetRoles_RoleId",
                        column: x => x.RoleId,
                        principalTable: "AspNetRoles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_RolePermissions_Permissions_PermissionId",
                        column: x => x.PermissionId,
                        principalTable: "Permissions",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "UserPermissions",
                columns: table => new
                {
                    UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    PermissionId = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UserPermissions", x => new { x.UserId, x.PermissionId });
                    table.ForeignKey(
                        name: "FK_UserPermissions_AspNetUsers_UserId",
                        column: x => x.UserId,
                        principalTable: "AspNetUsers",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_UserPermissions_Permissions_PermissionId",
                        column: x => x.PermissionId,
                        principalTable: "Permissions",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.InsertData(
                table: "Permissions",
                columns: new[] { "Id", "ClientId", "CreatedAtUtc", "Description", "Name", "UpdatedAtUtc" },
                values: new object[,]
                {
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0001"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "View user accounts, their roles and permissions.", "Users.View", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0002"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "View roles and their members.", "Roles.View", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0003"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Create roles.", "Roles.Create", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0004"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Rename roles and change their descriptions.", "Roles.Update", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0005"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Delete roles that have no members.", "Roles.Delete", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0006"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Add users to roles and remove them.", "Roles.Assign", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0007"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "View permissions.", "Permissions.View", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0008"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Create permissions of client applications.", "Permissions.Create", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0009"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Rename application permissions and change their descriptions.", "Permissions.Update", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000a"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Grant permissions to roles and users, and revoke them.", "Permissions.Assign", null }
                });

            migrationBuilder.InsertData(
                table: "RolePermissions",
                columns: new[] { "PermissionId", "RoleId" },
                values: new object[,]
                {
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0001"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0002"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0003"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0004"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0005"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0006"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0007"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0008"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0009"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000a"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") }
                });

            migrationBuilder.CreateIndex(
                name: "IX_Permissions_ClientId_Name",
                table: "Permissions",
                columns: new[] { "ClientId", "Name" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_RolePermissions_PermissionId",
                table: "RolePermissions",
                column: "PermissionId");

            migrationBuilder.CreateIndex(
                name: "IX_UserPermissions_PermissionId",
                table: "UserPermissions",
                column: "PermissionId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "RolePermissions");

            migrationBuilder.DropTable(
                name: "UserPermissions");

            migrationBuilder.DropTable(
                name: "Permissions");
        }
    }
}
