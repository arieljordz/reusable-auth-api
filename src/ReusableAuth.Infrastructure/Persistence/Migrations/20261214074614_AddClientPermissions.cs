using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

#pragma warning disable CA1814 // Prefer jagged arrays over multidimensional

namespace ReusableAuth.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddClientPermissions : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.InsertData(
                table: "Permissions",
                columns: new[] { "Id", "ClientId", "CreatedAtUtc", "Description", "Name", "UpdatedAtUtc" },
                values: new object[,]
                {
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000b"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "View client applications and their configuration.", "Clients.View", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000c"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Register client applications.", "Clients.Create", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000d"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Change client applications, their status and secrets.", "Clients.Update", null },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000e"), null, new DateTimeOffset(new DateTime(2026, 12, 14, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)), "Delete client applications with their tokens and permissions.", "Clients.Delete", null }
                });

            migrationBuilder.InsertData(
                table: "RolePermissions",
                columns: new[] { "PermissionId", "RoleId" },
                values: new object[,]
                {
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000b"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000c"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000d"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") },
                    { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000e"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") }
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DeleteData(
                table: "RolePermissions",
                keyColumns: new[] { "PermissionId", "RoleId" },
                keyValues: new object[] { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000b"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") });

            migrationBuilder.DeleteData(
                table: "RolePermissions",
                keyColumns: new[] { "PermissionId", "RoleId" },
                keyValues: new object[] { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000c"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") });

            migrationBuilder.DeleteData(
                table: "RolePermissions",
                keyColumns: new[] { "PermissionId", "RoleId" },
                keyValues: new object[] { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000d"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") });

            migrationBuilder.DeleteData(
                table: "RolePermissions",
                keyColumns: new[] { "PermissionId", "RoleId" },
                keyValues: new object[] { new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000e"), new Guid("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002") });

            migrationBuilder.DeleteData(
                table: "Permissions",
                keyColumn: "Id",
                keyValue: new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000b"));

            migrationBuilder.DeleteData(
                table: "Permissions",
                keyColumn: "Id",
                keyValue: new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000c"));

            migrationBuilder.DeleteData(
                table: "Permissions",
                keyColumn: "Id",
                keyValue: new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000d"));

            migrationBuilder.DeleteData(
                table: "Permissions",
                keyColumn: "Id",
                keyValue: new Guid("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000e"));
        }
    }
}
