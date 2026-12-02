using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261202222538_AddIdentityProviderKeys : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "IdentityProviderKeys",
            columns: table => new
            {
                Name = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false, collation: "NOCASE"),
                DiscoveryAddress = table.Column<string>(type: "TEXT", maxLength: 500, nullable: false),
                DiscoveryJson = table.Column<string>(type: "TEXT", nullable: true),
                KeysJson = table.Column<string>(type: "TEXT", nullable: true),
                FetchedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: true),
                AttemptedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: true),
                LastError = table.Column<string>(type: "TEXT", maxLength: 1000, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_IdentityProviderKeys", x => x.Name);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "IdentityProviderKeys");
    }
}
