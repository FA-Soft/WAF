using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261203101812_AddIdentityProviderSecretExpiry : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTime>(
            name: "ExpiresAtUtc",
            table: "IdentityProviderSecrets",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<int>(
            name: "WarnedDays",
            table: "IdentityProviderSecrets",
            type: "INTEGER",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "ExpiresAtUtc",
            table: "IdentityProviderSecrets");

        migrationBuilder.DropColumn(
            name: "WarnedDays",
            table: "IdentityProviderSecrets");
    }
}
