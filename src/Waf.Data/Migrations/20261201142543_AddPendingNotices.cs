using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261201142543_AddPendingNotices : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "PendingNotices",
            table: "ConfigurationState",
            type: "TEXT",
            nullable: true);

        // Existing installations only (a new database has no state row yet): tell the administrator that attack
        // detection now inspects every header and cookie, so requests let through before may now be blocked.
        migrationBuilder.Sql("UPDATE ConfigurationState SET PendingNotices = 'all-headers-inspected';");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "PendingNotices",
            table: "ConfigurationState");
    }
}
