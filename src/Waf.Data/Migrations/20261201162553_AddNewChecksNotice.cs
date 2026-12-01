using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261201162553_AddNewChecksNotice : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Existing installations only (a new database has no state row yet): their configuration is upgraded to schema
        // version 2 with the new attack checks in "log only" mode, and the dashboard says so.
        migrationBuilder.Sql(
            "UPDATE ConfigurationState SET PendingNotices = CASE WHEN PendingNotices IS NULL OR PendingNotices = '' "
            + "THEN 'new-checks-log-only' ELSE PendingNotices || ',new-checks-log-only' END;");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // Nothing to undo: the notice id is ignored by versions that do not know it.
    }
}
