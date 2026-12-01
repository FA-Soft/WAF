using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261201190000_AddSsrfChecksNotice : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Existing installations only (a new database has no state row yet): their configuration is upgraded to schema
        // version 3 with SSRF and remote file inclusion in "log only" mode, and the dashboard says so again (also when
        // the notice of step 64 was dismissed already; it is added once when it is still pending).
        migrationBuilder.Sql(
            "UPDATE ConfigurationState SET PendingNotices = CASE WHEN PendingNotices IS NULL OR PendingNotices = '' "
            + "THEN 'new-checks-log-only' "
            + "WHEN ',' || PendingNotices || ',' LIKE '%,new-checks-log-only,%' THEN PendingNotices "
            + "ELSE PendingNotices || ',new-checks-log-only' END;");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // Nothing to undo: the notice id is ignored by versions that do not know it.
    }
}
