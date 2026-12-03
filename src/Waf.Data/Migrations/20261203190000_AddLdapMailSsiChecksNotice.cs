using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261203190000_AddLdapMailSsiChecksNotice : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Existing installations only (a new database has no state row yet): their configuration is upgraded to schema
        // version 4 with LDAP, mail and server-side include injection in "log only" mode (step 84), and the dashboard says
        // so again (also when the notice of steps 64 and 65 was dismissed already; it is added once when still pending).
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
