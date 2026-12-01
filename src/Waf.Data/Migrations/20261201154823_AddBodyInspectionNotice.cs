using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261201154823_AddBodyInspectionNotice : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // Existing installations only (a new database has no state row yet): while their configuration keeps body
        // inspection off (it was off by default before step 63), the dashboard offers to switch it on.
        migrationBuilder.Sql(
            "UPDATE ConfigurationState SET PendingNotices = CASE WHEN PendingNotices IS NULL OR PendingNotices = '' "
            + "THEN 'body-inspection-off' ELSE PendingNotices || ',body-inspection-off' END;");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // Nothing to undo: the notice id is ignored by versions that do not know it.
    }
}
