using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations.Identity;

/// <inheritdoc />
public partial class _20261202074551_AddRouteSessions : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "RouteSessions",
            columns: table => new
            {
                TokenHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                Id = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                Route = table.Column<string>(type: "TEXT", maxLength: 100, nullable: false),
                UserId = table.Column<string>(type: "TEXT", maxLength: 450, nullable: false),
                SecurityStamp = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                SignedInMs = table.Column<long>(type: "INTEGER", nullable: false),
                IdleSeconds = table.Column<int>(type: "INTEGER", nullable: true),
                MaxOpenSeconds = table.Column<int>(type: "INTEGER", nullable: true),
                LastSeenMs = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_RouteSessions", x => x.TokenHash);
            });

        migrationBuilder.CreateIndex(
            name: "IX_RouteSessions_Route",
            table: "RouteSessions",
            column: "Route");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "RouteSessions");
    }
}
