using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261201211918_AddSignaturePacks : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "SignaturePacks",
            columns: table => new
            {
                Id = table.Column<long>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                Version = table.Column<string>(type: "TEXT", maxLength: 50, nullable: false),
                InstalledAtMs = table.Column<long>(type: "INTEGER", nullable: false),
                InstalledBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                Source = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                File = table.Column<string>(type: "TEXT", nullable: false),
                FirstInstalled = table.Column<string>(type: "TEXT", nullable: false),
                IsActive = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SignaturePacks", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_SignaturePacks_IsActive",
            table: "SignaturePacks",
            column: "IsActive");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "SignaturePacks");
    }
}
