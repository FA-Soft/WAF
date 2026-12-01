using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations.Events;

/// <inheritdoc />
public partial class _20261201195910_AddAttackScore : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "Findings",
            table: "RequestEvents",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<int>(
            name: "Score",
            table: "RequestEvents",
            type: "INTEGER",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "Findings",
            table: "RequestEvents");

        migrationBuilder.DropColumn(
            name: "Score",
            table: "RequestEvents");
    }
}
