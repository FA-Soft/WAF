using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations.Events;

/// <inheritdoc />
public partial class _20261129114908_AddRequestCountry : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "Country",
            table: "RequestEvents",
            type: "TEXT",
            maxLength: 2,
            nullable: true);

        migrationBuilder.CreateIndex(
            name: "IX_RequestEvents_Country",
            table: "RequestEvents",
            column: "Country");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_RequestEvents_Country",
            table: "RequestEvents");

        migrationBuilder.DropColumn(
            name: "Country",
            table: "RequestEvents");
    }
}
