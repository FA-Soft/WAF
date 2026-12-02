using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261202111211_AddMonitoringSettings : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "MonitoringSettings",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false),
                Port = table.Column<int>(type: "INTEGER", nullable: false),
                AllowedNetworks = table.Column<string>(type: "TEXT", nullable: false),
                TokenHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                SignatureIds = table.Column<bool>(type: "INTEGER", nullable: false),
                OtlpEndpoint = table.Column<string>(type: "TEXT", maxLength: 300, nullable: false),
                OtlpProtocol = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                ProtectedOtlpHeaders = table.Column<byte[]>(type: "BLOB", nullable: false),
                OtlpIntervalSeconds = table.Column<int>(type: "INTEGER", nullable: false),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_MonitoringSettings", x => x.Id);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "MonitoringSettings");
    }
}
