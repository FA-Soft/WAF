using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261202141658_AddEventExport : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "EventExportDestinations",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                Name = table.Column<string>(type: "TEXT", maxLength: 100, nullable: false),
                Enabled = table.Column<bool>(type: "INTEGER", nullable: false),
                Host = table.Column<string>(type: "TEXT", maxLength: 253, nullable: false),
                Port = table.Column<int>(type: "INTEGER", nullable: false),
                Transport = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                Framing = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                Format = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                Filter = table.Column<string>(type: "TEXT", maxLength: 16, nullable: false),
                TrustedCaPem = table.Column<string>(type: "TEXT", maxLength: 16384, nullable: false),
                ProtectedClientCertificate = table.Column<byte[]>(type: "BLOB", nullable: false),
                ClientCertificateThumbprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                ClientCertificateNotAfterUtc = table.Column<DateTime>(type: "TEXT", nullable: true),
                UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_EventExportDestinations", x => x.Id);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "EventExportDestinations");
    }
}
