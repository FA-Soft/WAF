using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace FASoft.Waf.Data.Migrations;

/// <inheritdoc />
public partial class _20261201073053_AddMailApp : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTime>(
            name: "CertificateNotAfterUtc",
            table: "MailSettings",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "CertificateThumbprint",
            table: "MailSettings",
            type: "TEXT",
            maxLength: 64,
            nullable: false,
            defaultValue: "");

        migrationBuilder.AddColumn<string>(
            name: "ClientId",
            table: "MailSettings",
            type: "TEXT",
            maxLength: 100,
            nullable: false,
            defaultValue: "");

        migrationBuilder.AddColumn<byte[]>(
            name: "ProtectedCertificate",
            table: "MailSettings",
            type: "BLOB",
            nullable: false,
            defaultValue: new byte[0]);

        migrationBuilder.AddColumn<byte[]>(
            name: "ProtectedClientSecret",
            table: "MailSettings",
            type: "BLOB",
            nullable: false,
            defaultValue: new byte[0]);

        migrationBuilder.AddColumn<string>(
            name: "Provider",
            table: "MailSettings",
            type: "TEXT",
            maxLength: 16,
            nullable: false,
            defaultValue: "Smtp");

        migrationBuilder.AddColumn<string>(
            name: "TenantId",
            table: "MailSettings",
            type: "TEXT",
            maxLength: 100,
            nullable: false,
            defaultValue: "");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "CertificateNotAfterUtc",
            table: "MailSettings");

        migrationBuilder.DropColumn(
            name: "CertificateThumbprint",
            table: "MailSettings");

        migrationBuilder.DropColumn(
            name: "ClientId",
            table: "MailSettings");

        migrationBuilder.DropColumn(
            name: "ProtectedCertificate",
            table: "MailSettings");

        migrationBuilder.DropColumn(
            name: "ProtectedClientSecret",
            table: "MailSettings");

        migrationBuilder.DropColumn(
            name: "Provider",
            table: "MailSettings");

        migrationBuilder.DropColumn(
            name: "TenantId",
            table: "MailSettings");
    }
}
