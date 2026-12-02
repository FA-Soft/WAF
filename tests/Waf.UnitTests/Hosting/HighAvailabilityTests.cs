using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;

namespace FASoft.Waf.UnitTests.Hosting;

/// <summary>The pieces of high availability that need no second gateway (step 74).</summary>
public sealed class HighAvailabilityTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    [Fact]
    public void Pairing_codes_are_four_groups_of_unambiguous_characters_and_typing_variants_are_accepted()
    {
        var code = HighAvailabilityService.NewCode();

        Assert.Matches("^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){3}$", code);
        Assert.Equal(code, HighAvailabilityService.NormalizeCode(code.ToLowerInvariant().Replace('-', ' ')));
        Assert.NotEqual(code, HighAvailabilityService.NewCode());
    }

    [Fact]
    public void A_proof_depends_on_the_code_the_role_and_both_certificates()
    {
        var proof = HighAvailabilityService.Proof("ABCD-EFGH", "standby", "AA", "BB");

        Assert.Equal(proof, HighAvailabilityService.Proof("ABCD-EFGH", "standby", "AA", "BB"));
        Assert.NotEqual(proof, HighAvailabilityService.Proof("ABCD-EFGX", "standby", "AA", "BB"));
        Assert.NotEqual(proof, HighAvailabilityService.Proof("ABCD-EFGH", "primary", "AA", "BB"));
        Assert.NotEqual(proof, HighAvailabilityService.Proof("ABCD-EFGH", "standby", "BB", "AA"));
        Assert.NotEqual(proof, HighAvailabilityService.Proof("ABCD-EFGH", "standby", "AA", "CC"));
    }

    [Theory]
    [InlineData("10.0.0.5", "https://10.0.0.5:8901/")]
    [InlineData("10.0.0.5:9000", "https://10.0.0.5:9000/")]
    [InlineData("[2001:db8::5]:8901", "https://[2001:db8::5]:8901/")]
    [InlineData("gw1.example.com", "https://gw1.example.com:8901/")]
    [InlineData("https://gw1.example.com:8443", "https://gw1.example.com:8443/")]
    public void Addresses_of_the_primary_are_read(string text, string expected)
    {
        Assert.True(HighAvailabilityService.TryParseAddress(text, out var url));
        Assert.Equal(expected, url.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("http://10.0.0.5")]
    [InlineData("https://10.0.0.5/path")]
    [InlineData("https://user:pw@10.0.0.5")]
    public void Other_addresses_are_refused(string text) => Assert.False(HighAvailabilityService.TryParseAddress(text, out _));

    [Fact]
    public void The_state_file_round_trips_and_defaults_to_not_paired()
    {
        Assert.Equal(HaRole.Alone, HaState.Read(_folder).Role);

        var state = new HaState { Role = HaRole.Standby, Peer = new HaPeer("gw-a", "https://10.0.0.5:8901", "AB12"), PrimaryVersion = 7, AuditCursor = 42 };
        state.Write(_folder);

        Assert.Equal(state, HaState.Read(_folder));
        Assert.Contains("\"Standby\"", File.ReadAllText(Path.Combine(_folder, HaState.FileName)), StringComparison.Ordinal);
    }

    [Fact]
    public void A_damaged_state_file_is_reported()
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(Path.Combine(_folder, HaState.FileName), "{ not json");

        Assert.Throws<InvalidDataException>(() => HaState.Read(_folder));
    }

    [Fact]
    public void An_alert_comes_after_5_minutes_out_of_sync()
    {
        var since = new DateTimeOffset(2026, 12, 2, 10, 0, 0, TimeSpan.Zero);

        Assert.False(HaBehind.IsAlert(null, since.AddHours(1)));
        Assert.False(HaBehind.IsAlert(since, since.AddMinutes(5)));
        Assert.True(HaBehind.IsAlert(since, since.AddMinutes(5).AddSeconds(1)));
    }

    [Fact]
    public void Writing_the_state_again_replaces_it_whole()
    {
        new HaState { Role = HaRole.Standby, AuditCursor = 5 }.Write(_folder);
        new HaState { Role = HaRole.Primary }.Write(_folder);

        Assert.Equal(new HaState { Role = HaRole.Primary }, HaState.Read(_folder));
        Assert.False(File.Exists(Path.Combine(_folder, HaState.FileName + ".new")));
    }

    [Fact]
    public void The_gate_refuses_changes_except_those_of_the_replication()
    {
        var gate = new HaGate();
        gate.Set(HaRole.Standby, "standby of gw-a");

        Assert.True(gate.IsStandby);
        Assert.Equal("standby of gw-a", gate.RefusalFor(new AuditActor("admin", null, "admin UI")));
        Assert.Null(gate.RefusalFor(new AuditActor("admin", null, HaGate.ReplicationSource)));

        gate.Set(HaRole.Primary, null);
        Assert.Null(gate.RefusalFor(new AuditActor("admin", null, "admin UI")));
    }
}
