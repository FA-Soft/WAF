using FASoft.Waf.Engine;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Tells once per change when the WAF becomes unavailable (fail-closed) or available again (steps 76.1 and 76.2): from the
/// engine holder's event, so an outage shorter than a second is seen too, and from a check every second, for a WAF that
/// is unavailable from the start. During the first loading an unavailable WAF is only reported after a grace period.
/// </summary>
internal sealed class AvailabilityWatch
{
    /// <summary>How long the WAF may be unavailable after the start before that is reported (the first configuration loading).</summary>
    public static readonly TimeSpan StartGrace = TimeSpan.FromSeconds(30);

    private readonly WafEngineHolder _engines;
    private readonly TimeProvider _time;
    private readonly Action<bool, string?> _changed;
    private readonly DateTimeOffset _started;
    private readonly Lock _lock = new();
    private bool? _available;

    /// <param name="engines">The engine holder; its event is subscribed to by <see cref="Start"/>.</param>
    /// <param name="time">The clock.</param>
    /// <param name="changed">Called with the new state (true: available again) and, when unavailable, the reason. Must be quick.</param>
    public AvailabilityWatch(WafEngineHolder engines, TimeProvider time, Action<bool, string?> changed)
    {
        _engines = engines;
        _time = time;
        _changed = changed;
        _started = time.GetUtcNow();
    }

    /// <summary>Listens to the engine holder from now on.</summary>
    public void Start() => _engines.AvailabilityChanged += available => Check(available);

    /// <summary>Checks the state now (every second), or takes the state an event reported.</summary>
    public void Check(bool? changedTo = null)
    {
        lock (_lock)
        {
            var available = changedTo ?? _engines.Current is not null;

            // An event is a change: before it, the WAF was in the other state (also before the first check knew it).
            if (_available is null && changedTo is { } changed)
            {
                _available = !changed;
            }

            if (_available is null)
            {
                if (available)
                {
                    _available = true;
                    return;
                }

                if (_time.GetUtcNow() - _started < StartGrace)
                {
                    return;
                }
            }
            else if (_available == available)
            {
                return;
            }

            _available = available;
            _changed(available, available ? null : _engines.UnavailableReason);
        }
    }
}
