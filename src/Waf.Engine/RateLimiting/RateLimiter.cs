using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;

namespace FASoft.Waf.Engine.RateLimiting;

/// <summary>Outcome of a rate-limit check.</summary>
public enum RateLimitOutcome
{
    /// <summary>Within all limits.</summary>
    Allowed,

    /// <summary>Over a limit: reject with 429.</summary>
    Limited,

    /// <summary>Over a limit in detection-only mode: log, but let the request through.</summary>
    WouldLimit,

    /// <summary>
    /// Over a limit that answers with the browser check, and the client has no pass yet (step 71). A client with a pass
    /// gets <see cref="Limited"/>.
    /// </summary>
    Challenge,
}

/// <summary>
/// One counter of a rate limit, to keep it across a restart or a configuration change (step 73).
/// </summary>
/// <param name="Limit">The fingerprint of the limit's definition (<see cref="RateLimiter.Fingerprint"/>): a counter is only
/// taken over by a limit with the same definition.</param>
/// <param name="Client">The client network the counter is for (0 for a limit per route).</param>
/// <param name="Route">The route the counter is for, if the limit counts per route.</param>
/// <param name="Window">The number of the counter's current window (time divided by the window length).</param>
/// <param name="Current">Requests in that window.</param>
/// <param name="Previous">Requests in the window before it.</param>
public sealed record RateLimitCounterState(string Limit, UInt128 Client, string? Route, long Window, int Current, int Previous);

/// <summary>Result of <see cref="RateLimiter.Check"/>.</summary>
public sealed record RateLimitDecision(RateLimitOutcome Outcome, string? RuleName, TimeSpan RetryAfter)
{
    /// <summary>Shared instance for requests within all limits.</summary>
    public static RateLimitDecision Allowed { get; } = new(RateLimitOutcome.Allowed, null, TimeSpan.Zero);

    public bool IsLimited => Outcome == RateLimitOutcome.Limited;
}

/// <summary>
/// Applies the configured rate limits with sliding-window counters kept in a memory-bounded table.
/// Thread-safe; one instance per configuration.
/// </summary>
/// <remarks>
/// <para>
/// Sliding window: the count is the current fixed window plus the previous window weighted by how much of
/// it still overlaps (rounded up, so a window boundary never lets one request too many through). Every request is
/// counted, including rejected ones.
/// </para>
/// <para>
/// Memory bound: at most <see cref="Capacity"/> counters exist. When the table is full, counters whose
/// windows have expired are removed first; if that is not enough, the counters with the fewest requests
/// (then the least recently used) are removed until 10% is free. A flood of requests from many new
/// addresses therefore evicts other low-count entries, not the counters of clients near their limit.
/// </para>
/// </remarks>
public sealed class RateLimiter
{
    private readonly CompiledLimit[] _limits;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<CounterKey, Counter> _counters = new();
    private readonly Lock _evictionLock = new();
    private int _count;

    public RateLimiter(GatewayConfiguration configuration, TimeProvider? timeProvider = null)
        : this(configuration, timeProvider, null)
    {
    }

    /// <param name="configuration">The configuration.</param>
    /// <param name="timeProvider">The clock.</param>
    /// <param name="lists">Where IP list conditions find their lists (step 70).</param>
    public RateLimiter(GatewayConfiguration configuration, TimeProvider? timeProvider, IIpListSource? lists)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var errors = GatewayConfigurationValidator.Validate(configuration);
        if (errors.Count > 0)
        {
            throw new ArgumentException("The configuration is not valid: " + string.Join(" ", errors), nameof(configuration));
        }

        _time = timeProvider ?? TimeProvider.System;
        Capacity = configuration.Settings.RateLimitMaxTrackedClients;
        _limits = [.. configuration.RateLimits
            .Select((limit, index) => (limit, index))
            .Where(x => x.limit.Enabled)
            .Select(x => new CompiledLimit(x.index, x.limit, configuration.Settings.DetectionOnly, lists))];
    }

    /// <summary>Maximum number of counters kept in memory.</summary>
    public int Capacity { get; }

    /// <summary>Number of counters currently in memory.</summary>
    public int TrackedCount => Volatile.Read(ref _count);

    /// <summary>True when at least one limit is enabled.</summary>
    public bool HasLimits => _limits.Length > 0;

    /// <summary>
    /// A fingerprint of a limit's definition (everything that decides what is counted and how): a counter is only taken
    /// over by a limit with the same fingerprint, so a changed limit starts with empty counters.
    /// </summary>
    public static string Fingerprint(RateLimitRule limit)
    {
        ArgumentNullException.ThrowIfNull(limit);
        var json = System.Text.Json.JsonSerializer.Serialize(
            new { limit.Name, limit.PermitLimit, limit.WindowSeconds, limit.Key, limit.Routes, limit.Conditions, limit.CountGraphQlOperations, limit.GraphQlOperation },
            GatewayConfigurationJson.Options);
        return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(json)))[..32];
    }

    /// <summary>Every counter that still holds requests (at most <see cref="Capacity"/>), to keep them (step 73).</summary>
    public IReadOnlyList<RateLimitCounterState> Export()
    {
        var now = _time.GetUtcNow().UtcTicks;
        var states = new List<RateLimitCounterState>(Volatile.Read(ref _count));
        foreach (var (key, counter) in _counters)
        {
            var index = LimitIndex(key);
            if (index < 0)
            {
                continue;
            }

            var limit = _limits[index];
            if (counter.State(now, limit.WindowTicks) is { } state)
            {
                states.Add(new RateLimitCounterState(limit.Fingerprint, key.Client, key.Route, state.Window, state.Current, state.Previous));
            }
        }

        return states;
    }

    /// <summary>
    /// Takes over counters of limits with the same definition (a restart, or a configuration change); counters of
    /// limits that changed or are gone are ignored. Windows that ended meanwhile age as they would have. Returns the
    /// number of counters taken over.
    /// </summary>
    public int Import(IEnumerable<RateLimitCounterState> states)
    {
        ArgumentNullException.ThrowIfNull(states);
        if (_limits.Length == 0)
        {
            return 0;
        }

        var byFingerprint = new Dictionary<string, CompiledLimit>(StringComparer.Ordinal);
        foreach (var limit in _limits)
        {
            byFingerprint.TryAdd(limit.Fingerprint, limit);
        }

        var now = _time.GetUtcNow().UtcTicks;
        var imported = 0;
        foreach (var state in states)
        {
            if (Volatile.Read(ref _count) >= Capacity)
            {
                break;
            }

            if (!byFingerprint.TryGetValue(state.Limit, out var limit) || state.Current < 0 || state.Previous < 0)
            {
                continue;
            }

            GetCounter(new CounterKey(limit.ConfigIndex, state.Client, state.Route), now).Merge(state.Window, state.Current, state.Previous);
            imported++;
        }

        return imported;
    }

    /// <summary>Counts the request against every applicable limit and reports whether it is over one.</summary>
    public RateLimitDecision Check(IWafRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (_limits.Length == 0)
        {
            return RateLimitDecision.Allowed;
        }

        var now = _time.GetUtcNow().UtcTicks;
        RateLimitDecision? wouldLimit = null;
        RateLimitDecision? limited = null;
        RateLimitDecision? challenge = null;

        foreach (var limit in _limits)
        {
            var weight = limit.AppliesTo(request) ? limit.Weight(request) : 0;
            if (weight <= 0)
            {
                continue;
            }

            var counter = GetCounter(limit.KeyFor(request), now);
            if (!counter.TryAcquire(now, limit.WindowTicks, limit.PermitLimit, out var retryAfter, weight))
            {
                var outcome = limit.DetectionOnly ? RateLimitOutcome.WouldLimit
                    : limit.Challenges && !request.HasChallengePass ? RateLimitOutcome.Challenge
                    : RateLimitOutcome.Limited;
                var decision = new RateLimitDecision(outcome, limit.Name, retryAfter);

                switch (outcome)
                {
                    case RateLimitOutcome.Limited:
                        limited ??= decision;
                        break;
                    case RateLimitOutcome.Challenge:
                        challenge ??= decision;
                        break;
                    default:
                        wouldLimit ??= decision;
                        break;
                }
            }
        }

        return limited ?? challenge ?? wouldLimit ?? RateLimitDecision.Allowed;
    }

    private Counter GetCounter(CounterKey key, long now)
    {
        if (_counters.TryGetValue(key, out var existing))
        {
            return existing;
        }

        if (Volatile.Read(ref _count) >= Capacity)
        {
            Evict(now);
        }

        var created = new Counter(now);
        var counter = _counters.GetOrAdd(key, created);
        if (ReferenceEquals(counter, created))
        {
            Interlocked.Increment(ref _count);
        }

        return counter;
    }

    private void Evict(long now)
    {
        lock (_evictionLock)
        {
            if (Volatile.Read(ref _count) < Capacity)
            {
                return; // another thread already made room
            }

            // 1. Counters whose windows have fully expired hold no information.
            foreach (var (key, counter) in _counters)
            {
                if (counter.IsExpired(now, _limits[LimitIndex(key)].WindowTicks))
                {
                    Remove(key);
                }
            }

            // 2. Still too full: drop the lowest counts first, least recently used among equals, down to 90%.
            var target = Capacity - Math.Max(1, Capacity / 10);
            var excess = Volatile.Read(ref _count) - target;
            if (excess <= 0)
            {
                return;
            }

            var victims = _counters
                .Select(entry => (entry.Key, Load: entry.Value.Load(now, _limits[LimitIndex(entry.Key)].WindowTicks), entry.Value.LastSeen))
                .OrderBy(entry => entry.Load)
                .ThenBy(entry => entry.LastSeen)
                .Take(excess)
                .Select(entry => entry.Key)
                .ToList();

            foreach (var key in victims)
            {
                Remove(key);
            }
        }
    }

    private int LimitIndex(CounterKey key) => Array.FindIndex(_limits, l => l.ConfigIndex == key.Limit);

    private void Remove(CounterKey key)
    {
        if (_counters.TryRemove(key, out _))
        {
            Interlocked.Decrement(ref _count);
        }
    }

    /// <summary>Counter key: limit, client network and/or route depending on the limit's key type.</summary>
    private readonly record struct CounterKey(int Limit, UInt128 Client, string? Route);

    private sealed class CompiledLimit
    {
        private readonly CompiledCondition[] _conditions;
        private readonly HashSet<string>? _routes;
        private readonly RateLimitKey _key;
        private readonly bool _countOperations;
        private readonly string? _operation;

        /// <summary>
        /// How many the request counts for (step 81): 1, or with <c>CountGraphQlOperations</c> every root field of every
        /// GraphQL operation; with <c>GraphQlOperation</c> only those of that name (0: the limit does not count it).
        /// </summary>
        public int Weight(IWafRequest request)
        {
            var operations = request.GraphQlOperations;
            if (_operation is { } wanted)
            {
                return operations is null ? 0 : operations.Sum(o => string.Equals(o.Name, wanted, StringComparison.Ordinal)
                    ? Math.Max(1, o.RootFields.Count)
                    : o.RootFields.Count(f => string.Equals(f, wanted, StringComparison.Ordinal)));
            }

            return _countOperations && operations is not null ? Math.Max(1, operations.Sum(o => Math.Max(1, o.RootFields.Count))) : 1;
        }

        public CompiledLimit(int configIndex, RateLimitRule rule, bool globalDetectionOnly, IIpListSource? lists)
        {
            ConfigIndex = configIndex;
            Name = rule.Name;
            Fingerprint = RateLimiter.Fingerprint(rule);
            PermitLimit = rule.PermitLimit;
            WindowTicks = TimeSpan.FromSeconds(rule.WindowSeconds).Ticks;
            DetectionOnly = rule.DetectionOnly || globalDetectionOnly;
            Challenges = rule.WhenOverLimit == RateLimitAnswer.Challenge;
            _countOperations = rule.CountGraphQlOperations == true;
            _operation = rule.GraphQlOperation;
            _key = rule.Key;
            _conditions = [.. rule.Conditions.Select(c => CompiledCondition.Compile(c, lists))];
            _routes = rule.Routes.Count == 0 ? null : new HashSet<string>(rule.Routes, StringComparer.OrdinalIgnoreCase);
        }

        public int ConfigIndex { get; }

        public string Name { get; }

        /// <summary>See <see cref="RateLimiter.Fingerprint"/>.</summary>
        public string Fingerprint { get; }

        public int PermitLimit { get; }

        public long WindowTicks { get; }

        public bool DetectionOnly { get; }

        /// <summary>Over the limit, a client without a pass gets the browser check (step 71).</summary>
        public bool Challenges { get; }

        public bool AppliesTo(IWafRequest request)
        {
            // The browser check itself is not counted by a limit that sends visitors to it, or they could never pass.
            if (Challenges && CompiledRuleSet.IsGatewayPage(request.Path))
            {
                return false;
            }

            if (_routes is not null && (request.RouteName is null || !_routes.Contains(request.RouteName)))
            {
                return false;
            }

            foreach (var condition in _conditions)
            {
                if (!condition.Matches(request))
                {
                    return false;
                }
            }

            return true;
        }

        public CounterKey KeyFor(IWafRequest request) => _key switch
        {
            RateLimitKey.ClientIp => new CounterKey(ConfigIndex, ClientNetwork(request.ClientIp), null),
            RateLimitKey.ClientIpAndRoute => new CounterKey(ConfigIndex, ClientNetwork(request.ClientIp), request.RouteName),
            RateLimitKey.TokenSubject => new CounterKey(ConfigIndex, request.TokenSubject is { } subject ? SubjectKey(subject) : ClientNetwork(request.ClientIp), null),
            _ => new CounterKey(ConfigIndex, UInt128.Zero, request.RouteName),
        };
    }

    /// <summary>
    /// The counter identity of a token subject (step 80): a hash, with both halves non-zero, so it can never be the same
    /// as an IPv4 address (upper half zero) or an IPv6 /64 network (lower half zero).
    /// </summary>
    public static UInt128 SubjectKey(string subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        Span<byte> hash = stackalloc byte[32];
        System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(subject), hash);
        var upper = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(hash[..8]) | 1UL << 63;
        var lower = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(hash[8..16]) | 1UL;
        return new UInt128(upper, lower);
    }

    /// <summary>
    /// Client identity for counting: the IPv4 address, or the /64 network of an IPv6 address
    /// (one host can use any address in its /64).
    /// </summary>
    public static UInt128 ClientNetwork(IPAddress address)
    {
        var ip = ClientIpResolver.Normalize(address);
        Span<byte> bytes = stackalloc byte[16];
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            // Store IPv4 as ::ffff:a.b.c.d so it can never collide with an IPv6 /64.
            bytes[10] = 0xFF;
            bytes[11] = 0xFF;
            ip.TryWriteBytes(bytes[12..], out _);
        }
        else
        {
            ip.TryWriteBytes(bytes, out _);
            bytes[8..].Clear();
        }

        return new UInt128(
            System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bytes[..8]),
            System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]));
    }

    /// <summary>Sliding-window counter for one key.</summary>
    private sealed class Counter(long now)
    {
        private readonly Lock _lock = new();
        private long _window = long.MinValue;
        private int _current;
        private int _previous;

        public long LastSeen { get; private set; } = now;

        /// <param name="weight">How many the request counts for (GraphQL operations, step 81); 1 for an HTTP request.</param>
        public bool TryAcquire(long now, long windowTicks, int permitLimit, out TimeSpan retryAfter, int weight = 1)
        {
            lock (_lock)
            {
                Advance(now, windowTicks);
                LastSeen = now;

                var estimate = Estimate(now, windowTicks);
                _current += weight;

                if (estimate + (weight - 1) < permitLimit) // a weight of 1: estimate < permitLimit, as before
                {
                    retryAfter = TimeSpan.Zero;
                    return true;
                }

                // Until the current window ends; at least one second.
                var remaining = windowTicks - (now % windowTicks);
                retryAfter = TimeSpan.FromSeconds(Math.Max(1, Math.Ceiling(TimeSpan.FromTicks(remaining).TotalSeconds)));
                return false;
            }
        }

        /// <summary>The counter's windows, or null when they hold no requests any more.</summary>
        public (long Window, int Current, int Previous)? State(long now, long windowTicks)
        {
            lock (_lock)
            {
                Advance(now, windowTicks);
                return _current == 0 && _previous == 0 ? null : (_window, _current, _previous);
            }
        }

        /// <summary>Adds the requests of a kept counter (its windows are moved on as time went by, the next time it is used).</summary>
        public void Merge(long window, int current, int previous)
        {
            lock (_lock)
            {
                if (_window == long.MinValue || window > _window)
                {
                    _previous = window == _window + 1 ? Math.Max(previous, _current) : previous;
                    _current = current;
                    _window = window;
                }
                else if (window == _window)
                {
                    _current += current;
                    _previous = Math.Max(_previous, previous);
                }
                else if (window == _window - 1)
                {
                    _previous += current;
                }
            }
        }

        public double Load(long now, long windowTicks)
        {
            lock (_lock)
            {
                Advance(now, windowTicks);
                return Estimate(now, windowTicks);
            }
        }

        public bool IsExpired(long now, long windowTicks)
        {
            lock (_lock)
            {
                return now / windowTicks > _window + 1;
            }
        }

        private void Advance(long now, long windowTicks)
        {
            var window = now / windowTicks;
            if (window == _window)
            {
                return;
            }

            _previous = window == _window + 1 ? _current : 0;
            _current = 0;
            _window = window;
        }

        /// <remarks>
        /// The weighted part of the previous window is rounded up: a request from it counts in full until enough of the
        /// window has passed. Otherwise a limit of 3 with three requests just before a window boundary would let a
        /// fourth through just after it (3 × 0.998 = 2.99 &lt; 3), four requests within a second.
        /// </remarks>
        private double Estimate(long now, long windowTicks)
        {
            var elapsed = (double)(now % windowTicks) / windowTicks;
            // The small tolerance keeps exact values exact (10 × 0.5 stays 5, not 6 through rounding noise).
            return Math.Ceiling((_previous * (1 - elapsed)) - 1e-9) + _current;
        }
    }
}
