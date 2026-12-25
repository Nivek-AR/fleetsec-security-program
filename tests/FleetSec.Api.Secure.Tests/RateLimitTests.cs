using System.Security.Cryptography;
using FleetSec.Api.Secure;
using FleetSec.Api.Secure.RateLimiting;
using Microsoft.Extensions.Logging;

namespace FleetSec.Api.Secure.Tests;

public class RateLimitTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan delta) => _now += delta;
    }

    private sealed class RecordingLogger : ILogger
    {
        public List<string> Messages { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Messages.Add(formatter(state, exception));
        }
    }

    private static RateLimitRule Rule(
        string name = "account",
        RateLimitScope scope = RateLimitScope.Account,
        int limit = 3,
        int windowSeconds = 60,
        int initialBlockSeconds = 30,
        int maxBlockSeconds = 900) =>
        new(name, scope, limit, TimeSpan.FromSeconds(windowSeconds), TimeSpan.FromSeconds(initialBlockSeconds), TimeSpan.FromSeconds(maxBlockSeconds));

    private static AccountKeyHasher Hasher(byte[]? key = null) =>
        new(key ?? RandomNumberGenerator.GetBytes(32));

    private static RateLimitOptions Options(
        RateLimitRule? ip = null,
        RateLimitRule? ipAccount = null,
        RateLimitRule? account = null,
        RateLimitRule? global = null) =>
        new(
            ip ?? Rule("ip", RateLimitScope.Ip, 1000, 60, 30, 60),
            ipAccount ?? Rule("ip_account", RateLimitScope.IpAccount, 1000, 60, 30, 60),
            account ?? Rule("account", RateLimitScope.Account, 1000, 60, 30, 60),
            global ?? Rule("global_detect", RateLimitScope.Global, 1000, 60, 30, 60),
            "memory",
            100);

    [Fact]
    public void Block_is_temporary_and_grows_progressively_up_to_the_cap()
    {
        var rule = Rule(limit: 1, windowSeconds: 1, initialBlockSeconds: 30, maxBlockSeconds: 100);
        var now = 1_000_000L;
        RateLimitCounterState? state = null;

        (state, var first) = RateLimitMath.Apply(state, now, rule);
        Assert.True(first.Allowed);

        (state, var blocked) = RateLimitMath.Apply(state, now, rule); // count 2 > limit 1
        Assert.False(blocked.Allowed);
        Assert.Equal(30, blocked.RetryAfterSeconds);

        // Still blocked inside the window: same decision, state untouched.
        (state, var stillBlocked) = RateLimitMath.Apply(state, now + 10_000, rule);
        Assert.False(stillBlocked.Allowed);
        Assert.Equal(20, stillBlocked.RetryAfterSeconds);

        // After the block expires a new strike doubles the block (capped at MaxBlock).
        now += 31_000;
        (state, _) = RateLimitMath.Apply(state, now, rule); // new window, allowed (count 1)
        (state, var blocked2) = RateLimitMath.Apply(state, now, rule);
        Assert.False(blocked2.Allowed);
        Assert.Equal(60, blocked2.RetryAfterSeconds);

        now += 61_000;
        (state, _) = RateLimitMath.Apply(state, now, rule);
        (state, var blocked3) = RateLimitMath.Apply(state, now, rule);
        Assert.False(blocked3.Allowed);
        Assert.Equal(100, blocked3.RetryAfterSeconds); // capped at MaxBlock
    }

    [Fact]
    public void Strikes_decay_after_a_quiet_period_so_there_is_no_permanent_penalty()
    {
        var rule = Rule(limit: 1, windowSeconds: 1, initialBlockSeconds: 10, maxBlockSeconds: 60);
        var now = 1_000_000L;
        RateLimitCounterState? state = null;
        (state, _) = RateLimitMath.Apply(state, now, rule);
        (state, var blocked) = RateLimitMath.Apply(state, now, rule);
        Assert.False(blocked.Allowed);
        Assert.Equal(1, state!.Strikes);

        var later = now + 10_000 + (long)rule.MaxBlock.TotalMilliseconds + 1;
        (state, var allowed) = RateLimitMath.Apply(state, later, rule);
        Assert.True(allowed.Allowed);
        Assert.Equal(0, state!.Strikes);
    }

    [Fact]
    public void Logical_expiry_works_even_if_stale_state_was_not_removed_by_ttl()
    {
        var rule = Rule(limit: 2, windowSeconds: 10, initialBlockSeconds: 5, maxBlockSeconds: 20);
        var stale = new RateLimitCounterState(99, 10_000, 15_000, 4);
        var now = 1_000_000L;

        var (state, decision) = RateLimitMath.Apply(stale, now, rule);

        Assert.True(decision.Allowed);
        Assert.Equal(1, state.Count);
        Assert.Equal(now, state.WindowStartMs);
        Assert.Equal(0, state.BlockedUntilMs);
    }

    [Fact]
    public void Peek_reports_the_block_without_counting_an_attempt()
    {
        var rule = Rule(limit: 2, windowSeconds: 60, initialBlockSeconds: 30, maxBlockSeconds: 60);
        var now = 1_000_000L;
        RateLimitCounterState? state = null;
        (state, _) = RateLimitMath.Apply(state, now, rule);
        (state, _) = RateLimitMath.Apply(state, now, rule);
        (state, var blocked) = RateLimitMath.Apply(state, now, rule);
        Assert.False(blocked.Allowed);

        (var peekedState, var peeked) = RateLimitMath.Peek(state, now + 5_000, rule);
        Assert.False(peeked.Allowed);
        Assert.Equal(state, peekedState);
    }

    [Fact]
    public async Task In_memory_store_enforces_the_account_limit_and_expires_the_state()
    {
        var time = new ManualTimeProvider();
        var store = new InMemoryRateLimitStore(100, time);
        var rule = Rule(limit: 3, windowSeconds: 60, initialBlockSeconds: 30, maxBlockSeconds: 60);

        for (var i = 0; i < 3; i++)
        {
            Assert.True((await store.HitAsync("k", rule)).Allowed);
        }

        var blocked = await store.HitAsync("k", rule);
        Assert.False(blocked.Allowed);
        Assert.Equal(30, blocked.RetryAfterSeconds);

        // The block expires inside the same window: the attempt is throttled again (progressively).
        time.Advance(TimeSpan.FromSeconds(31));
        var blockedAgain = await store.HitAsync("k", rule);
        Assert.False(blockedAgain.Allowed);
        Assert.Equal(60, blockedAgain.RetryAfterSeconds);

        // After the window and the block pass with no activity, the state starts over.
        time.Advance(TimeSpan.FromSeconds(400));
        Assert.True((await store.HitAsync("k", rule)).Allowed);

        // Expired entries are swept: nothing stays forever.
        time.Advance(TimeSpan.FromSeconds(400));
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task In_memory_store_is_bounded()
    {
        var time = new ManualTimeProvider();
        var store = new InMemoryRateLimitStore(maxEntries: 50, time);
        var rule = Rule(limit: 5, windowSeconds: 60, initialBlockSeconds: 30, maxBlockSeconds: 60);

        for (var i = 0; i < 1_000; i++)
        {
            await store.HitAsync($"key-{i}", rule);
        }

        Assert.True(store.Count <= 50, $"store kept {store.Count} entries");
    }

    [Fact]
    public async Task Reset_clears_the_state()
    {
        var time = new ManualTimeProvider();
        var store = new InMemoryRateLimitStore(100, time);
        var rule = Rule(limit: 1, windowSeconds: 60, initialBlockSeconds: 30, maxBlockSeconds: 60);
        await store.HitAsync("k", rule);
        Assert.False((await store.HitAsync("k", rule)).Allowed);

        await store.ResetAsync("k");

        Assert.True((await store.HitAsync("k", rule)).Allowed);
    }

    [Fact]
    public async Task Limiter_throttles_many_accounts_from_the_same_ip_and_one_account_independently()
    {
        var time = new ManualTimeProvider();
        var store = new InMemoryRateLimitStore(100, time);
        var options = Options(
            ip: Rule("ip", RateLimitScope.Ip, 5, 60, 30, 60),
            ipAccount: Rule("ip_account", RateLimitScope.IpAccount, 2, 60, 30, 60));
        var limiter = new RateLimiter(store, options, Hasher(), new RecordingLogger(), time);

        // Per-IP layer: 6 attempts from the same IP with different accounts.
        for (var i = 0; i < 5; i++)
        {
            Assert.True((await limiter.RegisterAttemptAsync("10.0.0.1")).Allowed);
        }

        var ipBlocked = await limiter.RegisterAttemptAsync("10.0.0.1");
        Assert.False(ipBlocked.Allowed);
        Assert.Equal("ip", ipBlocked.RuleName);

        // Another IP is unaffected.
        Assert.True((await limiter.RegisterAttemptAsync("10.0.0.2")).Allowed);

        // Per IP+account layer: different usernames are different keys.
        var hash = limiter.HashAccount("conductor.demo");
        Assert.True((await limiter.RegisterIpAccountFailureAsync("10.0.0.2", hash)).Allowed);
        Assert.True((await limiter.RegisterIpAccountFailureAsync("10.0.0.2", hash)).Allowed);
        var accountBlocked = await limiter.RegisterIpAccountFailureAsync("10.0.0.2", hash);
        Assert.False(accountBlocked.Allowed);
        Assert.Equal("ip_account", accountBlocked.RuleName);
        Assert.False((await limiter.CheckIpAccountAsync("10.0.0.2", hash)).Allowed);
        Assert.True((await limiter.CheckIpAccountAsync("10.0.0.2", limiter.HashAccount("otro.demo"))).Allowed);

        // A successful login clears the IP+account state.
        await limiter.ResetAfterSuccessAsync("10.0.0.2", hash);
        Assert.True((await limiter.CheckIpAccountAsync("10.0.0.2", hash)).Allowed);
    }

    [Fact]
    public async Task Global_volume_is_detection_only_and_never_rejects_a_legitimate_login()
    {
        var time = new ManualTimeProvider();
        var store = new InMemoryRateLimitStore(100, time);
        var logger = new RecordingLogger();
        var options = Options(
            global: Rule("global_detect", RateLimitScope.Global, 3, 60, 30, 60));
        var limiter = new RateLimiter(store, options, Hasher(), logger, time);

        for (var i = 0; i < 10; i++)
        {
            var attempt = await limiter.RegisterAttemptAsync($"10.0.0.{i + 1}");
            Assert.True(attempt.Allowed, $"attempt {i + 1} must not be rejected by the global detector");
        }

        var snapshot = limiter.GlobalMonitor.Snapshot();
        Assert.Equal(10, snapshot.Count);
        Assert.True(snapshot.ThresholdExceeded);
        Assert.True(snapshot.AlertRaised);
        Assert.Single(logger.Messages, message => message.Contains("auth.global_volume threshold_exceeded", StringComparison.Ordinal));
        Assert.Contains(logger.Messages, message => message.Contains("action=detect_only", StringComparison.Ordinal));

        // Another user still logs in (limiter level: attempt + account layers allow it).
        var hash = limiter.HashAccount("supervisor.demo");
        Assert.True((await limiter.RegisterAttemptAsync("10.0.0.99")).Allowed);
        Assert.True((await limiter.CheckAccountAsync(hash)).Allowed);

        // New window resets the detection counter.
        time.Advance(TimeSpan.FromSeconds(61));
        Assert.True((await limiter.RegisterAttemptAsync("10.0.0.100")).Allowed);
        var fresh = limiter.GlobalMonitor.Snapshot();
        Assert.Equal(1, fresh.Count);
        Assert.False(fresh.ThresholdExceeded);
    }

    [Fact]
    public async Task Account_layer_blocks_distributed_attempts_across_many_ips_and_other_account_works()
    {
        var time = new ManualTimeProvider();
        var store = new InMemoryRateLimitStore(100, time);
        var options = Options(
            account: Rule("account", RateLimitScope.Account, 3, 60, 30, 60));
        var limiter = new RateLimiter(store, options, Hasher(), new RecordingLogger(), time);
        var victim = limiter.HashAccount("conductor.demo");
        var other = limiter.HashAccount("supervisor.demo");

        for (var i = 0; i < 3; i++)
        {
            Assert.True((await limiter.RegisterAccountFailureAsync(victim)).Allowed);
        }

        var blocked = await limiter.RegisterAccountFailureAsync(victim);
        Assert.False(blocked.Allowed);
        Assert.Equal("account", blocked.RuleName);
        Assert.Equal(30, blocked.RetryAfterSeconds);
        Assert.False((await limiter.CheckAccountAsync(victim)).Allowed);

        // A different account keeps working.
        Assert.True((await limiter.CheckAccountAsync(other)).Allowed);
        Assert.True((await limiter.RegisterAccountFailureAsync(other)).Allowed);

        // The block expires logically even before any TTL cleanup.
        time.Advance(TimeSpan.FromSeconds(31));
        Assert.True((await limiter.CheckAccountAsync(victim)).Allowed);

        // Successful legitimate login clears the account state.
        await limiter.ResetAfterSuccessAsync("10.0.0.200", victim);
        Assert.True((await limiter.CheckAccountAsync(victim)).Allowed);
    }

    [Fact]
    public void Account_key_is_hmac_protected_and_never_contains_the_username()
    {
        var limiter = new RateLimiter(
            new InMemoryRateLimitStore(10),
            Options(),
            Hasher(),
            new RecordingLogger());
        var hash = limiter.HashAccount("  Conductor.Demo ");

        Assert.Equal(hash, limiter.HashAccount("conductor.demo"));
        Assert.Equal(32, hash.Length);
        Assert.DoesNotContain("conductor", hash, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("acct:" + hash, RateLimiter.AccountKey(hash));
    }
}
