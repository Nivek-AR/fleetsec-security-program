using FleetSec.Api.Secure.RateLimiting;

namespace FleetSec.Api.Secure.Tests;

public class RateLimitTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan delta) => _now += delta;
    }

    private static RateLimitRule Rule(
        string name = "account",
        RateLimitScope scope = RateLimitScope.Account,
        int limit = 3,
        int windowSeconds = 60,
        int initialBlockSeconds = 30,
        int maxBlockSeconds = 900) =>
        new(name, scope, limit, TimeSpan.FromSeconds(windowSeconds), TimeSpan.FromSeconds(initialBlockSeconds), TimeSpan.FromSeconds(maxBlockSeconds));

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
        (state, _) = RateLimitMath.Apply(state, now, rule); // new window, allowed (count 1)... may be blocked? No: block expired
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
        var limiter = new RateLimiter(store, Rule("ip", RateLimitScope.Ip, 5, 60, 30, 60), Rule("ip_account", RateLimitScope.Account, 2, 60, 30, 60), Rule("global", RateLimitScope.Global, 100, 60, 30, 60));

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
        var hash = RateLimiter.UsernameHash("conductor.demo");
        Assert.True((await limiter.RegisterFailureAsync("10.0.0.2", hash)).Allowed);
        Assert.True((await limiter.RegisterFailureAsync("10.0.0.2", hash)).Allowed);
        var accountBlocked = await limiter.RegisterFailureAsync("10.0.0.2", hash);
        Assert.False(accountBlocked.Allowed);
        Assert.Equal("ip_account", accountBlocked.RuleName);
        Assert.False((await limiter.CheckAccountAsync("10.0.0.2", hash)).Allowed);
        Assert.True((await limiter.CheckAccountAsync("10.0.0.2", RateLimiter.UsernameHash("otro.demo"))).Allowed);

        // A successful login clears only the IP+account layer.
        await limiter.ResetAccountAsync("10.0.0.2", hash);
        Assert.True((await limiter.CheckAccountAsync("10.0.0.2", hash)).Allowed);
    }

    [Fact]
    public async Task Limiter_throttles_by_global_volume()
    {
        var time = new ManualTimeProvider();
        var store = new InMemoryRateLimitStore(100, time);
        var limiter = new RateLimiter(store, Rule("ip", RateLimitScope.Ip, 1000, 60, 30, 60), Rule("account", RateLimitScope.Account, 1000, 60, 30, 60), Rule("global", RateLimitScope.Global, 3, 60, 30, 60));

        Assert.True((await limiter.RegisterAttemptAsync("10.0.0.1")).Allowed);
        Assert.True((await limiter.RegisterAttemptAsync("10.0.0.2")).Allowed);
        Assert.True((await limiter.RegisterAttemptAsync("10.0.0.3")).Allowed);
        var global = await limiter.RegisterAttemptAsync("10.0.0.4");

        Assert.False(global.Allowed);
        Assert.Equal("global", global.RuleName);
    }

    [Fact]
    public void Username_hash_does_not_contain_the_username_and_is_stable()
    {
        var hash = RateLimiter.UsernameHash("  Conductor.Demo ");

        Assert.Equal(hash, RateLimiter.UsernameHash("conductor.demo"));
        Assert.DoesNotContain("conductor", hash, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(16, hash.Length);
    }
}
