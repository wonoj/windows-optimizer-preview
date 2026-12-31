using System.Collections.Immutable;
using System.Diagnostics;

namespace Optimizer.Core;

public sealed record MetricSample(DateTimeOffset At, double? CpuPercent, ulong? AvailableBytes,
    ulong? PhysicalBytes, ulong? CommitBytes, ulong? CommitLimitBytes,
    double? ReadMilliseconds, double? WriteMilliseconds, double? ReadsPerSecond, double? WritesPerSecond)
{
    public double? RunnableThreads { get; init; }
    public double? PagesInputPerSecond { get; init; }
}

public sealed record VolumeReading(string Name, long AvailableBytes, long TotalBytes)
{
    public string? Identity { get; init; }
}

public sealed record RecycleBinReading(long Items, long LogicalBytes);

public sealed record ProcessReading(int Id, string Name, double? CpuPercent, long? WorkingSetBytes);

public sealed record AppReading(string Name, string? Publisher, string Source)
{
    public AppKind Kind { get; init; }
    public string? Version { get; init; }
    public long? EstimatedBytes { get; init; }
    public bool SystemComponent { get; init; }
}

public sealed record SystemScan(ImmutableArray<MetricSample> Samples, VolumeReading? Volume,
    ImmutableArray<ProcessReading> Processes, ImmutableArray<AppReading> Apps, ImmutableArray<string> Notes)
{
    public int LogicalProcessors { get; init; }
    public RecycleBinReading? RecycleBin { get; init; }
}

public interface ISystemReader
{
    Task<SystemScan> SampleAsync(CancellationToken cancellationToken);
}

public interface ICacheReader
{
    CacheScan Read(CancellationToken cancellationToken);
}

public sealed record ScanReport(DateTimeOffset StartedAt, TimeSpan Elapsed, SystemScan System,
    ImmutableArray<Finding> Findings, CacheScan Cache, CleanupPlan Plan, CleanupAudit Audit)
{
    public ImmutableArray<AppReview> AppReviews { get; init; } = [];
}

public sealed class ScanService(ISystemReader system, ICacheReader cache, TimeProvider? clock = null)
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public async Task<ScanReport> ScanAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = _clock.GetUtcNow();
        var elapsed = Stopwatch.StartNew();
        var observation = await system.SampleAsync(cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var inventory = cache.Read(cancellationToken);
        var plan = CleanupPolicy.CreatePlan(inventory.Items, _clock.GetUtcNow(), cancellationToken);
        var findings = Diagnostics.Analyze(observation);
        var audit = CleanupAudit.Preview(plan);
        var apps = AppInventory.Review(observation.Apps);
        cancellationToken.ThrowIfCancellationRequested();
        return new ScanReport(started, elapsed.Elapsed, observation, findings, inventory, plan, audit) { AppReviews = apps };
    }
}
