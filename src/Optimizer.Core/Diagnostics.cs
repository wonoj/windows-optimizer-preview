using System.Collections.Immutable;

namespace Optimizer.Core;

public enum FindingStatus { Unknown, NoSustainedSignal, Watch, Pressure }

public sealed record Finding(string Area, FindingStatus Status, string Evidence, string Guidance)
{
    public string? Context { get; init; }
}

public static class Diagnostics
{
    private const int Required = 3;

    public static ImmutableArray<Finding> Analyze(SystemScan scan)
    {
        var samples = scan.Samples;
        return [
            Cpu(scan),
            Memory(samples),
            Disk(samples),
            Capacity(scan.Volume)
        ];
    }

    private static Finding Cpu(SystemScan scan)
    {
        var finding = Assess("CPU", scan.Samples, sample => Percent(sample.CpuPercent) is { } cpu ? cpu >= 85 : null,
            "≥85% busy", "Compare interval CPU use across processes in Task Manager.");
        var queue = (Observed: 0, Raised: 0, Longest: 0);
        if (scan.LogicalProcessors > 0)
            queue = Count(scan.Samples, sample => Percent(sample.CpuPercent) is { } cpu
                && NonNegative(sample.RunnableThreads) is { } queued ? cpu >= 85 && queued / scan.LogicalProcessors >= 2 : null);
        var top = scan.Processes.Select(process => Percent(process.CpuPercent)).Max();
        var context = queue.Longest >= Required
            ? $"High CPU and ≥2 queued threads per logical processor overlapped for {queue.Longest} consecutive samples."
            : queue.Observed < Required ? "Insufficient paired CPU and runnable-queue observations."
            : "Runnable-queue evidence did not corroborate sustained CPU contention.";
        if (top.HasValue && finding.Status is FindingStatus.Pressure or FindingStatus.Watch)
            context += FormattableString.Invariant($" Highest accessible process averaged {top.Value:F1}% host CPU in the window.");
        return finding with { Context = context };
    }

    private static Finding Disk(ImmutableArray<MetricSample> samples)
    {
        var finding = Assess("Disk I/O", samples, DiskPressure, "≥25 ms latency with ≥1 operation/s in either direction",
            "Compare logical-volume latency with process activity in Resource Monitor.");
        var overlap = EvidenceRun(samples, sample => DiskPressure(sample) == true &&
            MemoryPressure(sample) == true && NonNegative(sample.PagesInputPerSecond) is >= 20);
        return overlap >= Required ? finding with
        {
            Context = $"Disk latency and memory pressure with hard-fault reads overlapped for {overlap} consecutive samples. Check both signals in Resource Monitor."
        } : finding;
    }

    private static bool? DiskPressure(MetricSample sample)
    {
        var read = Slow(sample.ReadMilliseconds, sample.ReadsPerSecond);
        var write = Slow(sample.WriteMilliseconds, sample.WritesPerSecond);
        if (read == true || write == true) return true;
        return read.HasValue && write.HasValue ? false : null;
    }

    private static bool? MemoryPressure(MetricSample sample)
    {
        var free = Ratio(sample.AvailableBytes, sample.PhysicalBytes);
        var commit = Ratio(sample.CommitBytes, sample.CommitLimitBytes);
        return free.HasValue && commit.HasValue ? free <= 10 && commit >= 80 : null;
    }

    private static int EvidenceRun(ImmutableArray<MetricSample> samples, Func<MetricSample, bool> condition) =>
        Count(samples, sample => condition(sample)).Longest;

    private static Finding Assess(string area, ImmutableArray<MetricSample> samples, Func<MetricSample, bool?> signal,
        string rule, string guidance)
    {
        var (observed, raised, longest) = Count(samples, signal);
        var status = longest >= Required ? FindingStatus.Pressure
            : observed < Required ? FindingStatus.Unknown
            : raised > 0 ? FindingStatus.Watch
            : FindingStatus.NoSustainedSignal;
        return new Finding(area, status, $"{observed}/{samples.Length} observations. {raised} met {rule}. Longest consecutive run: {longest}.", guidance);
    }

    private static (int Observed, int Raised, int Longest) Count(ImmutableArray<MetricSample> samples,
        Func<MetricSample, bool?> signal)
    {
        var streak = 0;
        var longest = 0;
        var observed = 0;
        var raised = 0;
        DateTimeOffset? previous = null;
        foreach (var sample in samples)
        {
            if (previous is { } last)
            {
                var gap = (sample.At - last).TotalSeconds;
                if (gap < 0.5)
                {
                    streak = 0;
                    continue;
                }
                if (gap > 3) streak = 0;
            }
            previous = sample.At;
            var value = signal(sample);
            if (value.HasValue) observed++;
            if (value == true)
            {
                raised++;
                longest = Math.Max(longest, ++streak);
            }
            else streak = 0;
        }

        return (observed, raised, longest);
    }

    private static Finding Memory(ImmutableArray<MetricSample> samples)
    {
        var finding = Assess("Memory", samples, MemoryPressure, "≤10% available RAM with ≥80% commit",
            "Review available RAM, commit and process working sets.");
        var paging = EvidenceRun(samples, sample => MemoryPressure(sample) == true && NonNegative(sample.PagesInputPerSecond) is >= 20);
        if (paging >= Required) finding = finding with
        {
            Context = $"At least 20 pages/s were read to resolve hard faults during {paging} consecutive pressure samples. File-backed pages can contribute."
        };
        var partial = Count(samples, sample =>
        {
            var free = Ratio(sample.AvailableBytes, sample.PhysicalBytes);
            var commit = Ratio(sample.CommitBytes, sample.CommitLimitBytes);
            return free.HasValue && commit.HasValue ? (free <= 10) != (commit >= 80) : null;
        }).Raised;
        if (partial == 0) return finding;
        return finding with
        {
            Status = finding.Status == FindingStatus.NoSustainedSignal ? FindingStatus.Watch : finding.Status,
            Evidence = $"{finding.Evidence} {partial} showed only one threshold crossing."
        };
    }

    private static Finding Capacity(VolumeReading? volume)
    {
        const string guidance = "Review Settings → System → Storage. Treat free space as a capacity measurement.";
        if (volume is null || volume.AvailableBytes < 0 || volume.TotalBytes <= 0 || volume.AvailableBytes > volume.TotalBytes)
            return new Finding("Free space", FindingStatus.Unknown, "System-volume capacity unavailable.", guidance);
        var percent = 100.0 * volume.AvailableBytes / volume.TotalBytes;
        return new Finding("Free space", percent <= 10 ? FindingStatus.Watch : FindingStatus.NoSustainedSignal,
            FormattableString.Invariant($"{volume.Name} has {percent:F1}% space available to the current user."), guidance);
    }

    internal static double? Percent(double? value) => value is >= 0 and <= 100 ? value : null;

    internal static double? Ratio(ulong? amount, ulong? limit) =>
        amount is { } a && limit is > 0 && a <= limit.Value ? 100.0 * a / limit.Value : null;

    internal static double? NonNegative(double? value) => value is { } reading && double.IsFinite(reading) && reading >= 0
        ? reading : null;

    private static bool? Slow(double? latency, double? operations)
    {
        if (operations is not { } count || !double.IsFinite(count) || count < 0) return null;
        if (count < 1) return false;
        return latency is { } ms && double.IsFinite(ms) && ms >= 0 ? ms >= 25 : null;
    }
}
