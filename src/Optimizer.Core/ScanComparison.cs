using System.Collections.Immutable;

namespace Optimizer.Core;

public sealed record MetricChange(string Metric, string Unit, double? Before, double? After, double? Delta,
    int BeforeSamples, int AfterSamples, string Context);

public sealed record ScanComparison(DateTimeOffset Before, DateTimeOffset After, long? FreeSpaceDelta,
    ImmutableArray<MetricChange> Metrics)
{
    public static ScanComparison Between(ScanReport baseline, ScanReport later)
    {
        var before = baseline.System.Samples;
        var after = later.System.Samples;
        var chronological = later.StartedAt > baseline.StartedAt && IsRegular(before) && IsRegular(after)
            && before[^1].At < after[0].At;
        var sameCpu = baseline.System.LogicalProcessors > 0
            && baseline.System.LogicalProcessors == later.System.LogicalProcessors;
        var sameMemory = before.Length > 0 && after.Length > 0 && before[0].PhysicalBytes is > 0
            && before.All(sample => sample.PhysicalBytes == before[0].PhysicalBytes)
            && after.All(sample => sample.PhysicalBytes == before[0].PhysicalBytes);
        var sameVolume = baseline.System.Volume is { Identity.Length: > 0, TotalBytes: > 0 } oldVolume
            && later.System.Volume is { } newVolume && oldVolume.TotalBytes == newVolume.TotalBytes
            && StringComparer.OrdinalIgnoreCase.Equals(oldVolume.Identity, newVolume.Identity);
        long? change = null;
        if (sameVolume && later.StartedAt > baseline.StartedAt
            && baseline.System.Volume is { } a && later.System.Volume is { } b
            && a.AvailableBytes >= 0 && a.AvailableBytes <= a.TotalBytes
            && b.AvailableBytes >= 0 && b.AvailableBytes <= b.TotalBytes)
            change = b.AvailableBytes - a.AvailableBytes;

        return new ScanComparison(baseline.StartedAt, later.StartedAt, change,
        [
            Measure("CPU busy", "percentage points", sample => Diagnostics.Percent(sample.CpuPercent),
                sameCpu ? null : "Logical CPU count is missing or changed."),
            Measure("Available physical memory", "percentage points", sample => Diagnostics.Ratio(sample.AvailableBytes, sample.PhysicalBytes),
                sameMemory ? null : "Physical RAM size is missing or changed."),
            Measure("Committed memory", "percentage points", sample => Diagnostics.Ratio(sample.CommitBytes, sample.CommitLimitBytes),
                sameMemory && before[0].CommitLimitBytes is > 0
                && before.All(sample => sample.CommitLimitBytes == before[0].CommitLimitBytes)
                && after.All(sample => sample.CommitLimitBytes == before[0].CommitLimitBytes)
                    ? null : "Commit limit is missing or changed."),
            CompareDisk("Disk read latency", sample => sample.ReadMilliseconds, sample => sample.ReadsPerSecond),
            CompareDisk("Disk write latency", sample => sample.WriteMilliseconds, sample => sample.WritesPerSecond)
        ]);

        MetricChange Measure(string name, string unit, Func<MetricSample, double?> select, string? limitation)
        {
            var first = Values(before, select);
            var second = Values(after, select);
            if (!chronological) limitation = "Comparable, non-overlapping sample windows were unavailable.";
            if (first.Length < 3 || second.Length < 3) limitation ??= "At least three valid observations per window are required.";
            var a = first.Length == 0 ? (double?)null : Median(first);
            var b = second.Length == 0 ? (double?)null : Median(second);
            return new MetricChange(name, unit, a, b, limitation is null ? b - a : null, first.Length, second.Length,
                limitation ?? "Difference between observation medians. Workload can change between scans.");
        }

        MetricChange CompareDisk(string name, Func<MetricSample, double?> latency, Func<MetricSample, double?> operations)
        {
            double? MatchedRate(MetricSample sample) => Diagnostics.NonNegative(operations(sample)) is >= 1
                && Diagnostics.NonNegative(latency(sample)).HasValue ? operations(sample) : null;
            var first = Values(before, MatchedRate);
            var second = Values(after, MatchedRate);
            string? limitation = null;
            if (!sameVolume) limitation = "System-volume identity or size changed or is unknown.";
            else if (first.Length < 3 || second.Length < 3) limitation = "At least three active disk intervals per window are required.";
            else
            {
                var low = Math.Min(Median(first), Median(second));
                var high = Math.Max(Median(first), Median(second));
                if (high - low > Math.Max(1, low * 0.25))
                    limitation = "Disk operation rate differed between windows.";
            }
            return Measure(name, "ms", sample => MatchedRate(sample).HasValue ? latency(sample) : null, limitation);
        }
    }

    private static bool IsRegular(ImmutableArray<MetricSample> samples)
    {
        if (samples.Length < 3) return false;
        for (var i = 1; i < samples.Length; i++)
            if ((samples[i].At - samples[i - 1].At).TotalSeconds is < 0.5 or > 3) return false;
        return true;
    }

    private static double[] Values(ImmutableArray<MetricSample> samples, Func<MetricSample, double?> select) =>
        samples.Select(select).OfType<double>().Order().ToArray();

    private static double Median(double[] sorted)
    {
        var center = sorted.Length / 2;
        return sorted.Length % 2 == 1 ? sorted[center] : sorted[center - 1] / 2 + sorted[center] / 2;
    }
}
