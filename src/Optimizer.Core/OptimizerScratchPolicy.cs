using System.Text;

namespace Optimizer.Core;

// The entire record is reproducible from its name. Arbitrary data, even in the private scope,
// cannot match this format unless it contains precisely this disposable record.
internal static class OptimizerScratchPolicy
{
    internal const string Rule = "OPTIMIZER-SCRATCH-01";
    private const string Prefix = "WindowsOptimizer disposable scratch v1\n";
    private const string Suffix = ".scratch";
    internal static readonly int Length = Prefix.Length + 32 + 1;

    internal static bool IsTarget(PreviewItem item) => item.Location == CacheLocation.OptimizerScratch
        && item.Rule == Rule && item.LogicalBytes == Length && IsName(item.Label);

    internal static bool IsName(string name) =>
        name.Length == 32 + Suffix.Length && name.EndsWith(Suffix, StringComparison.Ordinal)
        && Guid.TryParseExact(name.AsSpan(0, 32), "N", out var id) && id != Guid.Empty
        && name.AsSpan(0, 32).SequenceEqual(id.ToString("N"));

    internal static byte[] Contents(string name) => Encoding.ASCII.GetBytes(Prefix + name[..32] + "\n");
}
