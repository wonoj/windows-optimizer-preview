namespace Optimizer.Core;

public sealed record DuplicateArchiveEvidence(string RetainedIdentity, string Sha256);

internal static class DownloadArchivePolicy
{
    internal const string Rule = "DOWNLOAD-DUPLICATE-ZIP-01";
    internal const int FileLimitBytes = 8 * 1024 * 1024;
    internal static readonly TimeSpan MinimumAge = TimeSpan.FromDays(7);
    private const string Suffix = " (1).zip";

    internal static string? RetainedName(string? candidate)
    {
        if (candidate is null || !candidate.EndsWith(Suffix, StringComparison.OrdinalIgnoreCase))
            return null;
        var stem = candidate[..^Suffix.Length];
        var device = stem.Split('.', 2)[0].TrimEnd().ToUpperInvariant();
        if (device is "CON" or "PRN" or "AUX" or "NUL"
            || (device.Length == 4 && device[3] is >= '0' and <= '9'
                && (device.StartsWith("COM", StringComparison.Ordinal) || device.StartsWith("LPT", StringComparison.Ordinal))))
            return null;
        return stem.Length is > 0 and <= 64 && char.IsAsciiLetterOrDigit(stem[0])
            && char.IsAsciiLetterOrDigit(stem[^1])
            && stem.All(c => char.IsAsciiLetterOrDigit(c) || c is ' ' or '-' or '_' or '.')
            && !stem.Contains("..", StringComparison.Ordinal) ? stem + ".zip" : null;
    }

    internal static bool IsTarget(PreviewItem item) =>
        item.Location == CacheLocation.DownloadArchive && item.Rule == Rule
        && item.LogicalBytes is >= 4 and <= FileLimitBytes && RetainedName(item.Label) is not null
        && item.DuplicateArchive is { RetainedIdentity.Length: > 0, Sha256.Length: 64 } evidence
        && evidence.RetainedIdentity != item.Identity && evidence.Sha256.All(char.IsAsciiHexDigit);
}
