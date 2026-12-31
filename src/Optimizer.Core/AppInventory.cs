using System.Collections.Immutable;

namespace Optimizer.Core;

public enum AppKind { Installed, Logon, RunOnce }

public sealed record AppReview(string Name, string? Publisher, string? Version, AppKind Kind,
    long? EstimatedBytes, string Sources, string Evidence, bool ReviewSuggested);

public static class AppInventory
{
    public static ImmutableArray<AppReview> Review(ImmutableArray<AppReading> source)
    {
        if (source.IsDefaultOrEmpty) return [];
        var usable = source.Where(row => !string.IsNullOrWhiteSpace(row.Name)).ToArray();
        var startup = usable.Where(row => row.Kind == AppKind.Logon).Select(row => Key(row.Name)).ToHashSet();
        var multiVersion = usable.Where(row => row.Kind == AppKind.Installed && Key(row.Publisher).Length > 0)
            .GroupBy(row => (Key(row.Name), Key(row.Publisher)))
            .Where(group => group.Select(row => Key(row.Version)).Where(version => version.Length > 0)
                .Distinct().Take(2).Count() == 2)
            .Select(group => group.Key).ToHashSet();

        return usable.GroupBy(row => (Name: Key(row.Name), Publisher: Key(row.Publisher), Version: Key(row.Version), row.Kind))
            .Select(group =>
            {
                var row = group.First();
                var estimates = group.Where(item => item.EstimatedBytes is > 0).Select(item => item.EstimatedBytes)
                    .Distinct().Take(2).ToArray();
                var estimate = estimates.Length == 1 ? estimates[0] : null;
                var reasons = new List<string>();
                if (row.Kind == AppKind.Logon) reasons.Add("Registered at sign-in. Review in Windows Startup apps.");
                if (row.Kind == AppKind.RunOnce) reasons.Add("One-time startup registration.");
                if (estimate is >= 512L * 1024 * 1024) reasons.Add("Registry reports an install-size estimate of at least 512 MiB.");
                if (row.Kind == AppKind.Installed && multiVersion.Contains((group.Key.Name, group.Key.Publisher)))
                    reasons.Add("More than one version is listed for this name and publisher.");
                if (row.Kind == AppKind.Installed && startup.Contains(group.Key.Name))
                    reasons.Add("A sign-in entry uses the same display name. Identity match is unverified.");
                if (estimates.Length > 1) reasons.Add("Sources disagree on installed size.");
                var systemComponent = group.Any(item => item.SystemComponent);
                if (systemComponent) reasons.Insert(0, "Windows registry marks this entry as a system component. Protected.");
                var review = !systemComponent && reasons.Count > 0 && row.Kind != AppKind.RunOnce;
                if (reasons.Count == 0) reasons.Add("Installed entry observed. Usage unknown.");
                var sources = string.Join(" / ", group.Select(item => item.Source).Distinct(StringComparer.Ordinal));
                return new AppReview(row.Name.Trim(), row.Publisher, row.Version, row.Kind, estimate, sources,
                    string.Join(' ', reasons), review);
            })
            .OrderByDescending(row => row.ReviewSuggested).ThenBy(row => row.Name, StringComparer.OrdinalIgnoreCase)
            .ToImmutableArray();
    }

    private static string Key(string? value) => value?.Trim().ToUpperInvariant() ?? string.Empty;
}
