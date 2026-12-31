using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Immutable;

namespace Optimizer.Core;

public enum CacheCheck
{
    Verified, UnknownScope, UnsupportedName, Protected, DifferentOwner, OwnershipUnknown,
    HardLink, AlternateStream, Inaccessible, InUse, Changed, Missing, Recent, InvalidFormat
}

public enum CacheLocation { EdgeDefault, ChromeDefault, OptimizerScratch, DownloadArchive }
public enum ProtectionClass { None, Credentials, PersonalData, ProfileState, RecoveryData, UntrustedFile, OutsidePolicy }
public enum PlanAction { Excluded, ReviewOnly, Quarantine }

public sealed record CacheEntry(string Name, long? LogicalBytes, DateTimeOffset? LastWrite,
    string? Identity, CacheCheck Check)
{
    public long? AllocatedBytes { get; init; }
    public CacheLocation Location { get; init; }
    public string? RootIdentity { get; init; }
    public bool VerifiedFraming { get; init; }
    // A verified frame belongs to one backing file. It does not establish browser entry integrity.
    internal bool WholeEntryVerified { get; init; }
}

public sealed record CacheScan(ImmutableArray<CacheEntry> Items, string Scope, string Coverage);

public sealed record PreviewItem(int Id, string Label, string Rule, bool Candidate, string Reason,
    long? LogicalBytes, long? AllocatedBytes, DateTimeOffset? LastWrite, string? Identity)
{
    public CacheLocation Location { get; init; }
    public string? RootIdentity { get; init; }
    public ProtectionClass Protection { get; init; }
    public PlanAction Action { get; init; }
    public DuplicateArchiveEvidence? DuplicateArchive { get; init; }
}

public sealed class CleanupPlan
{
    private int _claimed;

    internal CleanupPlan(DateTimeOffset createdAt, ImmutableArray<PreviewItem> items, long? logicalBytes, long? allocatedBytes,
        long? quarantineAllocatedBytes)
    {
        CreatedAt = createdAt;
        Items = items;
        LogicalBytes = logicalBytes;
        AllocatedBytes = allocatedBytes;
        QuarantineAllocatedBytes = quarantineAllocatedBytes;
    }

    public Guid Id { get; } = Guid.NewGuid();
    public DateTimeOffset CreatedAt { get; }
    public ImmutableArray<PreviewItem> Items { get; }
    public long? LogicalBytes { get; }
    public long? AllocatedBytes { get; }
    public long? QuarantineAllocatedBytes { get; }
    public static TimeSpan Lifetime => TimeSpan.FromMinutes(10);

    internal bool TryClaim() => Interlocked.Exchange(ref _claimed, 1) == 0;
}

public static class CleanupPolicy
{
    public const string RuleId = "EDGE-HTTP-01";
    public const string Scope = "Edge and Chrome default-profile HTTP disk caches";
    public static TimeSpan MinimumAge => TimeSpan.FromDays(14);

    public static string LocationName(CacheLocation location) => location switch
    {
        CacheLocation.EdgeDefault => "Edge default",
        CacheLocation.ChromeDefault => "Chrome default",
        CacheLocation.OptimizerScratch => "Optimizer scratch",
        _ => "Unknown scope"
    };

    public static ProtectionClass ClassifyLeaf(string name)
    {
        if (IsRecognizedName(name)) return ProtectionClass.None;
        var upper = name.ToUpperInvariant();
        if (upper.StartsWith("LOGIN DATA", StringComparison.Ordinal) || upper.StartsWith("COOKIES", StringComparison.Ordinal)
            || upper.EndsWith(".PEM", StringComparison.Ordinal) || upper.EndsWith(".PFX", StringComparison.Ordinal)
            || upper.StartsWith("WEB DATA", StringComparison.Ordinal)) return ProtectionClass.Credentials;
        if (upper.StartsWith("BOOKMARKS", StringComparison.Ordinal) || upper.StartsWith("HISTORY", StringComparison.Ordinal)
            || upper.EndsWith(".PDF", StringComparison.Ordinal) || upper.EndsWith(".DOCX", StringComparison.Ordinal)
            || upper.EndsWith(".XLSX", StringComparison.Ordinal) || upper.EndsWith(".PPTX", StringComparison.Ordinal)
            || upper.EndsWith(".TXT", StringComparison.Ordinal)) return ProtectionClass.PersonalData;
        if (upper.EndsWith(".BAK", StringComparison.Ordinal) || upper.EndsWith(".BACKUP", StringComparison.Ordinal))
            return ProtectionClass.RecoveryData;
        if (upper.StartsWith("INDEX", StringComparison.Ordinal) || upper is "PREFERENCES" or "SECURE PREFERENCES"
            or "SESSIONS" or "LOCAL STATE" or "LOCAL STORAGE" or "NETWORK" or "EXTENSIONS"
            || upper.StartsWith("DATA_", StringComparison.Ordinal)) return ProtectionClass.ProfileState;
        return ProtectionClass.OutsidePolicy;
    }

    internal static bool IsFramedName(string name) => name.Length == 18 && IsRecognizedName(name);

    // Read fixed frame bytes only. Never read cache keys or payload for classification.
    public static bool HasSimpleCacheFraming(ReadOnlySpan<byte> header, ReadOnlySpan<byte> footer, long length, string name)
    {
        if (!IsFramedName(name) || header.Length != 24 || footer.Length != 24 || length < 49) return false;
        if (BinaryPrimitives.ReadUInt64LittleEndian(header) != 0xfcfb6d1ba7725c30 ||
            BinaryPrimitives.ReadUInt64LittleEndian(footer) != 0xf4fa6f45970d41d8) return false;
        var version = BinaryPrimitives.ReadUInt32LittleEndian(header[8..]);
        var keyLength = BinaryPrimitives.ReadUInt32LittleEndian(header[12..]);
        var flags = BinaryPrimitives.ReadUInt32LittleEndian(footer[8..]);
        var data = BinaryPrimitives.ReadUInt32LittleEndian(footer[16..]);
        var framingBytes = (name[^1] == '0' ? 72L : 48L) + ((flags & 2) != 0 ? 32 : 0);
        return version == 5 && keyLength is > 0 and <= 65536 && data < int.MaxValue
            && (flags & ~3u) == 0 && (name[^1] == '0' || (data == 0 && (flags & 2) == 0))
            && (long)data + keyLength + framingBytes <= length;
    }

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");

    public static bool IsRecognizedName(string name)
    {
        if (name.Length == 8 && name.StartsWith("f_", StringComparison.Ordinal))
            return name.AsSpan(2).IndexOfAnyExcept(LowerHex) < 0;
        return name.Length == 18 && name[16] == '_' && name[17] is '0' or '1'
            && name.AsSpan(0, 16).IndexOfAnyExcept(LowerHex) < 0;
    }

    public static CleanupPlan CreatePlan(IEnumerable<CacheEntry> entries, DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        var items = ImmutableArray.CreateBuilder<PreviewItem>();
        var identities = new HashSet<string>(StringComparer.Ordinal);
        long? total = 0;
        long? allocated = 0;
        long? quarantineAllocated = 0;
        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var id = items.Count + 1;
            var protection = ClassifyLeaf(entry.Name);
            var recognizable = protection == ProtectionClass.None;
            var reason = Rejection(entry, protection, now);
            if (reason is null && !identities.Add(entry.Identity!)) reason = "Duplicate file identity.";
            if (reason is null)
            {
                total = AddSize(total, entry.LogicalBytes);
                allocated = AddSize(allocated, entry.AllocatedBytes);
            }
            var action = reason is not null ? PlanAction.Excluded
                : entry.WholeEntryVerified && entry.VerifiedFraming && IsFramedName(entry.Name)
                  && entry.LogicalBytes is >= 49 && entry.AllocatedBytes is > 0
                  && !string.IsNullOrWhiteSpace(entry.RootIdentity) ? PlanAction.Quarantine : PlanAction.ReviewOnly;
            if (action == PlanAction.Quarantine) quarantineAllocated = AddSize(quarantineAllocated, entry.AllocatedBytes);
            var rule = entry.Location switch
            {
                CacheLocation.EdgeDefault => RuleId,
                CacheLocation.ChromeDefault => "CHROME-HTTP-01",
                _ => "UNKNOWN"
            };
            items.Add(new PreviewItem(id, recognizable ? entry.Name : $"Excluded item {id}", rule, reason is null,
                reason ?? (action == PlanAction.Quarantine ? "Verified whole cache entry and file metadata. Quarantine plan only."
                    : "Cache-shaped file with checked metadata. Whole-entry safety is unverified."),
                entry.LogicalBytes is >= 0 ? entry.LogicalBytes : null,
                entry.AllocatedBytes is >= 0 ? entry.AllocatedBytes : null, entry.LastWrite, reason is null ? entry.Identity : null)
            {
                Location = entry.Location,
                RootIdentity = action == PlanAction.Quarantine ? entry.RootIdentity : null,
                Protection = reason is not null && protection == ProtectionClass.None ? ProtectionClass.UntrustedFile : protection,
                Action = action
            });
        }
        cancellationToken.ThrowIfCancellationRequested();
        return new CleanupPlan(now, items.ToImmutable(), total, allocated, quarantineAllocated);
    }

    private static long? AddSize(long? total, long? bytes) =>
        total.HasValue && bytes is >= 0 && bytes <= long.MaxValue - total.Value ? total.Value + bytes : null;

    private static string? Rejection(CacheEntry entry, ProtectionClass protection, DateTimeOffset now)
    {
        if (entry.Location is not (CacheLocation.EdgeDefault or CacheLocation.ChromeDefault)) return "Unknown cache scope.";
        if (protection != ProtectionClass.None) return protection switch
        {
            ProtectionClass.Credentials => "Credential-bearing or identity data is protected.",
            ProtectionClass.PersonalData => "Personal content or history is protected.",
            ProtectionClass.ProfileState => "Browser profile state or shared cache container is protected.",
            ProtectionClass.RecoveryData => "Backup and recovery data is protected.",
            _ => "Outside the approved cache filename pattern."
        };
        if (entry.Check != CacheCheck.Verified)
            return entry.Check switch
            {
                CacheCheck.UnknownScope => "Local scope or resolved path could not be verified.",
                CacheCheck.Protected => "Protected, redirected or unsupported file attributes.",
                CacheCheck.DifferentOwner => "Owner differs from the current user.",
                CacheCheck.OwnershipUnknown => "Owner could not be verified.",
                CacheCheck.HardLink => "File has multiple hard links.",
                CacheCheck.AlternateStream => "Exclusive unnamed-stream evidence is unavailable.",
                CacheCheck.InUse => "File is open or locked.",
                CacheCheck.Changed => "File metadata changed during inspection.",
                CacheCheck.Missing => "File disappeared during inspection.",
                CacheCheck.Recent => "Modified within 14 days or timestamp is in the future.",
                CacheCheck.InvalidFormat => "The file did not match the reviewed browser cache framing.",
                _ => "File metadata could not be accessed or verified."
            };
        if (string.IsNullOrWhiteSpace(entry.Identity) || entry.LogicalBytes is null or < 0 || entry.LastWrite is null)
            return "Required identity, age or length evidence is unavailable.";
        if (now - entry.LastWrite.Value < MinimumAge) return "Modified within 14 days or timestamp is in the future.";
        return null;
    }
}
