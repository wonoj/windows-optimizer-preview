using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;
using Optimizer.Core;

// Portable integration fixture only. A fresh test-owned directory has one known file and no other actors.
internal sealed class DisposableQuarantineStore(DirectoryInfo sandbox, PreviewItem expected, TimeProvider clock) : IQuarantineStore
{
    internal string Original => Path.Combine(sandbox.FullName, expected.Label);

    public IQuarantineSession? TryOpen() => new Session(sandbox, expected, clock, Original);

    private sealed class Session(DirectoryInfo sandbox, PreviewItem expected, TimeProvider clock, string original)
        : IQuarantineSession
    {
        private string Journal => Path.Combine(sandbox.FullName, "journal.json");
        private string Shelf(Guid receipt) => Path.Combine(sandbox.FullName, $"fixture-{receipt:N}");

        public ImmutableArray<QuarantineRecord> Records() => File.Exists(Journal)
            ? JsonSerializer.Deserialize<ImmutableArray<QuarantineRecord>>(File.ReadAllBytes(Journal)) : [];

        public void Save(QuarantineRecord record)
        {
            var existing = Records();
            var updated = existing.Where(item => item.Receipt != record.Receipt).Append(record).ToImmutableArray();
            var staging = Path.Combine(sandbox.FullName, "journal.pending");
            using (var output = File.Create(staging))
            {
                JsonSerializer.Serialize(output, updated);
                output.Flush(flushToDisk: true);
            }
            File.Move(staging, Journal, overwrite: true);
        }

        public ItemState Move(QuarantineRecord record, MoveDirection direction, MovePermit permit, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (record.Item != expected || !permit.AllowsAt(clock.GetUtcNow())) return ItemState.Denied;
            var source = direction == MoveDirection.ToQuarantine ? original : Shelf(record.Receipt);
            var destination = direction == MoveDirection.ToQuarantine ? Shelf(record.Receipt) : original;
            if (File.Exists(destination) || Directory.Exists(destination)) return ItemState.Collision;
            if (!Matches(source)) return ItemState.Changed;
            File.Move(source, destination, overwrite: false);
            return ItemState.Verified;
        }

        public VerifiedLocation Verify(QuarantineRecord record)
        {
            if (record.Item != expected) return VerifiedLocation.Unknown;
            var atOriginal = Matches(original);
            var atShelf = Matches(Shelf(record.Receipt));
            return atOriginal == atShelf ? VerifiedLocation.Unknown
                : atOriginal ? VerifiedLocation.Original : VerifiedLocation.Quarantine;
        }

        private bool Matches(string path)
        {
            var candidate = new FileInfo(path);
            if (!candidate.Exists || candidate.LinkTarget is not null || candidate.Length != expected.LogicalBytes) return false;
            using var input = candidate.OpenRead();
            return Convert.ToHexString(SHA256.HashData(input)) == expected.Identity;
        }

        public void Dispose() { }
    }
}
