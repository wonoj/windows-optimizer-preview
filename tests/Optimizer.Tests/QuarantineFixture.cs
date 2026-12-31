using System.Collections.Immutable;
using Optimizer.Core;

internal sealed class QuarantineFixture : IQuarantineStore, IQuarantineSession
{
    private readonly Dictionary<string, PreviewItem> _original;
    private readonly Dictionary<Guid, PreviewItem> _stored = [];
    private int _open;

    internal QuarantineFixture(CleanupPlan plan) =>
        _original = plan.Items.Where(item => item.Action == PlanAction.Quarantine).ToDictionary(item => item.Label);

    internal List<QuarantineRecord> Journal { get; } = [];
    internal bool FailNextPrepared { get; set; }
    internal bool FailNextFinal { get; set; }
    internal bool Collision { get; set; }
    internal Action? AfterPendingSave { get; set; }
    internal int MoveCalls { get; private set; }
    internal bool OnShelf(Guid receipt) => _stored.ContainsKey(receipt);
    internal bool HasOriginal(PreviewItem item) => _original.TryGetValue(item.Label, out var existing) && existing == item;
    internal void ReplaceOriginal(PreviewItem replacement) => _original[replacement.Label] = replacement;

    public IQuarantineSession? TryOpen() => Interlocked.Exchange(ref _open, 1) == 0 ? this : null;
    public void Dispose() => Interlocked.Exchange(ref _open, 0);

    public ImmutableArray<QuarantineRecord> Records() => [..Journal];

    public void Save(QuarantineRecord record)
    {
        if (record.State is QuarantineState.Prepared or QuarantineState.Restoring)
        {
            if (FailNextPrepared)
            {
                FailNextPrepared = false;
                throw new IOException("Fixture could not persist intent.");
            }
        }
        else if (FailNextFinal)
        {
            FailNextFinal = false;
            throw new IOException("Fixture interrupted final journal commit.");
        }
        var index = Journal.FindIndex(previous => previous.Receipt == record.Receipt);
        if (index < 0) Journal.Add(record);
        else Journal[index] = record;
        if (record.State is QuarantineState.Prepared or QuarantineState.Restoring) AfterPendingSave?.Invoke();
    }

    public ItemState Move(QuarantineRecord transaction, MoveDirection direction, MovePermit permit, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        MoveCalls++;
        if (!Journal.Contains(transaction)) throw new IOException("Unsafe fixture operation without durable intent.");
        var item = transaction.Item;
        if (direction == MoveDirection.ToQuarantine)
        {
            if (!HasOriginal(item)) return ItemState.Changed;
            if (!_stored.TryAdd(transaction.Receipt, item)) return ItemState.Collision;
            _original.Remove(item.Label);
        }
        else
        {
            if (Collision || _original.ContainsKey(item.Label)) return ItemState.Collision;
            if (!_stored.TryGetValue(transaction.Receipt, out var stored) || stored != item) return ItemState.Changed;
            _original.Add(item.Label, stored);
            _stored.Remove(transaction.Receipt);
        }
        return ItemState.Verified;
    }

    public VerifiedLocation Verify(QuarantineRecord record)
    {
        var original = HasOriginal(record.Item);
        var stored = _stored.TryGetValue(record.Receipt, out var item) && item == record.Item;
        if (original == stored) return VerifiedLocation.Unknown;
        return stored ? VerifiedLocation.Quarantine : VerifiedLocation.Original;
    }
}
