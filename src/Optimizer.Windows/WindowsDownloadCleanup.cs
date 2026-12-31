using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using Optimizer.Core;

namespace Optimizer.Windows;

internal sealed record ArchiveRemovalResult(ItemState State, long? ReleasedAllocation, long? ObservedFreeSpaceDelta,
    TimeSpan OperationTime);

internal sealed class WindowsDownloadCleanup
{
    private readonly WindowsQuarantineStore _store;
    private readonly QuarantineEngine _engine;

    internal WindowsDownloadCleanup(Action<QuarantineCheckpoint>? checkpoint = null)
    {
        _store = new WindowsQuarantineStore(TimeProvider.System, checkpoint, archives: true);
        _engine = new QuarantineEngine(_store, TimeProvider.System);
    }

    internal CleanupPlan Preview(CancellationToken token = default) => _store.Preview(token);

    internal CleanupAudit Quarantine(CleanupPlan plan, CleanupApproval? approval, CancellationToken token = default)
    {
        if (GuardedActions.ApprovedSelection(plan, approval, TimeProvider.System, token) is null)
            return GuardedActions.Run(plan, approval, null, TimeProvider.System, token);
        try { _store.EnsureStorage(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return GuardedActions.Run(plan, approval, null, TimeProvider.System, token);
        }
        var before = _store.FreeSpace();
        return _engine.Execute(plan, approval, token) with { ObservedFreeSpaceChange = Delta(before, _store.FreeSpace()) };
    }

    internal ImmutableArray<QuarantineRecord>? Reconcile() => _engine.Reconcile(default);

    internal ItemState Restore(RestoreApproval approval) => _engine.Restore(approval, default);

    internal ArchiveRemovalResult Remove(ArchivePurgeApproval approval, CancellationToken token = default)
    {
        var before = _store.FreeSpace();
        var timer = Stopwatch.StartNew();
        var (state, freed) = _store.PurgeArchive(approval, token);
        timer.Stop();
        return new ArchiveRemovalResult(state, freed, Delta(before, _store.FreeSpace()), timer.Elapsed);
    }

    private static long? Delta((string Volume, uint Serial, long Bytes)? before, (string Volume, uint Serial, long Bytes)? after) =>
        before is { } a && after is { } b && a.Volume == b.Volume && a.Serial == b.Serial ? b.Bytes - a.Bytes : null;
}
