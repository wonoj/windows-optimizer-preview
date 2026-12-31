using System.Collections.Immutable;
using Optimizer.Core;

namespace Optimizer.Windows;

internal sealed class WindowsScratchCleanup
{
    private readonly WindowsQuarantineStore _store;
    private readonly QuarantineEngine _engine;

    internal WindowsScratchCleanup(Action<QuarantineCheckpoint>? checkpoint = null)
    {
        _store = new WindowsQuarantineStore(TimeProvider.System, checkpoint);
        _engine = new QuarantineEngine(_store, TimeProvider.System);
    }

    internal CleanupPlan Preview(CancellationToken token = default) => _store.Preview(token);

    internal CleanupAudit Execute(CleanupPlan plan, CleanupApproval? approval, CancellationToken token = default) =>
        _engine.Execute(plan, approval, token);

    internal ImmutableArray<QuarantineRecord>? Reconcile(CancellationToken token = default) => _engine.Reconcile(token);

    internal ItemState Restore(RestoreApproval approval, CancellationToken token = default) => _engine.Restore(approval, token);
}
