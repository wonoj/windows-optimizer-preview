using System.Collections.Immutable;

namespace Optimizer.Core;

internal enum QuarantineState { Prepared, Quarantined, Restoring, Restored, Aborted, NeedsRecovery, Purging, Purged }
internal enum VerifiedLocation { Unknown, Original, Quarantine, Removed }
internal enum MoveDirection { ToQuarantine, ToOriginal }

internal sealed record QuarantineRecord(Guid Receipt, Guid PlanId, PreviewItem Item, DateTimeOffset At,
    QuarantineState State, Guid? LastRestoreApproval = null, DateTimeOffset? LastRestoreGrant = null, Guid? LastPurgeApproval = null,
    DateTimeOffset? LastPurgeGrant = null);
internal sealed record RestoreApproval(Guid Receipt, Guid Id, DateTimeOffset GrantedAt);
internal readonly record struct MovePermit(DateTimeOffset CreatedAt, DateTimeOffset GrantedAt)
{
    internal bool AllowsAt(DateTimeOffset now) =>
        now >= GrantedAt && GrantedAt >= CreatedAt && now - CreatedAt < CleanupPlan.Lifetime;
}

// A session serializes one trusted same-volume store; Save is atomic and durable before Move.
// Move must exclusively revalidate scope, file/parent identity, metadata, approved target policy
// and destination nonexistence at the operation boundary. It must never copy, overwrite or delete.
internal interface IQuarantineSession : IDisposable
{
    ImmutableArray<QuarantineRecord> Records();
    void Save(QuarantineRecord record);
    ItemState Move(QuarantineRecord record, MoveDirection direction, MovePermit permit, CancellationToken token);
    VerifiedLocation Verify(QuarantineRecord record);
}

internal interface IQuarantineStore
{
    IQuarantineSession? TryOpen();
}

internal sealed class QuarantineEngine(IQuarantineStore store, TimeProvider clock)
{
    internal const long AllocationLimit = 64L * 1024 * 1024;
    internal const int RecordLimit = 256;
    internal static TimeSpan ReviewAfter => TimeSpan.FromDays(7);

    internal CleanupAudit Execute(CleanupPlan plan, CleanupApproval? approval, CancellationToken token)
    {
        if (approval is null || GuardedActions.ApprovedSelection(plan, approval, clock, token) is null)
            return GuardedActions.Run(plan, approval, null, clock, token);
        try
        {
            using var session = store.TryOpen();
            if (session is null) return GuardedActions.Run(plan, approval, null, clock, token);
            var ledger = ValidRecords(session);
            if (ledger is null || ledger.Value.Any(entry => IsPending(entry.State)))
                return GuardedActions.Run(plan, approval, null, clock, token) with
                {
                    Summary = "Resolve outstanding quarantine records before executing another plan."
                };
            return GuardedActions.Run(plan, approval, new QuarantineAction(session, ledger.Value, clock, plan.Id,
                new MovePermit(plan.CreatedAt, approval.GrantedAt)), clock, token);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return GuardedActions.Run(plan, approval, null, clock, token) with
            {
                Summary = "Journal was unavailable. Review recovery status before retrying."
            };
        }
    }

    internal ItemState Restore(RestoreApproval approval, CancellationToken token)
    {
        if (approval.Id == Guid.Empty || approval.Receipt == Guid.Empty || !IsCurrent(approval.GrantedAt) || token.IsCancellationRequested) return ItemState.Denied;
        try
        {
            using var session = store.TryOpen();
            var ledger = session is null ? null : ValidRecords(session);
            if (ledger is null || ledger.Value.Any(entry => IsPending(entry.State))) return ItemState.NeedsRecovery;
            var record = ledger.Value.SingleOrDefault(entry => entry.Receipt == approval.Receipt);
            if (record is not { State: QuarantineState.Quarantined } || record.LastRestoreApproval == approval.Id
                || approval.GrantedAt <= record.LastRestoreGrant || !IsCurrent(approval.GrantedAt) || token.IsCancellationRequested) return ItemState.Denied;
            return Apply(session!, record with
            {
                State = QuarantineState.Restoring, LastRestoreApproval = approval.Id, LastRestoreGrant = approval.GrantedAt,
                LastPurgeApproval = null
            }, MoveDirection.ToOriginal, new MovePermit(approval.GrantedAt, approval.GrantedAt), clock, token).Outcome;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return ItemState.NeedsRecovery;
        }
    }

    internal ImmutableArray<QuarantineRecord>? Reconcile(CancellationToken token)
    {
        try
        {
            using var session = store.TryOpen();
            var ledger = session is null ? null : ValidRecords(session);
            if (session is null || ledger is null) return null;
            foreach (var record in ledger.Value)
            {
                token.ThrowIfCancellationRequested();
                if (!IsPending(record.State)) continue;
                var location = session.Verify(record);
                var state = record.LastPurgeApproval.HasValue ? StatusAfterPurge(location)
                    : StatusAt(location, record.LastRestoreApproval.HasValue);
                session.Save(record with { State = state });
            }
            return ValidRecords(session);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal bool IsReviewDue(QuarantineRecord record) =>
        record.State == QuarantineState.Quarantined && clock.GetUtcNow() - record.At >= ReviewAfter;

    private bool IsCurrent(DateTimeOffset granted)
    {
        var now = clock.GetUtcNow();
        return granted <= now && now - granted < CleanupPlan.Lifetime;
    }

    internal static ImmutableArray<QuarantineRecord>? ValidRecords(IQuarantineSession session)
    {
        var records = session.Records();
        if (records.IsDefault || records.Length > RecordLimit || records.Any(entry => entry?.Item is null) ||
            records.Select(entry => entry.Receipt).Distinct().Count() != records.Length ||
            records.Select(entry => (entry.PlanId, entry.Item.Id)).Distinct().Count() != records.Length ||
            records.Any(entry => entry.Receipt == Guid.Empty || entry.PlanId == Guid.Empty || !Enum.IsDefined(entry.State)
                || !IsValidTarget(entry.Item))) return null;
        return records;
    }

    internal static bool IsPending(QuarantineState state) =>
        state is QuarantineState.Prepared or QuarantineState.Restoring or QuarantineState.NeedsRecovery or QuarantineState.Purging;

    private static bool IsValidTarget(PreviewItem item) =>
        item is { Id: > 0, Candidate: true, Action: PlanAction.Quarantine, Protection: ProtectionClass.None,
            LastWrite: not null, AllocatedBytes: > 0, LogicalBytes: > 0 }
        && (item.Location switch
        {
            CacheLocation.OptimizerScratch => OptimizerScratchPolicy.IsTarget(item),
            CacheLocation.DownloadArchive => DownloadArchivePolicy.IsTarget(item),
            CacheLocation.EdgeDefault or CacheLocation.ChromeDefault =>
                item.LogicalBytes >= 49 && CleanupPolicy.IsFramedName(item.Label),
            _ => false
        })
        && !string.IsNullOrWhiteSpace(item.Identity) && !string.IsNullOrWhiteSpace(item.RootIdentity);

    private static QuarantineState StatusAt(VerifiedLocation location, bool restoring) => location switch
    {
        VerifiedLocation.Quarantine => QuarantineState.Quarantined,
        VerifiedLocation.Original => restoring ? QuarantineState.Restored : QuarantineState.Aborted,
        _ => QuarantineState.NeedsRecovery
    };

    internal static QuarantineState StatusAfterPurge(VerifiedLocation location) => location switch
    {
        VerifiedLocation.Quarantine => QuarantineState.Quarantined,
        VerifiedLocation.Removed => QuarantineState.Purged,
        _ => QuarantineState.NeedsRecovery
    };

    private static (ItemState Outcome, QuarantineState State) Apply(IQuarantineSession session, QuarantineRecord pending,
        MoveDirection direction, MovePermit permit, TimeProvider clock, CancellationToken token)
    {
        try
        {
            // Persist intent before crossing the mutation boundary. Observation resolves ambiguous failures.
            session.Save(pending);
            ItemState attempted;
            try
            {
                token.ThrowIfCancellationRequested();
                attempted = permit.AllowsAt(clock.GetUtcNow()) ? session.Move(pending, direction, permit, token) : ItemState.Stopped;
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { attempted = ItemState.Stopped; }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { attempted = ItemState.Error; }
            var restoring = direction == MoveDirection.ToOriginal;
            var state = StatusAt(session.Verify(pending), restoring);
            session.Save(pending with { State = state });
            if (state == QuarantineState.NeedsRecovery) return (ItemState.NeedsRecovery, state);
            if (restoring && state == QuarantineState.Restored) return (ItemState.Restored, state);
            if (!restoring && state == QuarantineState.Quarantined) return (ItemState.Verified, state);
            return (attempted == ItemState.Verified ? ItemState.Error : attempted, state);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return (ItemState.NeedsRecovery, QuarantineState.NeedsRecovery);
        }
    }

    private sealed class QuarantineAction(IQuarantineSession session, ImmutableArray<QuarantineRecord> ledger,
        TimeProvider clock, Guid planId, MovePermit permit) : IGuardedAction
    {
        private int _recordCount = ledger.Length;
        private long _remaining = Remaining(ledger);

        public ItemState ApplyAndVerify(PreviewItem item, CancellationToken cancellationToken)
        {
            if (!IsValidTarget(item) || ledger.Any(entry => entry.PlanId == planId && entry.Item.Id == item.Id))
                return ItemState.Denied;
            var allocated = item.AllocatedBytes!.Value;
            if (_recordCount >= RecordLimit || allocated > _remaining) return ItemState.BudgetExceeded;
            if (ledger.Any(entry => entry.State == QuarantineState.Quarantined && entry.Item.Identity == item.Identity))
                return ItemState.Denied;
            var record = new QuarantineRecord(Guid.NewGuid(), planId, item, clock.GetUtcNow(), QuarantineState.Prepared);
            var (outcome, state) = Apply(session, record, MoveDirection.ToQuarantine, permit, clock, cancellationToken);
            _recordCount++;
            if (state != QuarantineState.Aborted) _remaining -= allocated;
            return outcome;
        }

        private static long Remaining(ImmutableArray<QuarantineRecord> records)
        {
            var remaining = AllocationLimit;
            foreach (var record in records)
            {
                if (record.State is QuarantineState.Restored or QuarantineState.Aborted or QuarantineState.Purged) continue;
                var allocated = record.Item.AllocatedBytes!.Value;
                if (allocated > remaining) return 0;
                remaining -= allocated;
            }
            return remaining;
        }
    }
}
