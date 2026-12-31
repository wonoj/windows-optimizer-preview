using System.Collections.Immutable;

namespace Optimizer.Core;

public enum ItemState { Previewed, Excluded, Denied, Locked, Missing, Changed, Error, Verified, Stopped, NotSelected, BudgetExceeded, NeedsRecovery, Restored, Collision, Purged }

public sealed record ItemOutcome(int Id, ItemState State, string Detail);

public sealed record CleanupAudit(ImmutableArray<ItemOutcome> Items, long? ObservedFreeSpaceChange, string Summary)
{
    public static CleanupAudit Preview(CleanupPlan plan) => new(
        plan.Items.Select(item => new ItemOutcome(item.Id, item.Candidate ? ItemState.Previewed : ItemState.Excluded,
            item.Reason)).ToImmutableArray(),
        null, "0 actions executed. Reclaimed bytes and post-action performance are unmeasured.");
}

internal sealed record CleanupApproval(Guid PlanId, DateTimeOffset GrantedAt, ImmutableArray<int> SelectedIds);

// Implementations must recheck identity, scope and approval at the atomic operation boundary.
internal interface IGuardedAction
{
    ItemState ApplyAndVerify(PreviewItem item, CancellationToken cancellationToken);
}

internal static class GuardedActions
{
    internal static HashSet<int>? ApprovedSelection(CleanupPlan plan, CleanupApproval? approval,
        TimeProvider clock, CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        if (approval is null || approval.PlanId != plan.Id || approval.SelectedIds.IsDefaultOrEmpty
            || approval.GrantedAt < plan.CreatedAt || approval.GrantedAt > now
            || now - plan.CreatedAt >= CleanupPlan.Lifetime || cancellationToken.IsCancellationRequested)
            return null;
        var selected = approval.SelectedIds.ToHashSet();
        return selected.Count == approval.SelectedIds.Length
            && plan.Items.Count(item => selected.Contains(item.Id) && item.Action == PlanAction.Quarantine
                && item.Candidate) == selected.Count ? selected : null;
    }

    internal static CleanupAudit Run(CleanupPlan plan, CleanupApproval? approval, IGuardedAction? adapter,
        TimeProvider clock, CancellationToken cancellationToken)
    {
        var approvedIds = adapter is null ? null : ApprovedSelection(plan, approval, clock, cancellationToken);
        var allowed = approvedIds is not null && plan.TryClaim();
        var stopped = false;
        var results = ImmutableArray.CreateBuilder<ItemOutcome>();
        foreach (var item in plan.Items)
        {
            if (!item.Candidate)
            {
                results.Add(new ItemOutcome(item.Id, ItemState.Excluded, item.Reason));
                continue;
            }
            if (!allowed)
            {
                results.Add(new ItemOutcome(item.Id, ItemState.Denied, "No current matching approval and supported adapter."));
                continue;
            }
            if (!approvedIds!.Contains(item.Id))
            {
                results.Add(new ItemOutcome(item.Id, ItemState.NotSelected, "Item was outside the approved selection."));
                continue;
            }
            var actionTime = clock.GetUtcNow();
            if (stopped || cancellationToken.IsCancellationRequested || actionTime < approval!.GrantedAt
                || actionTime - plan.CreatedAt >= CleanupPlan.Lifetime)
            {
                stopped = true;
                results.Add(new ItemOutcome(item.Id, ItemState.Stopped, "Execution stopped or plan expired."));
                continue;
            }

            ItemState state;
            try
            {
                state = adapter!.ApplyAndVerify(item, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                state = ItemState.Stopped;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                state = ItemState.Error;
            }
            if (state is not (ItemState.Verified or ItemState.Locked or ItemState.Missing
                or ItemState.Denied or ItemState.Changed or ItemState.Stopped or ItemState.BudgetExceeded
                or ItemState.NeedsRecovery or ItemState.Error or ItemState.Collision)) state = ItemState.Error;
            stopped = state is ItemState.Changed or ItemState.Error or ItemState.Stopped or ItemState.NeedsRecovery;
            var detail = state switch
            {
                ItemState.Verified => "Verified in quarantine. Restore requires separate approval.",
                ItemState.NeedsRecovery => "State could not be confirmed. Review the journal before continuing.",
                ItemState.BudgetExceeded => "Quarantine capacity or item limit reached.",
                ItemState.Collision => "Destination already exists. No overwrite is permitted.",
                _ => "Guarded operation outcome."
            };
            results.Add(new ItemOutcome(item.Id, state, detail));
        }
        return new CleanupAudit(results.ToImmutable(), null, "Per-item verification recorded. Storage change is unmeasured.");
    }
}
