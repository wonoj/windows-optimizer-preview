using System.Globalization;
using System.Reflection;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using Optimizer.Core;

namespace Optimizer.Windows;

public partial class MainWindow : Window
{
    private readonly ScanService _scanner;
    private readonly WindowsDownloadCleanup _archives = new();
    private readonly WindowsScratchCleanup _scratch = new();
    private CancellationTokenSource? _current;
    private ScanReport? _latest;
    private ScanReport? _baseline;

    internal MainWindow(ScanService scanner)
    {
        _scanner = scanner;
        InitializeComponent();
        var nativeScope = CleanupEnvironment.AllowsMutation();
#if QUALIFY_NATIVE_QUARANTINE
        if (!nativeScope)
#endif
            ScratchButton.Visibility = RestoreButton.Visibility = ScratchStatus.Visibility = Visibility.Collapsed;
#if QUALIFY_DOWNLOAD_ARCHIVES
        if (!nativeScope)
#endif
            DownloadActions.Visibility = DownloadStatus.Visibility = Visibility.Collapsed;
        Closed += (_, _) => _current?.Cancel();
    }

    private async void StartScan(object sender, RoutedEventArgs e) => await ScanOnceAsync();
    private void CancelScan(object sender, RoutedEventArgs e) => RequestScanCancellation();

    internal bool ShowsMutationControls => ScratchButton.Visibility == Visibility.Visible
        || DownloadActions.Visibility == Visibility.Visible;

    internal void RequestScanCancellation()
    {
        CancelButton.IsEnabled = false;
        Status.Text = "Cancelling scan…";
        _current?.Cancel();
    }

    internal async Task<ScanReport?> ScanOnceAsync()
    {
        if (_current is not null) return null;
        using var cancellation = new CancellationTokenSource();
        _current = cancellation;
        ScanButton.IsEnabled = false;
        CancelButton.IsEnabled = true;
        Busy.Visibility = Visibility.Visible;
        Status.Text = "Sampling system metrics, then checking cache metadata…";
        try
        {
            var report = await Task.Run(() => _scanner.ScanAsync(cancellation.Token));
            cancellation.Token.ThrowIfCancellationRequested();
            _latest = report;
            Render(report);
            BaselineButton.IsEnabled = true;
            Status.Text = $"Scan completed in {report.Elapsed.TotalSeconds:F1}s. Open Cleanup plan or Report for details.";
            return report;
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            Status.Text = "Scan cancelled. Any previously completed result is still displayed.";
        }
        catch (Exception exception)
        {
            Status.Text = $"Scan failed ({exception.GetType().Name}). Any previously completed result is still displayed.";
        }
        finally
        {
            _current = null;
            Busy.Visibility = Visibility.Collapsed;
            ScanButton.IsEnabled = true;
            CancelButton.IsEnabled = false;
        }
        return null;
    }

    private void Render(ScanReport report)
    {
        Findings.ItemsSource = report.Findings.Select(finding => new
        {
            Title = $"{finding.Area} · {StatusText(finding.Status)}",
            finding.Evidence,
            finding.Context,
            finding.Guidance
        }).ToArray();
        Capacity.Text = report.System.Volume is { } volume
            ? $"System volume {volume.Name}   {Bytes(volume.AvailableBytes)} available / {Bytes(volume.TotalBytes)} total"
            : "System-volume capacity unavailable.";
        DiagnosticNotes.Text = "Short-window signals suggest where to investigate. " + string.Join(" ", report.System.Notes);
        Metrics.ItemsSource = report.System.Samples.Select(sample => new
        {
            At = sample.At.LocalDateTime.ToString("HH:mm:ss", CultureInfo.CurrentCulture),
            Cpu = Percent(sample.CpuPercent),
            Physical = $"{PageBytes(sample.AvailableBytes)} / {PageBytes(sample.PhysicalBytes)}",
            Commit = $"{PageBytes(sample.CommitBytes)} / {PageBytes(sample.CommitLimitBytes)}",
            Read = Disk(sample.ReadMilliseconds, sample.ReadsPerSecond),
            Write = Disk(sample.WriteMilliseconds, sample.WritesPerSecond),
            Queue = Number(sample.RunnableThreads),
            Paging = Number(sample.PagesInputPerSecond)
        }).ToArray();
        Processes.ItemsSource = report.System.Processes.Select(process => new
        {
            process.Id,
            process.Name,
            Cpu = Percent(process.CpuPercent),
            CpuValue = process.CpuPercent,
            WorkingSetValue = process.WorkingSetBytes,
            WorkingSet = Bytes(process.WorkingSetBytes)
        }).ToArray();
        ApplicationSummary.Text = $"{report.AppReviews.Length} inventory entries · " +
            $"{report.AppReviews.Count(row => row.ReviewSuggested)} suggestions. App usage and removal safety are unknown.";
        UpdateAppRows();
        PreviewSummary.Text = $"{report.Cache.Scope}. {report.Cache.Coverage}\n" +
            $"{report.Plan.Items.Count(item => item.Action == PlanAction.Quarantine)} quarantine plan entries · " +
            $"{report.Plan.Items.Count(item => item.Action == PlanAction.ReviewOnly)} review-only · " +
            $"plan allocation {Bytes(report.Plan.QuarantineAllocatedBytes)}. All candidates: {Bytes(report.Plan.LogicalBytes)} logical / " +
            $"{Bytes(report.Plan.AllocatedBytes)} allocated. Browser cache cleanup is disabled.";
        RecoverySummary.Text = RecycleBinText(report.System.RecycleBin);
        UpdatePlanRows();
        UpdateComparison();
    }

    private async void QuarantineScratch(object sender, RoutedEventArgs e)
    {
        if (!CleanupEnvironment.AllowsMutation() || ScratchButton.Visibility != Visibility.Visible) return;
        await RunScratchAction(async () =>
        {
            var plan = await Task.Run(() => _scratch.Preview());
            if (plan.Items.FirstOrDefault() is not { } item)
                return "No verified optimizer scratch record is available.";
            if (MessageBox.Show(this,
                $"Move optimizer scratch record {item.Label} to same-volume quarantine? "
                + "This preserves the record for a separately approved restore.",
                "Approve scratch quarantine", MessageBoxButton.YesNo, MessageBoxImage.Question,
                MessageBoxResult.No) != MessageBoxResult.Yes) return "Quarantine cancelled.";
            var approval = new CleanupApproval(plan.Id, DateTimeOffset.UtcNow, [item.Id]);
            var audit = await Task.Run(() => _scratch.Execute(plan, approval));
            var outcome = audit.Items.Single(result => result.Id == item.Id);
            return $"{outcome.State}: {outcome.Detail}";
        });
    }

    private async void RestoreScratch(object sender, RoutedEventArgs e)
    {
        if (!CleanupEnvironment.AllowsMutation() || RestoreButton.Visibility != Visibility.Visible) return;
        await RunScratchAction(async () =>
        {
            var records = await Task.Run(() => _scratch.Reconcile());
            if (records is null || records.Value.Any(record => record.State is QuarantineState.Prepared
                or QuarantineState.Restoring or QuarantineState.NeedsRecovery))
                return "No verified recovery state is available. Existing data is preserved.";
            var pending = records.Value.FirstOrDefault(record => record.State == QuarantineState.Quarantined);
            if (pending is null) return "No quarantined optimizer scratch record is available.";
            if (MessageBox.Show(this,
                $"Restore optimizer scratch record {pending.Item.Label} from receipt {pending.Receipt:N}? "
                + "An existing destination is preserved.",
                "Approve scratch restore", MessageBoxButton.YesNo, MessageBoxImage.Question,
                MessageBoxResult.No) != MessageBoxResult.Yes) return "Restore cancelled.";
            var approval = new RestoreApproval(pending.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow);
            var outcome = await Task.Run(() => _scratch.Restore(approval));
            return $"Restore result: {outcome}.";
        });
    }

    private async Task RunScratchAction(Func<Task<string>> action)
    {
        ScratchButton.IsEnabled = RestoreButton.IsEnabled = false;
        try { ScratchStatus.Text = await action(); }
        catch (Exception error) when (error is System.IO.IOException or UnauthorizedAccessException
            or System.Security.SecurityException)
        {
            ScratchStatus.Text = "Scratch storage could not be verified. Review the recovery state before retrying.";
        }
        finally { ScratchButton.IsEnabled = RestoreButton.IsEnabled = true; }
    }

    private async void ReviewDownload(object sender, RoutedEventArgs e) => await RunDownloadAction(async () =>
    {
        var plan = await Task.Run(() => _archives.Preview());
        if (plan.Items.FirstOrDefault() is not { } item) return "No verified duplicate ZIP was found in default Downloads.";
        var retained = DownloadArchivePolicy.RetainedName(item.Label);
        if (!ConfirmDownload($"Quarantine {item.Label} ({Bytes(item.LogicalBytes)})? Keep {retained} in Downloads. "
            + "Same-volume quarantine preserves the bytes and does not reclaim the file allocation."))
            return "Quarantine cancelled.";
        var approval = new CleanupApproval(plan.Id, DateTimeOffset.UtcNow, [item.Id]);
        var audit = await Task.Run(() => _archives.Quarantine(plan, approval));
        var result = audit.Items.Single(row => row.Id == item.Id);
        return $"{result.State}. Volume free-space change: {SignedBytes(audit.ObservedFreeSpaceChange)}.";
    });

    private async void RestoreDownload(object sender, RoutedEventArgs e) => await RunDownloadAction(async () =>
    {
        var record = await FindDownloadReceipt();
        if (record is null) return "No verified recovery receipt is available.";
        if (!ConfirmDownload($"Restore {record.Item.Label} to Downloads? Existing files are preserved."))
            return "Restore cancelled.";
        var approval = new RestoreApproval(record.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow);
        var result = await Task.Run(() => _archives.Restore(approval));
        return $"Restore result: {result}.";
    });

    private async void RemoveDownload(object sender, RoutedEventArgs e) => await RunDownloadAction(async () =>
    {
        var record = await FindDownloadReceipt();
        if (record is null) return "No verified removal receipt is available.";
        var retained = DownloadArchivePolicy.RetainedName(record.Item.Label);
        if (!ConfirmDownload($"Permanently remove quarantined {record.Item.Label}? "
            + $"The app will reverify and retain {retained}. The removed copy cannot be restored from quarantine."))
            return "Removal cancelled.";
        var approval = new ArchivePurgeApproval(record.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow);
        var result = await Task.Run(() => _archives.Remove(approval));
        return $"{result.State}. Removed NTFS allocation: {Bytes(result.ReleasedAllocation)}. "
            + $"Observed volume free-space change: {SignedBytes(result.ObservedFreeSpaceDelta)}. "
            + $"Removal took {result.OperationTime.TotalMilliseconds:F0} ms. Compare matched scans for system performance.";
    });

    private async Task<QuarantineRecord?> FindDownloadReceipt()
    {
        var records = await Task.Run(_archives.Reconcile);
        return records is null || records.Value.Any(row => QuarantineEngine.IsPending(row.State))
            ? null : records.Value.FirstOrDefault(row => row.State == QuarantineState.Quarantined);
    }

    private bool ConfirmDownload(string text) => MessageBox.Show(this, text, "Approve duplicate ZIP action",
        MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;

    private async Task RunDownloadAction(Func<Task<string>> action)
    {
        if (!CleanupEnvironment.AllowsMutation() || DownloadActions.Visibility != Visibility.Visible) return;
        DownloadActions.IsEnabled = false;
        try { DownloadStatus.Text = await action(); }
        catch (Exception error) when (error is System.IO.IOException or UnauthorizedAccessException
            or System.Security.SecurityException)
        {
            DownloadStatus.Text = "Downloads or quarantine could not be verified.";
        }
        finally { DownloadActions.IsEnabled = true; }
    }

    private static string SignedBytes(long? bytes) => bytes is { } value
        ? (value > 0 ? "+" : value < 0 ? "−" : string.Empty) + Bytes(Math.Abs(value)) : "Unavailable";

    private void PlanFilterChanged(object sender, SelectionChangedEventArgs e) => UpdatePlanRows();

    private void UpdatePlanRows()
    {
        if (_latest is null) return;
        var filter = PlanFilter.SelectedIndex switch
        {
            1 => PlanAction.Quarantine,
            2 => PlanAction.ReviewOnly,
            3 => PlanAction.Excluded,
            _ => (PlanAction?)null
        };
        Preview.ItemsSource = _latest.Plan.Items.Where(item => filter is null || filter == item.Action)
            .Select(item => new PreviewRow(item.Label, CleanupPolicy.LocationName(item.Location),
                item.Action switch
                {
                    PlanAction.Quarantine => "Quarantine plan",
                    PlanAction.ReviewOnly => "Review only",
                    _ => "Excluded"
                }, Bytes(item.LogicalBytes), Bytes(item.AllocatedBytes), item.Reason, item.Rule, item.Protection, item.LogicalBytes, item.AllocatedBytes,
                item.LastWrite?.LocalDateTime.ToString("g", CultureInfo.CurrentCulture) ?? "Unavailable")).ToArray();
        if (Preview.Items.Count == 0) PreviewDetail.Text = "No items match this filter.";
    }

    private void AppFilterChanged(object sender, RoutedEventArgs e) => UpdateAppRows();

    private void UpdateAppRows()
    {
        if (_latest is null) return;
        Applications.ItemsSource = _latest.AppReviews.Where(row => ReviewApps.IsChecked != true || row.ReviewSuggested)
            .Select(row => new AppRow(row.Name, Bytes(row.EstimatedBytes), row)).ToArray();
        if (Applications.Items.Count == 0) AppDetail.Text = "No entries match this filter.";
    }

    private void AppSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (AppDetail is null) return;
        AppDetail.Text = Applications.SelectedItem is AppRow row
            ? $"{row.Name} · {row.Review.Sources}\n{row.Review.Evidence}"
            : "Select an entry to see its inventory evidence.";
    }

    private void SetBaseline(object sender, RoutedEventArgs e) => MarkBaseline();

    internal void MarkBaseline()
    {
        _baseline = _latest;
        UpdateComparison();
    }

    private void ClearBaseline(object sender, RoutedEventArgs e)
    {
        _baseline = null;
        UpdateComparison();
    }

    private void UpdateComparison()
    {
        if (_latest is null) return;
        ClearButton.IsEnabled = _baseline is not null;
        var comparison = _baseline is not null && _baseline != _latest ? ScanComparison.Between(_baseline, _latest) : null;
        ComparisonSummary.Text = comparison is not null
            ? $"Baseline {comparison.Before.LocalDateTime:g} → follow-up {comparison.After.LocalDateTime:g}\n" +
              $"Observed free-space difference: {ByteDelta(comparison.FreeSpaceDelta)}. Review workload context before interpreting differences."
            : _baseline is not null ? $"Baseline saved in this session at {_baseline.StartedAt.LocalDateTime:g}. Repeat the workload and scan again."
            : "Set a baseline, repeat the same workload and run Scan again. Windows performance varies with workload.";
        ComparisonRows.ItemsSource = comparison?.Metrics.Select(row => new
        {
            row.Metric,
            Before = MetricValue(row.Before, row.Unit),
            After = MetricValue(row.After, row.Unit),
            BeforeValue = row.Before,
            AfterValue = row.After,
            DeltaValue = row.Delta,
            Delta = MetricDelta(row),
            Context = $"{row.BeforeSamples}/{row.AfterSamples} valid. {row.Context}"
        }).ToArray();
        ReportText.Text = FormatReport(_latest, comparison);
    }

    private void PreviewSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (PreviewDetail is null) return;
        var count = Preview.SelectedItems.Count;
        PreviewDetail.Text = count > 1
            ? $"{count} highlighted entries · {Preview.SelectedItems.OfType<PreviewRow>().Count(item => item.State == "Quarantine plan")} in quarantine plan. Browser cache execution is disabled."
            : Preview.SelectedItem is PreviewRow row
                ? $"{row.Label} · {row.State} · {row.Rule} · {row.Protection}\n{row.Reason} Last modified: {row.Modified}. Browser cache execution is disabled."
                : "Select an item to inspect its evidence.";
    }

    internal bool HasRenderedReport(ScanReport report) =>
        IsVisible && Results.Items.Count == 5 && Findings.Items.Count == report.Findings.Length
        && Metrics.Items.Count == report.System.Samples.Length && Preview.Items.Count == report.Plan.Items.Length
        && Applications.Items.Count == report.AppReviews.Length
        && (_baseline is null || _baseline == report || ComparisonRows.Items.Count == 5)
        && ReportText.Text.Contains(report.Plan.Id.ToString(), StringComparison.Ordinal);

    private static string FormatReport(ScanReport report, ScanComparison? comparison)
    {
        var text = new StringBuilder();
        var version = typeof(MainWindow).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0];
        text.AppendLine($"Windows Optimizer {version} · {report.StartedAt:O}");
        var window = report.System.Samples.Length >= 2
            ? (report.System.Samples[^1].At - report.System.Samples[0].At).TotalSeconds
            : 0;
        text.AppendLine($"Plan {report.Plan.Id} · {report.Elapsed.TotalSeconds:F2}s total · {window:F2}s between first and last sample timestamps");
        foreach (var finding in report.Findings)
            text.AppendLine($"{finding.Area} · {StatusText(finding.Status)}. {finding.Evidence} {finding.Context} {finding.Guidance}");
        text.AppendLine();
        foreach (var note in report.System.Notes) text.AppendLine(note);
        text.AppendLine("If symptoms persist, check Device performance & health in Windows Security. For a suspected driver issue, review Device Manager and Windows Update history.");
        text.AppendLine();
        text.AppendLine($"{report.Cache.Scope} · {report.Cache.Coverage}");
        text.AppendLine($"Candidates: {report.Plan.Items.Count(item => item.Candidate)} · logical: {Bytes(report.Plan.LogicalBytes)} · allocated: {Bytes(report.Plan.AllocatedBytes)}");
        text.AppendLine($"Quarantine plan: {report.Plan.Items.Count(item => item.Action == PlanAction.Quarantine)} items, " +
            $"{Bytes(report.Plan.QuarantineAllocatedBytes)} allocated. Available-space change cannot be inferred from quarantine.");
        text.AppendLine(RecycleBinText(report.System.RecycleBin));
        text.AppendLine(report.Audit.Summary);
        foreach (var outcome in report.Audit.Items)
            text.AppendLine($"Item {outcome.Id} · {outcome.State} · {outcome.Detail}");
        if (comparison is not null)
        {
            text.AppendLine();
            text.AppendLine($"Observation comparison {comparison.Before:O} → {comparison.After:O}");
            text.AppendLine($"Free-space difference: {ByteDelta(comparison.FreeSpaceDelta)}.");
            foreach (var metric in comparison.Metrics)
                text.AppendLine($"{metric.Metric}: {MetricValue(metric.Before, metric.Unit)} → {MetricValue(metric.After, metric.Unit)}. " +
                    $"Difference {MetricDelta(metric)} ({metric.BeforeSamples}/{metric.AfterSamples} valid). {metric.Context}");
        }
        return text.ToString();
    }

    private static string StatusText(FindingStatus status) => status switch
    {
        FindingStatus.Pressure => "Repeated pressure signal",
        FindingStatus.Watch => "Review suggested",
        FindingStatus.NoSustainedSignal => "Signal below rule threshold",
        _ => "Insufficient evidence"
    };

    private static string RecycleBinText(RecycleBinReading? bin) => bin is null
        ? "System-volume Recycle Bin totals unavailable. Recovery data stays protected."
        : $"System-volume Recycle Bin: {bin.Items:N0} items · {Bytes(bin.LogicalBytes)}. Protected recovery data.";

    private static string MetricValue(double? value, string unit) => value is { } reading
        ? unit == "percentage points" ? Percent(reading) : $"{reading:F1} {unit}" : "Unavailable";

    private static string MetricDelta(MetricChange row) => row.Delta is { } value
        ? $"{value:+0.0;-0.0;0.0} {row.Unit}" : "Unavailable";

    private static string Number(double? number) => number?.ToString("F1", CultureInfo.CurrentCulture) ?? "Unavailable";
    private static string ByteDelta(long? bytes) => bytes is { } delta
        ? (delta < 0 ? "−" : delta > 0 ? "+" : "") + Bytes(Math.Abs(delta)) : "Unavailable";
    private static string Percent(double? value) => value is { } percent ? $"{percent:F1}%" : "Unavailable";
    private static string PageBytes(ulong? value) => value is <= long.MaxValue ? Bytes((long)value.Value) : "Unavailable";
    private static string Bytes(long? bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes.Value / (double)(1L << 30):F2} GiB",
        >= 1L << 20 => $"{bytes.Value / (double)(1L << 20):F2} MiB",
        >= 1L << 10 => $"{bytes.Value / (double)(1L << 10):F2} KiB",
        >= 0 => $"{bytes.Value:N0} B",
        _ => "Unavailable"
    };

    private static string Disk(double? ms, double? io) =>
        $"{(ms.HasValue ? $"{ms:F1} ms" : "—")} · {(io.HasValue ? $"{io:F1}/s" : "—")}";

    private sealed record PreviewRow(string Label, string Scope, string State, string Logical, string Allocated, string Reason,
        string Rule, ProtectionClass Protection, long? LogicalValue, long? AllocatedValue, string Modified);

    private sealed record AppRow(string Name, string Size, AppReview Review);
}
