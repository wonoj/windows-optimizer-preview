using System.Runtime.InteropServices;
using System.Windows;
using Optimizer.Core;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Optimizer.Windows;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.SequenceEqual(["--smoke-metrics"]))
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try
            {
                var scan = await new WindowsSystemReader().SampleAsync(timeout.Token);
                // Exit bits identify missing CPU, memory, volume, disk, and process evidence.
                var result = 0;
                if (scan.Samples.Count(sample => sample.CpuPercent.HasValue) < 3) result |= 1;
                if (scan.Samples.Count(sample => sample.PhysicalBytes > 0 && sample.AvailableBytes.HasValue
                    && sample.CommitLimitBytes > 0 && sample.CommitBytes.HasValue) < 3) result |= 2;
                if (scan.Volume is not { TotalBytes: > 0, AvailableBytes: >= 0 }) result |= 4;
                if (scan.Samples.Count(sample => sample.ReadsPerSecond.HasValue && sample.WritesPerSecond.HasValue
                    && (sample.ReadMilliseconds.HasValue || sample.WriteMilliseconds.HasValue)) < 3) result |= 8;
                if (!scan.Processes.Any(process => process.CpuPercent.HasValue && process.WorkingSetBytes > 0)) result |= 16;
                if (scan.Samples.Count(sample => sample.RunnableThreads.HasValue && sample.PagesInputPerSecond.HasValue) < 3) result |= 64;
                Shutdown(result);
            }
            catch (Exception)
            {
                Shutdown(32);
            }
            return;
        }

        var service = new ScanService(new WindowsSystemReader(), new WindowsCacheReader());
        var window = new MainWindow(service);
        MainWindow = window;
        if (e.Args.SequenceEqual(["--smoke-ui"])) window.Loaded += async (_, _) =>
        {
            if (!CleanupEnvironment.AllowsMutation() && window.ShowsMutationControls)
            {
                Shutdown(43);
                return;
            }
            var cancelled = window.ScanOnceAsync();
            window.RequestScanCancellation();
            if (await cancelled is not null)
            {
                Shutdown(41);
                return;
            }
            var report = await window.ScanOnceAsync();
            if (report is null || !window.HasRenderedReport(report))
            {
                Shutdown(40);
                return;
            }
            window.MarkBaseline();
            var followUp = await window.ScanOnceAsync();
            Shutdown(followUp is not null && window.HasRenderedReport(followUp) ? 0 : 42);
        };
        window.Show();
    }
}
