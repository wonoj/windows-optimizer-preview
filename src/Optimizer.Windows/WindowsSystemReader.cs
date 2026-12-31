using System.Collections.Immutable;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32;
using Optimizer.Core;

namespace Optimizer.Windows;

internal sealed class WindowsSystemReader : ISystemReader
{
    public async Task<SystemScan> SampleAsync(CancellationToken cancellationToken)
    {
        var notes = ImmutableArray.CreateBuilder<string>();
        var samples = ImmutableArray.CreateBuilder<MetricSample>();
        var activeProcessors = GetActiveProcessorCount(ushort.MaxValue);
        var volume = ReadSystemVolume();
        var drive = Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\');
        using var pdh = new PerformanceQuery(drive);
        var processStart = ReadProcesses(cancellationToken);
        pdh.Collect();
        for (var i = 0; i < 4; i++)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            var at = DateTimeOffset.UtcNow;
            var memory = ReadMemory();
            var counters = pdh.Collect();
            samples.Add(new MetricSample(at, counters.Cpu, memory.Available, memory.Physical,
                memory.Commit, memory.Limit, counters.ReadSeconds * 1000, counters.WriteSeconds * 1000,
                counters.Reads, counters.Writes)
            {
                RunnableThreads = counters.Queue,
                PagesInputPerSecond = counters.PagesInput
            });
        }
        var processEnd = ReadProcesses(cancellationToken);
        var processes = AttributeProcesses(processStart, processEnd, activeProcessors);
        if (samples.Any(sample => sample.CpuPercent is null))
            notes.Add("One or more total CPU PDH observations were unavailable.");
        if (samples.Any(sample => sample.PhysicalBytes is null))
            notes.Add("One or more physical or commit memory observations were unavailable.");
        if (samples.Any(sample => sample.ReadMilliseconds is null || sample.WriteMilliseconds is null
            || sample.ReadsPerSecond is null || sample.WritesPerSecond is null))
            notes.Add("One or more logical system-volume PDH counters were unavailable or had insufficient activity.");
        if (samples.Any(sample => sample.RunnableThreads is null || sample.PagesInputPerSecond is null))
            notes.Add("Some runnable-queue or hard-fault read observations were unavailable.");
        if (volume is null) notes.Add("System-volume capacity could not be read.");
        if (processes.IsEmpty) notes.Add("No process attribution was available.");
        notes.Add("Process samples cover up to 1,024 visible PIDs per pass. Inaccessible or changed processes can be absent. Working set can include shared pages.");
        var appRows = ReadRegistry(notes, cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        return new SystemScan(samples.ToImmutable(), volume, processes, appRows, notes.ToImmutable())
        {
            LogicalProcessors = activeProcessors <= int.MaxValue ? (int)activeProcessors : 0,
            RecycleBin = ReadRecycleBin(volume)
        };
    }

    private static VolumeReading? ReadSystemVolume()
    {
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory);
            if (root is null) return null;
            var volume = new DriveInfo(root);
            var id = new StringBuilder(64);
            return new VolumeReading(root, volume.AvailableFreeSpace, volume.TotalSize)
            {
                Identity = GetVolumeNameForVolumeMountPointW(root, id, (uint)id.Capacity) ? id.ToString() : null
            };
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static RecycleBinReading? ReadRecycleBin(VolumeReading? volume)
    {
        if (volume is not { Name.Length: 3 } || !char.IsAsciiLetter(volume.Name[0])
            || volume.Name[1] != ':' || volume.Name[2] != '\\') return null;
        var info = new RecycleBinInformation { Size = (uint)Marshal.SizeOf<RecycleBinInformation>() };
        return SHQueryRecycleBinW(volume.Name, ref info) == 0 && info.Bytes >= 0 && info.Items >= 0
            ? new RecycleBinReading(info.Items, info.Bytes) : null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RecycleBinInformation
    {
        public uint Size;
        public long Bytes, Items;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHQueryRecycleBinW(string root, ref RecycleBinInformation info);

    private static (ulong? Available, ulong? Physical, ulong? Commit, ulong? Limit) ReadMemory()
    {
        var size = (uint)Marshal.SizeOf<PerformanceInformation>();
        if (!GetPerformanceInfo(out var memory, size) || memory.PageSize == 0) return default;
        return (PagesToBytes(memory.PhysicalAvailable, memory.PageSize), PagesToBytes(memory.PhysicalTotal, memory.PageSize),
            PagesToBytes(memory.CommitTotal, memory.PageSize), PagesToBytes(memory.CommitLimit, memory.PageSize));
    }

    private static ulong? PagesToBytes(nuint pages, nuint pageBytes) =>
        (ulong)pages <= ulong.MaxValue / pageBytes ? (ulong)pages * pageBytes : null;

    private sealed record ProcessPoint(DateTime Started, string Name, TimeSpan Cpu, long WorkingSet, long Timestamp);

    private static Dictionary<int, ProcessPoint> ReadProcesses(CancellationToken cancellationToken)
    {
        var points = new Dictionary<int, ProcessPoint>();
        Process[] processes;
        try { processes = Process.GetProcesses(); }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or NotSupportedException)
        {
            return points;
        }
        try
        {
            foreach (var process in processes.OrderBy(process => process.Id).Take(1024))
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var started = process.StartTime.ToUniversalTime();
                    var cpu = process.TotalProcessorTime;
                    var timestamp = Stopwatch.GetTimestamp();
                    points[process.Id] = new ProcessPoint(started, process.ProcessName, cpu, process.WorkingSet64, timestamp);
                }
                catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or NotSupportedException)
                {
                    // Exited, protected or unavailable between enumeration and capture.
                }
            }
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }
        return points;
    }

    private static ImmutableArray<ProcessReading> AttributeProcesses(Dictionary<int, ProcessPoint> start,
        Dictionary<int, ProcessPoint> end, uint processors)
    {
        var observations = new List<ProcessReading>();
        foreach (var (id, current) in end)
        {
            double? cpu = null;
            if (processors > 0 && start.TryGetValue(id, out var previous) && current.Started == previous.Started)
            {
                var duration = Stopwatch.GetElapsedTime(previous.Timestamp, current.Timestamp).TotalSeconds;
                var delta = (current.Cpu - previous.Cpu).TotalSeconds;
                if (duration > 0 && delta >= 0)
                {
                    var value = 100 * delta / (duration * processors);
                    if (value <= 100) cpu = value;
                }
            }
            observations.Add(new ProcessReading(id, current.Name, cpu, current.WorkingSet));
        }
        return observations.Where(item => item.CpuPercent.HasValue).OrderByDescending(item => item.CpuPercent).Take(12)
            .UnionBy(observations.OrderByDescending(item => item.WorkingSetBytes).Take(12), item => item.Id)
            .ToImmutableArray();
    }

    private static ImmutableArray<AppReading> ReadRegistry(ImmutableArray<string>.Builder notes, CancellationToken token)
    {
        const string prefix = @"SOFTWARE\Microsoft\Windows\CurrentVersion\";
        var items = ImmutableArray.CreateBuilder<AppReading>();
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        {
            var scope = hive == RegistryHive.CurrentUser ? "Current user" : "This machine";
            foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                token.ThrowIfCancellationRequested();
                var source = $"{scope}, {(view == RegistryView.Registry64 ? "64" : "32")}-bit";
                try
                {
                    using var root = RegistryKey.OpenBaseKey(hive, view);
                    using var installed = root.OpenSubKey(prefix + "Uninstall", writable: false);
                    if (installed is not null)
                    {
                        var keys = installed.GetSubKeyNames();
                        if (keys.Length > 128) notes.Add($"{source} uninstall inventory capped at 128 registry entries.");
                        foreach (var keyName in keys.Take(128))
                        {
                            token.ThrowIfCancellationRequested();
                            using var key = installed.OpenSubKey(keyName, writable: false);
                            var name = key?.GetValue("DisplayName", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            var publisher = key?.GetValue("Publisher", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            if (string.IsNullOrWhiteSpace(name)) continue;
                            var version = key?.GetValue("DisplayVersion", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            var size = key?.GetValue("EstimatedSize", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                            items.Add(new AppReading(name, publisher, $"Installed · {source}")
                            {
                                Version = version,
                                SystemComponent = key?.GetValue("SystemComponent", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is 1,
                                EstimatedBytes = size is int kibibytes and > 0 ? kibibytes * 1024L : null
                            });
                        }
                    }
                    foreach (var name in new[] { "Run", "RunOnce" })
                    {
                        using var startup = root.OpenSubKey(prefix + name, writable: false);
                        if (startup is null) continue;
                        var valueNames = startup.GetValueNames();
                        if (valueNames.Length > 64) notes.Add($"{source} {name} inventory capped at 64 registry entries.");
                        foreach (var valueName in valueNames.Take(64))
                        {
                            token.ThrowIfCancellationRequested();
                            if (!string.IsNullOrWhiteSpace(valueName)) items.Add(new AppReading(valueName, null, $"Startup {name} · {source}")
                            {
                                Kind = name == "Run" ? AppKind.Logon : AppKind.RunOnce
                            });
                        }
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
                {
                    notes.Add($"Some registry inventory entries were unavailable for {source}.");
                }
            }
        }
        ReadStartupShortcuts(Environment.SpecialFolder.Startup, "Current-user Startup folder", items, notes, token);
        ReadStartupShortcuts(Environment.SpecialFolder.CommonStartup, "Common Startup folder", items, notes, token);
        return items.ToImmutable();
    }

    private static void ReadStartupShortcuts(Environment.SpecialFolder folder, string label,
        ImmutableArray<AppReading>.Builder items, ImmutableArray<string>.Builder notes, CancellationToken token)
    {
        var root = Environment.GetFolderPath(folder);
        if (string.IsNullOrEmpty(root)) return;
        var applicationData = Environment.GetFolderPath(folder == Environment.SpecialFolder.Startup
            ? Environment.SpecialFolder.ApplicationData : Environment.SpecialFolder.CommonApplicationData);
        try
        {
            var expected = Path.Combine(applicationData, @"Microsoft\Windows\Start Menu\Programs\Startup");
            if (string.IsNullOrEmpty(applicationData) || !string.Equals(root, expected, StringComparison.OrdinalIgnoreCase)
                || !WindowsCacheReader.IsSafeLocalDirectory(root, token))
            {
                notes.Add($"{label} was outside the local NTFS scan policy.");
                return;
            }
            var options = new EnumerationOptions
            {
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.System,
                IgnoreInaccessible = false
            };
            var count = 0;
            foreach (var path in Directory.EnumerateFiles(root, "*.lnk", options).Take(65))
            {
                token.ThrowIfCancellationRequested();
                if (++count > 64)
                {
                    notes.Add($"{label} reached the 64-shortcut limit.");
                    break;
                }
                if (!Path.GetExtension(path).Equals(".lnk", StringComparison.OrdinalIgnoreCase)) continue;
                var name = Path.GetFileNameWithoutExtension(path);
                if (!string.IsNullOrWhiteSpace(name)) items.Add(new AppReading(name, null, label) { Kind = AppKind.Logon });
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
        {
            notes.Add($"{label} was unavailable or partially read.");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PerformanceInformation
    {
        public uint Size;
        public nuint CommitTotal, CommitLimit, CommitPeak, PhysicalTotal, PhysicalAvailable, SystemCache;
        public nuint KernelTotal, KernelPaged, KernelNonpaged, PageSize;
        public uint HandleCount, ProcessCount, ThreadCount;
    }

    [DllImport("psapi.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetPerformanceInfo(out PerformanceInformation information, uint size);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string root, StringBuilder volume, uint capacity);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint GetActiveProcessorCount(ushort group);
}

internal sealed class PerformanceQuery : IDisposable
{
    private readonly IntPtr _query;
    private readonly IntPtr _cpu;
    private readonly IntPtr _queue;
    private readonly IntPtr _pagesInput;
    private readonly IntPtr _readSeconds;
    private readonly IntPtr _writeSeconds;
    private readonly IntPtr _reads;
    private readonly IntPtr _writes;

    public PerformanceQuery(string? drive)
    {
        if (PdhOpenQueryW(null, 0, out _query) != 0)
        {
            _query = IntPtr.Zero;
            return;
        }
        _cpu = Add(@"\Processor Information(_Total)\% Processor Time");
        _queue = Add(@"\System\Processor Queue Length");
        _pagesInput = Add(@"\Memory\Pages Input/sec");
        if (drive is not { Length: 2 } || !char.IsAsciiLetter(drive[0]) || drive[1] != ':') return;
        var disk = $@"\LogicalDisk({drive})\";
        _readSeconds = Add(disk + "Avg. Disk sec/Read");
        _writeSeconds = Add(disk + "Avg. Disk sec/Write");
        _reads = Add(disk + "Disk Reads/sec");
        _writes = Add(disk + "Disk Writes/sec");
    }

    private IntPtr Add(string path) =>
        PdhAddEnglishCounterW(_query, path, 0, out var handle) == 0 ? handle : IntPtr.Zero;

    public (double? Cpu, double? ReadSeconds, double? WriteSeconds, double? Reads, double? Writes,
        double? Queue, double? PagesInput) Collect()
    {
        if (_query == IntPtr.Zero || PdhCollectQueryData(_query) != 0) return default;
        var cpu = Value(_cpu);
        return (cpu is <= 100 ? cpu : null, Value(_readSeconds), Value(_writeSeconds), Value(_reads), Value(_writes),
            Value(_queue), Value(_pagesInput));
    }

    private static double? Value(IntPtr counter)
    {
        const uint formatDoubleWithoutCap = 0x00000200 | 0x00008000;
        if (counter == IntPtr.Zero || PdhGetFormattedCounterValue(counter, formatDoubleWithoutCap, IntPtr.Zero, out var value) != 0
            || value.Status is not (0 or 1) || !double.IsFinite(value.Value) || value.Value < 0) return null;
        return value.Value;
    }

    public void Dispose()
    {
        if (_query != IntPtr.Zero) PdhCloseQuery(_query);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CounterValue
    {
        public uint Status;
        public double Value;
    }

    [DllImport("pdh.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint PdhOpenQueryW(string? source, nuint userData, out IntPtr query);
    [DllImport("pdh.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint PdhAddEnglishCounterW(IntPtr query, string path, nuint userData, out IntPtr counter);
    [DllImport("pdh.dll", ExactSpelling = true)]
    private static extern uint PdhCollectQueryData(IntPtr query);
    [DllImport("pdh.dll", ExactSpelling = true)]
    private static extern uint PdhGetFormattedCounterValue(IntPtr counter, uint format, IntPtr type, out CounterValue value);
    [DllImport("pdh.dll", ExactSpelling = true)]
    private static extern uint PdhCloseQuery(IntPtr query);
}
