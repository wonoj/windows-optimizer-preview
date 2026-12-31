using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Principal;
using Optimizer.Core;
using Optimizer.Windows;

internal static class NativeDownloadTests
{
    private static string Downloads => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
    private static string Shelf => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        WindowsQuarantineStore.AppDirectory, WindowsQuarantineStore.ArchiveShelfDirectory);

    internal static void Run()
    {
        RequireCi();
        Directory.CreateDirectory(Downloads);
        var (retained, duplicate) = Pair("Optimizer CI bundle");
        var (_, mismatch) = Pair("Optimizer CI mismatch");
        File.AppendAllText(mismatch, "mismatched bytes");
        Age(mismatch);
        var (_, withStream) = Pair("Optimizer CI named stream");
        File.WriteAllText(withStream + ":Zone.Identifier", "[ZoneTransfer]\nZoneId=3\n");
        Age(withStream);
        var (_, linked) = Pair("Optimizer CI linked");
        var linkOutside = Path.Combine(Path.GetDirectoryName(Downloads)!, "optimizer-ci-link.zip");
        Require(NativeProtectionTests.CreateHardLinkW(linkOutside, linked, IntPtr.Zero), "Hard link fixture failed.");
        var (_, hidden) = Pair("Optimizer CI hidden");
        File.SetAttributes(hidden, FileAttributes.Hidden);
        var (_, recent) = Pair("Optimizer CI recent");
        File.SetLastWriteTimeUtc(recent, DateTime.UtcNow);
        var (_, locked) = Pair("Optimizer CI locked");
        using var lockHandle = File.Open(locked, FileMode.Open, FileAccess.Read, FileShare.None);

        var service = new WindowsDownloadCleanup();
        var elapsed = Stopwatch.StartNew();
        var preview = service.Preview();
        elapsed.Stop();
        Require(preview.Items.Single().Label == Path.GetFileName(duplicate) && !Directory.Exists(Shelf),
            "Preview selected unverified data or created storage.");
        var protectedPaths = new[] { retained, mismatch, withStream, linkOutside, hidden, recent };
        var protectedHashes = protectedPaths.Select(Hash).ToArray();
        var originalHash = Hash(retained);
        var item = preview.Items[0];
        Require(service.Quarantine(preview, null).Items.Single().State == ItemState.Denied && !Directory.Exists(Shelf),
            "An unauthorized duplicate reached quarantine.");

        // A new file with identical bytes but a different identity does not satisfy the original approval.
        var displaced = retained + ".saved";
        File.Move(retained, displaced);
        File.Copy(displaced, retained);
        Age(retained);
        Require(service.Quarantine(preview, Approve(preview, item)).Items.Single().State == ItemState.Changed
            && Hash(duplicate) == originalHash, "Retained-original replacement was accepted.");
        File.Delete(retained);
        File.Move(displaced, retained);

        var record = Quarantine(service, duplicate);
        Require(!File.Exists(duplicate) && Hash(Held(record)) == originalHash && Hash(retained) == originalHash,
            "Quarantine lost data or moved the retained original.");

        File.WriteAllText(duplicate, "restore collision fixture");
        var collisionHash = Hash(duplicate);
        Require(service.Restore(new RestoreApproval(record.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow)) == ItemState.Collision
            && Hash(duplicate) == collisionHash && Hash(Held(record)) == originalHash,
            "A restore overwrote the existing duplicate filename.");
        File.Move(duplicate, duplicate + ".preserved");
        Require(service.Restore(new RestoreApproval(record.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow)) == ItemState.Restored
            && Hash(duplicate) == originalHash && !File.Exists(Held(record)), "Restore lost the duplicate.");

        record = Quarantine(service, duplicate);
        Require(service.Remove(new ArchivePurgeApproval(record.Receipt, Guid.Empty, DateTimeOffset.UtcNow)).State == ItemState.Denied
            && service.Remove(new ArchivePurgeApproval(record.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(-12))).State == ItemState.Denied,
            "Permanent removal did not require fresh explicit approval.");

        File.Move(retained, displaced);
        Require(service.Remove(Purge(record)).State == ItemState.Changed && File.Exists(Held(record)),
            "The last available copy could have been removed.");
        File.Move(displaced, retained);
        using (File.Open(retained, FileMode.Open, FileAccess.Read, FileShare.None))
            Require(service.Remove(Purge(record)).State == ItemState.Changed && File.Exists(Held(record)),
                "Permanent removal proceeded while the retained original was locked.");
        var purgeGrant = Purge(record);
        var removal = service.Remove(purgeGrant);
        Require(removal is { State: ItemState.Purged, ReleasedAllocation: > 0, ObservedFreeSpaceDelta: not null }
            && !File.Exists(Held(record)) && Hash(retained) == originalHash
            && service.Remove(purgeGrant).State == ItemState.Denied, "Removal, measurement or approval replay failed.");
        Console.WriteLine($"PASS  Downloads allocation removed={removal.ReleasedAllocation} bytes; "
            + $"observed volume delta={removal.ObservedFreeSpaceDelta} bytes; removal_ms={removal.OperationTime.TotalMilliseconds:F1}; "
            + $"preview_ms={elapsed.Elapsed.TotalMilliseconds:F1}. System benchmark is separate.");

        var (keptCrash, duplicateCrash) = Pair("Optimizer CI crash");
        var keptCrashHash = Hash(keptCrash);
        var crashRecord = Quarantine(service, duplicateCrash);
        CheckCrash("IntentFlushed", crashRecord, QuarantineState.Quarantined);
        CheckCrash("Removed", crashRecord, QuarantineState.Purged);
        Require(Hash(keptCrash) == keptCrashHash && !File.Exists(Held(crashRecord))
            && protectedPaths.Select(Hash).SequenceEqual(protectedHashes)
            && File.ReadAllText(withStream + ":Zone.Identifier").Contains("ZoneId=3", StringComparison.Ordinal),
            "Original, protected data or security metadata changed.");
        Console.WriteLine("PASS  Downloads scope, retain-and-reverify, locks, hard links, ADS, no-overwrite restore and permanent-removal restart");
    }

    internal static int CrashWorker(string stage, string rawReceipt)
    {
        RequireCi();
        Require(Guid.TryParseExact(rawReceipt, "N", out var receipt) && stage is "IntentFlushed" or "Removed",
            "Bad fixture checkpoint.");
        var service = new WindowsDownloadCleanup(point =>
        {
            if (point.ToString() != stage) return;
            File.WriteAllText(Signal(receipt), stage);
            using var process = Process.GetCurrentProcess();
            process.Kill();
        });
        service.Remove(new ArchivePurgeApproval(receipt, Guid.NewGuid(), DateTimeOffset.UtcNow));
        return 92;
    }

    private static void CheckCrash(string stage, QuarantineRecord record, QuarantineState expected)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
        foreach (var arg in new[] { "--native-download-worker", stage, record.Receipt.ToString("N") }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Crash worker could not start.");
        if (!process.WaitForExit(10_000))
        {
            process.Kill(entireProcessTree: true);
            throw new InvalidOperationException("Crash worker timed out.");
        }
        var signal = Signal(record.Receipt);
        Require(process.ExitCode is not (0 or 92) && File.Exists(signal) && File.ReadAllText(signal) == stage,
            $"Crash worker missed {stage}, exit {process.ExitCode}.");
        File.Delete(signal);
        var recovered = new WindowsDownloadCleanup().Reconcile();
        Require(recovered?.Single(item => item.Receipt == record.Receipt).State == expected,
            $"Restart did not reconcile {stage}.");
    }

    private static QuarantineRecord Quarantine(WindowsDownloadCleanup service, string duplicate)
    {
        var plan = service.Preview();
        var item = plan.Items.Single(entry => entry.Label == Path.GetFileName(duplicate));
        Require(service.Quarantine(plan, Approve(plan, item)).Items.Single(row => row.Id == item.Id).State == ItemState.Verified,
            "Duplicate could not be quarantined.");
        return service.Reconcile()!.Value.Last(row => row.Item.Label == item.Label && row.State == QuarantineState.Quarantined);
    }

    private static (string Retained, string Duplicate) Pair(string name)
    {
        var retained = Path.Combine(Downloads, name + ".zip");
        var duplicate = Path.Combine(Downloads, name + " (1).zip");
        using (var zip = new ZipArchive(File.Open(retained, FileMode.CreateNew), ZipArchiveMode.Create))
        using (var entry = zip.CreateEntry("payload.bin", CompressionLevel.NoCompression).Open())
        {
            var payload = new byte[512 * 1024];
            new Random(19).NextBytes(payload);
            entry.Write(payload);
        }
        // Fixed ZIP timestamps make the fixture content reproducible across distinct pairs.
        using (var zip = ZipFile.Open(retained, ZipArchiveMode.Update))
            zip.Entries.Single().LastWriteTime = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
        File.Copy(retained, duplicate);
        Age(retained);
        Age(duplicate);
        return (retained, duplicate);
    }

    private static void RequireCi()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        Require(identity.Name.Split('\\')[^1].StartsWith("opt-ci-", StringComparison.Ordinal)
            && identity.Groups?.Contains(admin) == false
            && new DriveInfo(Path.GetPathRoot(Downloads)!).DriveFormat == "NTFS",
            "Downloads tests run only under a temporary CI standard user on NTFS.");
    }

    private static void Age(string path) => File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddDays(-14));
    private static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
    private static string Held(QuarantineRecord record) => Path.Combine(Shelf, record.Receipt.ToString("N") + ".hold");
    private static string Signal(Guid receipt) => Path.Combine(Path.GetDirectoryName(Downloads)!, receipt.ToString("N") + ".signal");
    private static ArchivePurgeApproval Purge(QuarantineRecord record) => new(record.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow);
    private static CleanupApproval Approve(CleanupPlan plan, PreviewItem item) => new(plan.Id, DateTimeOffset.UtcNow, [item.Id]);

    private static void Require(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
}
