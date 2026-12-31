using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Optimizer.Core;
using Optimizer.Windows;

internal static class NativeQuarantineTests
{
    private static string Local => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    private static string Root => Path.Combine(Local, WindowsQuarantineStore.AppDirectory);
    private static string Scratch => Path.Combine(Root, WindowsQuarantineStore.ScratchDirectory);
    private static string Shelf => Path.Combine(Root, WindowsQuarantineStore.ShelfDirectory);
    private static string Journal => Path.Combine(Shelf, WindowsQuarantineStore.JournalName);

    internal static void Run()
    {
        RequireCiUser();
        Require(!Directory.Exists(Root), "T05 requires a clean disposable scope.");
        new WindowsQuarantineStore(TimeProvider.System).EnsureStorage();
        var engine = new WindowsScratchCleanup();

        // A plausible name and size are insufficient. Unknown and browser-shaped files stay out.
        var bad = Path.Combine(Scratch, NewLabel());
        File.WriteAllBytes(bad, new byte[OptimizerScratchPolicy.Length]);
        var important = Path.Combine(Scratch, "credentials.txt");
        File.WriteAllText(important, "protected disposable credentials fixture");
        var linked = CreateRecord();
        var linkOutside = Path.Combine(Local, "outside-scratch-link");
        Require(NativeProtectionTests.CreateHardLinkW(linkOutside, linked, IntPtr.Zero), "T05 hard link fixture failed.");
        var streamFile = CreateRecord();
        File.WriteAllText(streamFile + ":protected", "named stream fixture");
        var withAttribute = CreateRecord();
        File.SetAttributes(withAttribute, FileAttributes.Hidden);
        var browser = Path.Combine(Scratch, "0000000000000001_0");
        File.WriteAllText(browser, "browser backing-file fixture");
        var protectedFiles = new[] { bad, important, browser, linkOutside, linked, streamFile, withAttribute };
        var protectedHashes = protectedFiles.Select(Hash).ToArray();
        Require(engine.Preview().Items.IsEmpty, "Non-record data became eligible.");

        var item = CreateRecord();
        var preview = engine.Preview();
        var selected = Select(preview, item);
        var hash = Hash(item);
        var approved = Approve(preview, selected);
        Require(Outcome(engine.Execute(preview, null), selected) == ItemState.Denied
            && Outcome(engine.Execute(preview, approved with { PlanId = Guid.NewGuid() }), selected) == ItemState.Denied
            && Outcome(engine.Execute(preview, approved with { GrantedAt = preview.CreatedAt.AddMinutes(-11) }), selected) == ItemState.Denied
            && Outcome(engine.Execute(preview, approved with { SelectedIds = [selected.Id, selected.Id] }), selected) == ItemState.Denied,
            "Missing, mismatched, duplicate or stale approval reached a store.");
        using (var cancelled = new CancellationTokenSource())
        {
            cancelled.Cancel();
            Require(Outcome(engine.Execute(preview, approved, cancelled.Token), selected) == ItemState.Denied,
                "Cancelled execution crossed the operation boundary.");
        }
        Require(!File.Exists(Journal) && File.Exists(item) && Hash(item) == hash, "Rejected approval produced writes.");
        Console.WriteLine("PASS  T05 missing, mismatched, duplicate, stale and cancelled approvals denied before any writes");

        // Two separate engine instances and two distinct valid plans target the same physical file.
        var secondPlan = engine.Preview();
        var secondItem = Select(secondPlan, item);
        using var rendezvous = new Barrier(2);
        var first = Task.Run(() =>
        {
            Require(rendezvous.SignalAndWait(TimeSpan.FromSeconds(10)), "Concurrent operation start timed out.");
            return Outcome(engine.Execute(preview, approved), selected);
        });
        var second = Task.Run(() =>
        {
            Require(rendezvous.SignalAndWait(TimeSpan.FromSeconds(10)), "Concurrent operation start timed out.");
            return Outcome(new WindowsScratchCleanup().Execute(secondPlan, Approve(secondPlan, secondItem)), secondItem);
        });
        Task.WaitAll(first, second);
        Require(new[] { first.Result, second.Result }.Count(result => result == ItemState.Verified) == 1,
            $"Concurrent execution expected one move, received {first.Result}, {second.Result}.");
        var record = RecordFor(engine, item);
        var held = Held(record);
        Require(!File.Exists(item) && Hash(held) == hash, "Moved file data was lost or copied instead of renamed.");
        Require(Outcome(engine.Execute(preview, approved), selected) != ItemState.Verified, "Approval replay moved a file.");
        Require(engine.Restore(new RestoreApproval(record.Receipt, Guid.Empty, DateTimeOffset.UtcNow)) == ItemState.Denied,
            "Empty restore approval was accepted.");

        File.WriteAllText(item, "existing unrelated recovery destination");
        var collisionHash = Hash(item);
        var collision = Restore(record);
        Require(engine.Restore(collision) == ItemState.Collision, "Restore did not report a collision.");
        Require(Hash(item) == collisionHash && Hash(held) == hash, "Restore overwrote a collision.");
        Require(engine.Restore(collision) == ItemState.Denied, "Restore approval was reusable.");
        File.Move(item, item + ".preserved");
        Require(engine.Restore(Restore(record)) == ItemState.Restored && !File.Exists(held) && Hash(item) == hash,
            "Restored record did not match its original bytes.");
        var restored = Select(engine.Preview(), item);
        Require(restored.Identity == selected.Identity && restored.RootIdentity == selected.RootIdentity,
            "NTFS file identity changed across quarantine and restore.");
        Console.WriteLine("PASS  T05 exclusive same-volume rename, concurrent approvals, original NTFS identity, SHA-256 and no-overwrite restore");

        var interrupted = CreateRecord();
        RequireInterrupted(engine, interrupted, "IntentFlushed", "quarantine", QuarantineState.Aborted);
        RequireInterrupted(engine, interrupted, "Renamed", "quarantine", QuarantineState.Quarantined);
        RequireInterrupted(engine, interrupted, "IntentFlushed", "restore", QuarantineState.Quarantined);
        RequireInterrupted(engine, interrupted, "Renamed", "restore", QuarantineState.Restored);
        Console.WriteLine("PASS  T05 process death after flushed intent and after native rename in both directions");

        // Durable frames before an incomplete/unflushed tail still reopen. A complete bad frame
        // blocks operation; arbitrary journal bytes are never trusted as a recovery instruction.
        File.AppendAllText(Journal, "interrupted");
        var tailRecord = CreateRecord();
        var tailPlan = engine.Preview();
        var tailItem = Select(tailPlan, tailRecord);
        Require(Outcome(engine.Execute(tailPlan, Approve(tailPlan, tailItem)), tailItem) == ItemState.Verified,
            "Validated journal prefix could not recover from a partial tail.");
        var completeJournal = File.ReadAllBytes(Journal);
        File.AppendAllText(Journal, "corrupt\n");
        Require(engine.Reconcile() is null, "A complete corrupt journal frame was accepted.");
        File.WriteAllBytes(Journal, completeJournal);
        Console.WriteLine("PASS  T05 torn-tail restart and fail-closed complete journal corruption");

        var blocked = CreateRecord();
        var blockedPlan = engine.Preview();
        var blockedItem = Select(blockedPlan, blocked);
        var blockedHash = Hash(blocked);
        using (File.Open(blocked, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Require(Outcome(engine.Execute(blockedPlan, Approve(blockedPlan, blockedItem)), blockedItem) != ItemState.Verified,
                "A concurrently opened file was renamed.");
        }
        Require(Hash(blocked) == blockedHash && RecordFor(engine, blocked).State == QuarantineState.Aborted,
            "Locked-source rejection did not preserve the record.");
        var changedPlan = engine.Preview();
        var changedItem = Select(changedPlan, blocked);
        var writeTime = File.GetLastWriteTimeUtc(blocked);
        var changedBytes = new byte[OptimizerScratchPolicy.Length];
        var changeAfterIntent = new WindowsScratchCleanup(point =>
        {
            if (point != QuarantineCheckpoint.IntentFlushed) return;
            File.WriteAllBytes(blocked, changedBytes);
            File.SetLastWriteTimeUtc(blocked, writeTime);
        });
        Require(Outcome(changeAfterIntent.Execute(changedPlan, Approve(changedPlan, changedItem)), changedItem) != ItemState.Verified
            && Hash(blocked) == Convert.ToHexString(SHA256.HashData(changedBytes)) && engine.Preview().Items.All(candidate => candidate.Label != Path.GetFileName(blocked)),
            "Changed content with matching shape and timestamp passed.");
        File.WriteAllBytes(blocked, OptimizerScratchPolicy.Contents(Path.GetFileName(blocked)));
        File.SetLastWriteTimeUtc(blocked, writeTime);
        Require(RecordFor(engine, blocked).State == QuarantineState.Aborted, "Ambiguous state did not reconcile.");
        Console.WriteLine("PASS  T05 sharing lock and unchanged-metadata content substitution");

        var acl = new DirectoryInfo(Scratch).GetAccessControl();
        var broad = new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.Read, AccessControlType.Allow);
        acl.AddAccessRule(broad);
        new DirectoryInfo(Scratch).SetAccessControl(acl);
        Require(engine.Preview().Items.IsEmpty && engine.Reconcile() is null, "A broadly accessible scope was accepted.");
        acl.RemoveAccessRuleSpecific(broad);
        new DirectoryInfo(Scratch).SetAccessControl(acl);
        Require(engine.Preview().Items.Length > 0 && protectedFiles.Select(Hash).SequenceEqual(protectedHashes),
            "Protected content changed or valid scope could not reopen.");
        var renamed = Scratch + ".held";
        Directory.Move(Scratch, renamed);
        NativeProtectionTests.MakeJunction(Scratch, renamed);
        Require(engine.Preview().Items.IsEmpty && engine.Reconcile() is null, "Reparse scope was followed.");
        Directory.Delete(Scratch);
        Directory.Move(renamed, Scratch);
        Require(File.ReadAllText(streamFile + ":protected") == "named stream fixture"
            && protectedFiles.Select(Hash).SequenceEqual(protectedHashes), "Excluded files or streams changed.");
        Console.WriteLine("PASS  T05 private ACL, junction, hard link, ADS, protected attributes and important-file data integrity");
    }

    internal static int CrashWorker(string stage, string action, string label)
    {
        RequireCiUser();
        Require(OptimizerScratchPolicy.IsName(label) && Enum.TryParse<QuarantineCheckpoint>(stage, out _),
            "Invalid crash worker request.");
        var engine = new WindowsScratchCleanup(point =>
        {
            if (point.ToString() != stage) return;
            File.WriteAllText(Signal(label), action + ":" + stage);
            using var self = Process.GetCurrentProcess();
            self.Kill();
        });
        var path = Path.Combine(Scratch, label);
        if (action == "quarantine")
        {
            var plan = engine.Preview();
            var item = Select(plan, path);
            engine.Execute(plan, Approve(plan, item));
        }
        else if (action == "restore")
        {
            engine.Restore(Restore(RecordFor(engine, path)));
        }
        return 92;
    }

    private static void RequireInterrupted(WindowsScratchCleanup engine, string path, string stage, string action,
        QuarantineState expected)
    {
        var label = Path.GetFileName(path);
        var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
        foreach (var argument in new[] { "--native-t05-worker", stage, action, label })
            start.ArgumentList.Add(argument);
        using var child = Process.Start(start) ?? throw new InvalidOperationException("Crash worker did not start.");
        if (!child.WaitForExit(10_000))
        {
            child.Kill(entireProcessTree: true);
            throw new InvalidOperationException("Crash worker timed out.");
        }
        var signal = Signal(label);
        Require(child.ExitCode is not (0 or 92) && File.Exists(signal) && File.ReadAllText(signal) == action + ":" + stage,
            $"Crash worker missed {action}/{stage}; exit {child.ExitCode}.");
        File.Delete(signal);
        var record = RecordFor(engine, path);
        var expectedHash = Convert.ToHexString(SHA256.HashData(OptimizerScratchPolicy.Contents(label)));
        Require(record.State == expected, $"Expected {expected} after {action}/{stage}, got {record.State}.");
        var quarantined = expected == QuarantineState.Quarantined;
        Require(File.Exists(path) != quarantined && File.Exists(Held(record)) == quarantined
            && Hash(quarantined ? Held(record) : path) == expectedHash, $"Wrong bytes after {action}/{stage}.");
    }

    private static void RequireCiUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        Require(identity.Name.Split('\\')[^1].StartsWith("opt-ci-", StringComparison.Ordinal)
            && identity.Groups?.Contains(admin) == false
            && !new WindowsPrincipal(identity).IsInRole(admin)
            && new DriveInfo(Path.GetPathRoot(Local)!).DriveFormat == "NTFS",
            "T05 requires the disposable standard-user NTFS profile.");
    }

    private static string CreateRecord()
    {
        var label = NewLabel();
        var path = Path.Combine(Scratch, label);
        File.WriteAllBytes(path, OptimizerScratchPolicy.Contents(label));
        return path;
    }

    private static string NewLabel() => Guid.NewGuid().ToString("N") + ".scratch";
    private static string Signal(string label) => Path.Combine(Local, label + ".signal");
    private static string Held(QuarantineRecord record) => Path.Combine(Shelf, record.Receipt.ToString("N") + ".hold");
    private static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
    private static PreviewItem Select(CleanupPlan plan, string path) =>
        plan.Items.Single(item => item.Label == Path.GetFileName(path));
    private static CleanupApproval Approve(CleanupPlan plan, PreviewItem item) => new(plan.Id, DateTimeOffset.UtcNow, [item.Id]);
    private static RestoreApproval Restore(QuarantineRecord record) => new(record.Receipt, Guid.NewGuid(), DateTimeOffset.UtcNow);
    private static ItemState Outcome(CleanupAudit audit, PreviewItem item) => audit.Items.Single(row => row.Id == item.Id).State;

    private static QuarantineRecord RecordFor(WindowsScratchCleanup engine, string path) =>
        (engine.Reconcile() ?? throw new InvalidOperationException("Production journal could not reopen."))
            .Last(record => record.Item.Label == Path.GetFileName(path));

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
