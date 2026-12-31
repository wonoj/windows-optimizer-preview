using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Optimizer.Core;
using Optimizer.Windows;

internal static class NativeProtectionTests
{
    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new InvalidOperationException("User SID unavailable.");
        var admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var principal = new WindowsPrincipal(identity);
        Require(!principal.IsInRole(admin) && identity.Groups is { } groups && !groups.Contains(admin)
            && principal.IsInRole(users), "Expected a standard user without an Administrators group SID.");
        Require(identity.Name.Split('\\')[^1].StartsWith("opt-ci-", StringComparison.Ordinal),
            "Native fixture suite requires a dedicated CI account.");
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Require(profile.Length > 0 && local == Path.Combine(profile, "AppData", "Local"), "Isolated profile unavailable.");
        var volume = new DriveInfo(Path.GetPathRoot(local)!);
        Require(volume.DriveType == DriveType.Fixed && volume.DriveFormat == "NTFS", "Expected fixed NTFS.");
        Console.WriteLine("PASS  Standard user token and fixed NTFS profile");

        var root = Path.Combine(local, @"Google\Chrome\User Data\Default\Cache\Cache_Data");
        var edge = Path.Combine(local, @"Microsoft\Edge\User Data\Default\Cache\Cache_Data");
        Require(!Directory.Exists(root) && !Directory.Exists(edge), "Browser roots must be empty before fixture setup.");
        var temp = Directory.CreateDirectory(Path.Combine(local, "Temp")).FullName;
        Environment.SetEnvironmentVariable("TEMP", temp);
        Environment.SetEnvironmentVariable("TMP", temp);
        Require(string.Equals(Path.TrimEndingDirectorySeparator(Path.GetTempPath()), temp,
            StringComparison.OrdinalIgnoreCase), "The regression fixtures must use the verified user NTFS volume.");
        Directory.CreateDirectory(root);
        var outside = Directory.CreateTempSubdirectory("optimizer-ntfs-").FullName;
        var old = DateTime.UtcNow.AddDays(-30);
        string Leaf(int n) => Path.Combine(root, $"{n:x16}_0");

        var extensionlessDocument = Leaf(1);
        var locked = Leaf(2);
        var withStream = Leaf(3);
        var withLink = Leaf(4);
        var denied = Leaf(5);
        var hidden = Leaf(6);
        var framed = Leaf(7);
        var companion = framed[..^1] + "1";
        var linkedTarget = Path.Combine(outside, "protected-target.txt");
        var recent = Leaf(8);
        File.WriteAllText(extensionlessDocument, "important personal data");
        File.WriteAllText(linkedTarget, "outside root");
        foreach (var path in new[] { locked, withStream, denied, hidden, framed, recent }) WriteFrame(path);
        File.WriteAllText(companion, "second browser backing file");
        File.WriteAllText(withStream + ":important", "named stream");
        Require(CreateHardLinkW(withLink, linkedTarget, IntPtr.Zero),
            $"Could not create the fixture hard link ({Marshal.GetLastPInvokeError()}).");
        File.WriteAllText(Path.Combine(root, "Login Data"), "credential fixture");
        File.WriteAllText(Path.Combine(root, "budget.xlsx"), "personal fixture");
        File.WriteAllText(Path.Combine(root, "index"), "browser state fixture");
        File.WriteAllText(Path.Combine(root, "cache.bak"), "backup fixture");
        foreach (var path in Directory.EnumerateFiles(root).Where(path => path != recent))
            File.SetLastWriteTimeUtc(path, old);
        File.SetAttributes(hidden, FileAttributes.Hidden);

        var before = Snapshot(root);
        var streamBytes = File.ReadAllText(withStream + ":important");
        var outsideBytes = File.ReadAllText(linkedTarget);
        var deniedInfo = new FileInfo(denied);
        var acl = deniedInfo.GetAccessControl();
        var denyRead = new FileSystemAccessRule(user, FileSystemRights.ReadData, AccessControlType.Deny);
        acl.AddAccessRule(denyRead);
        try
        {
            deniedInfo.SetAccessControl(acl);
            using var lockHandle = File.Open(locked, FileMode.Open, FileAccess.Read, FileShare.None);
            var plan = InspectPlan();
            Check(plan, extensionlessDocument, PlanAction.Excluded, "framing");
            Check(plan, locked, PlanAction.Excluded, "locked");
            Check(plan, withStream, PlanAction.Excluded, "unnamed-stream");
            Check(plan, withLink, PlanAction.Excluded, "hard links");
            Check(plan, denied, PlanAction.Excluded, "accessed");
            Check(plan, hidden, PlanAction.Excluded, "Protected");
            Check(plan, recent, PlanAction.Excluded, "14 days");
            Check(plan, framed, PlanAction.ReviewOnly, "Whole-entry");
            Require(plan.Items.Any(x => x.Protection == ProtectionClass.Credentials)
                && plan.Items.Any(x => x.Protection == ProtectionClass.PersonalData)
                && plan.Items.Any(x => x.Protection == ProtectionClass.ProfileState)
                && plan.Items.Any(x => x.Protection == ProtectionClass.RecoveryData), "Missing protected file class.");
            Require(plan.QuarantineAllocatedBytes == 0 && plan.Items.All(x => x.Action != PlanAction.Quarantine)
                && CleanupAudit.Preview(plan).Summary.StartsWith("0 actions", StringComparison.Ordinal),
                "Native preview proposed a mutation.");
            // Even an explicit approval for an actual native review-only item cannot invoke an adapter.
            var selected = plan.Items.Single(item => item.Label == Path.GetFileName(framed));
            var approval = new CleanupApproval(plan.Id, plan.CreatedAt, [selected.Id]);
            var audit = new QuarantineEngine(new UnexpectedStore(), TimeProvider.System).Execute(plan, approval, default);
            Require(audit.Items.Single(item => item.Id == selected.Id).State == ItemState.Denied,
                "Review-only item accepted a cleanup approval.");
            Console.WriteLine("PASS  NTFS ACL, sharing lock, hard link, ADS, attributes, age and protected file classes");
        }
        finally
        {
            acl.RemoveAccessRuleSpecific(denyRead);
            deniedInfo.SetAccessControl(acl);
        }
        Require(before.SequenceEqual(Snapshot(root)) && File.ReadAllText(withStream + ":important") == streamBytes
            && File.ReadAllText(linkedTarget) == outsideBytes, "Preview changed a file, named stream or linked target.");
        Console.WriteLine("PASS  Protected bytes, names, attributes and write times preserved");

        // A valid-shaped file redirected by a junction must never become a candidate.
        var externalLeaf = Path.Combine(outside, Path.GetFileName(framed));
        WriteFrame(externalLeaf);
        File.SetLastWriteTimeUtc(externalLeaf, old);
        var externalSnapshot = Snapshot(outside);
        Directory.CreateDirectory(Path.GetDirectoryName(edge)!);
        MakeJunction(edge, outside);
        var redirected = new WindowsCacheReader().Read(default);
        Require(File.GetAttributes(edge).HasFlag(FileAttributes.ReparsePoint) &&
            redirected.Items.All(item => item.Location != CacheLocation.EdgeDefault) &&
            redirected.Coverage.Contains("Edge default: local NTFS scope could not be verified", StringComparison.Ordinal),
            "The reader followed the reparse root.");
        Require(externalSnapshot.SequenceEqual(Snapshot(outside)), "Preview changed the junction target.");
        Directory.Delete(edge);
        Console.WriteLine("PASS  NTFS junction root rejected; target unchanged");

        File.Move(framed, Path.Combine(outside, "original-frame"));
        WriteFrame(framed);
        File.SetLastWriteTimeUtc(framed, old);
        var replacement = InspectPlan();
        Check(replacement, framed, PlanAction.ReviewOnly, "Whole-entry");
        Require(replacement.Items.All(item => item.Action != PlanAction.Quarantine), "Replacement became executable.");
        Console.WriteLine("PASS  Replaced backing file remains review-only; NTFS mutation qualification remains blocked");
    }

    internal static void MakeJunction(string path, string target)
    {
        using (var mklink = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/d /c mklink /J \"{path}\" \"{target}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        }) ?? throw new InvalidOperationException("Could not start mklink."))
        {
            Require(mklink.WaitForExit(10_000) && mklink.ExitCode == 0, "Could not create fixture junction.");
        }
    }

    private static CleanupPlan InspectPlan() =>
        CleanupPolicy.CreatePlan(new WindowsCacheReader().Read(default).Items, DateTimeOffset.UtcNow);

    private static void Check(CleanupPlan plan, string path, PlanAction action, string reason)
    {
        var item = plan.Items.SingleOrDefault(row => row.Label == Path.GetFileName(path));
        Require(item?.Action == action && item.Reason.Contains(reason, StringComparison.OrdinalIgnoreCase),
            $"Unexpected policy result for fixture {Path.GetFileName(path)}: {item?.Action}, {item?.Reason}");
    }

    private static string[] Snapshot(string root) => Directory.EnumerateFiles(root).Order(StringComparer.Ordinal)
        .Select(path => $"{Path.GetFileName(path)}:{File.GetAttributes(path)}:{File.GetLastWriteTimeUtc(path).Ticks}:" +
            Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)))).ToArray();

    private static void WriteFrame(string path)
    {
        var frame = new byte[128];
        BinaryPrimitives.WriteUInt64LittleEndian(frame, 0xfcfb6d1ba7725c30);
        frame[8] = 5;
        frame[12] = 1;
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(frame.Length - 24), 0xf4fa6f45970d41d8);
        File.WriteAllBytes(path, frame);
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class UnexpectedStore : IQuarantineStore
    {
        public IQuarantineSession? TryOpen() =>
            throw new InvalidOperationException("A native review-only item reached the quarantine store.");
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CreateHardLinkW(string link, string existing, IntPtr reserved);
}
