using System.Buffers.Binary;
using System.Collections.Immutable;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Optimizer.Core;
using static Optimizer.Windows.WindowsCacheReader;

namespace Optimizer.Windows;

internal enum QuarantineCheckpoint { IntentFlushed, Renamed, Removed }
internal sealed record ArchivePurgeApproval(Guid Receipt, Guid Id, DateTimeOffset GrantedAt);

// Fixed, private, current-user scope. There is no caller-supplied root, filename policy or
// alternative move implementation. Source identity is checked on the handle used for the rename.
internal sealed class WindowsQuarantineStore(TimeProvider clock, Action<QuarantineCheckpoint>? checkpoint = null, bool archives = false)
    : IQuarantineStore
{
    internal const string AppDirectory = "WindowsOptimizer";
    internal const string ScratchDirectory = "Scratch";
    internal const string ShelfDirectory = "Quarantine";
    internal const string ArchiveShelfDirectory = "DuplicateArchives";
    internal const string JournalName = "journal.v1";
    private const uint Read = 0x80000000, Write = 0x40000000, Delete = 0x00010000;
    private const uint ReadControl = 0x00020000, ReadAttributes = 0x80, Traverse = 0x20;
    private const uint NoFollow = 0x00200000, OpenDirectory = 0x02000000;
    private const uint Existing = 3, OpenOrCreate = 4, ShareWithoutDelete = 3;
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);

    private static readonly SecurityIdentifier AdminSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly Guid DownloadsId = new("374DE290-123F-4565-9164-39C4925E467B");

    internal CleanupPlan Preview(CancellationToken token)
    {
        var items = ImmutableArray.CreateBuilder<PreviewItem>();
        try
        {
            using var roots = OpenRoots(create: false, token, sourceOnly: archives);
            var remainingPairs = 16;
            foreach (var path in Directory.EnumerateFiles(roots.Source).Take(archives ? 128 : 256))
            {
                token.ThrowIfCancellationRequested();
                var name = Path.GetFileName(path);
                var retainedName = archives ? DownloadArchivePolicy.RetainedName(name) : null;
                if (archives ? retainedName is null : !OptimizerScratchPolicy.IsName(name)) continue;
                using var handle = OpenFile(path, Read | ReadControl);
                DuplicateArchiveEvidence? evidence = null;
                FileInformation file;
                long allocation;
                if (archives)
                {
                    if (remainingPairs-- == 0) break;
                    if (!TryArchive(roots, handle, path, token, out file, out allocation, out var hash)
                        || clock.GetUtcNow() - DateTimeOffset.FromFileTime(file.LastWrite) < DownloadArchivePolicy.MinimumAge)
                        continue;
                    var keptPath = Path.Combine(roots.Source, retainedName!);
                    using var kept = OpenFile(keptPath, Read | ReadControl);
                    if (!TryArchive(roots, kept, keptPath, token, out var original, out _, out var originalHash)
                        || original.FileSize != file.FileSize || originalHash != hash || Identity(original) == Identity(file)
                        || clock.GetUtcNow() - DateTimeOffset.FromFileTime(original.LastWrite) < DownloadArchivePolicy.MinimumAge)
                        continue;
                    evidence = new DuplicateArchiveEvidence(Identity(original), hash);
                }
                else if (!TryInspect(roots, handle, path, name, out file, out allocation)) continue;

                items.Add(new PreviewItem(items.Count + 1, name, archives ? DownloadArchivePolicy.Rule : OptimizerScratchPolicy.Rule,
                    true, archives ? "Same SHA-256 and length as a separate retained ZIP in Downloads."
                        : "Dedicated app scratch record with verified content and NTFS identity.",
                    file.FileSize, allocation, DateTimeOffset.FromFileTime(file.LastWrite), Identity(file))
                {
                    Location = archives ? CacheLocation.DownloadArchive : CacheLocation.OptimizerScratch,
                    RootIdentity = Identity(roots.SourceInfo), Action = PlanAction.Quarantine,
                    Protection = ProtectionClass.None, DuplicateArchive = evidence
                });
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            items.Clear();
        }
        var selected = items.ToImmutable();
        var allocationTotal = selected.Sum(item => item.AllocatedBytes ?? 0);
        return new CleanupPlan(clock.GetUtcNow(), selected, selected.Sum(item => item.LogicalBytes ?? 0),
            allocationTotal, allocationTotal);
    }

    internal void EnsureStorage()
    {
        using var roots = OpenRoots(create: true, default);
    }

    public IQuarantineSession? TryOpen()
    {
        Roots? roots = null;
        SafeFileHandle? handle = null;
        FileStream? stream = null;
        try
        {
            roots = OpenRoots(create: false, default);
            var path = Path.Combine(roots.Shelf, JournalName);
            handle = OpenFile(path, Read | Write | ReadControl, OpenOrCreate);
            if (!TryRegularFile(roots, handle, path, out _, out _) || !PrivateAcl(handle, roots.User, requireProtected: false))
                return null;
            stream = new FileStream(handle, FileAccess.ReadWrite);
            if (stream.Length == 0 && Directory.EnumerateFiles(roots.Shelf, "*.hold").Any())
                throw new IOException("Quarantined data exists without a usable journal.");
            var session = new Session(roots, stream, clock, checkpoint, archives);
            roots = null;
            stream = null;
            handle = null;
            return session;
        }
        finally
        {
            stream?.Dispose();
            handle?.Dispose();
            roots?.Dispose();
        }
    }

    internal (ItemState State, long? ReleasedAllocation) PurgeArchive(ArchivePurgeApproval approval, CancellationToken token)
    {
        if (!archives || approval.Receipt == Guid.Empty || approval.Id == Guid.Empty
            || !new MovePermit(approval.GrantedAt, approval.GrantedAt).AllowsAt(clock.GetUtcNow())
            || token.IsCancellationRequested) return (ItemState.Denied, null);
        try
        {
            using var session = (Session?)TryOpen();
            var ledger = session is null ? null : QuarantineEngine.ValidRecords(session);
            if (ledger is null || ledger.Value.Any(entry => QuarantineEngine.IsPending(entry.State)))
                return (ItemState.NeedsRecovery, null);
            var record = ledger.Value.SingleOrDefault(entry => entry.Receipt == approval.Receipt);
            if (record is not { State: QuarantineState.Quarantined } || record.LastPurgeApproval == approval.Id
                || approval.GrantedAt <= record.LastPurgeGrant)
                return (ItemState.Denied, null);
            var pending = record with
            {
                State = QuarantineState.Purging, LastPurgeApproval = approval.Id, LastPurgeGrant = approval.GrantedAt
            };
            return session!.Purge(pending, new MovePermit(approval.GrantedAt, approval.GrantedAt), token);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return (ItemState.NeedsRecovery, null);
        }
    }

    private sealed class Session(Roots roots, FileStream stream, TimeProvider clock,
        Action<QuarantineCheckpoint>? checkpoint, bool archives) : IQuarantineSession
    {
        private readonly NtfsQuarantineJournal _journal = new(stream, archives);

        public ImmutableArray<QuarantineRecord> Records() => _journal.Records;

        public void Save(QuarantineRecord record)
        {
            _journal.Save(record);
            if (record.State is QuarantineState.Prepared or QuarantineState.Restoring or QuarantineState.Purging)
                checkpoint?.Invoke(QuarantineCheckpoint.IntentFlushed);
        }

        public ItemState Move(QuarantineRecord record, MoveDirection direction, MovePermit permit, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (!RootMatches(record)) return ItemState.Denied;
            var restoring = direction == MoveDirection.ToOriginal;
            var source = restoring ? ShelfPath(record) : OriginalPath(record);
            using var handle = OpenFile(source, Read | ReadControl | Delete);
            if (handle.IsInvalid) return Marshal.GetLastPInvokeError() switch
            {
                2 or 3 => ItemState.Missing, 32 or 33 => ItemState.Locked, _ => ItemState.Denied
            };
            if (!MatchesItem(record, handle, source, token)) return ItemState.Changed;
            // Keep the independently verified original open exclusively until quarantine commits.
            using var retained = archives && !restoring
                ? OpenFile(Path.Combine(roots.Source, DownloadArchivePolicy.RetainedName(record.Item.Label)!), Read | ReadControl)
                : null;
            if (retained is not null)
            {
                if (!ValidRetained(record, retained, RetainedPath(record), token)) return ItemState.Changed;
            }
            var target = restoring ? roots.SourceHandle : roots.ShelfHandle;
            var targetPath = restoring ? roots.Source : roots.Shelf;
            var targetName = restoring ? record.Item.Label : ShelfName(record);
            if (!MatchesResolvedPath(target, targetPath)
                || !PrivateAcl(roots.SourceHandle, roots.User, requireProtected: !archives, allowAdmin: archives)
                || !PrivateAcl(roots.ShelfHandle, roots.User, requireProtected: true)) return ItemState.Changed;
            token.ThrowIfCancellationRequested();
            if (!permit.AllowsAt(clock.GetUtcNow())) return ItemState.Stopped;
            var status = RenameWithoutReplacement(handle, target, targetName);
            if (status == 0)
            {
                checkpoint?.Invoke(QuarantineCheckpoint.Renamed);
                return ItemState.Verified;
            }
            return RtlNtStatusToDosError(status) switch
            {
                80 or 183 => ItemState.Collision, 32 or 33 => ItemState.Locked, 5 => ItemState.Denied,
                _ => ItemState.Error
            };
        }

        internal (ItemState State, long? ReleasedAllocation) Purge(QuarantineRecord record,
            MovePermit permit, CancellationToken token)
        {
            if (!archives || !RootMatches(record) || token.IsCancellationRequested) return (ItemState.Denied, null);
            var retainedPath = RetainedPath(record);
            using var retained = OpenFile(retainedPath, Read | ReadControl);
            if (!ValidRetained(record, retained, retainedPath, token)) return (ItemState.Changed, null);

            var heldPath = ShelfPath(record);
            using (var held = OpenFile(heldPath, Read | ReadControl | Delete))
            {
                if (!MatchesItem(record, held, heldPath, token)) return (ItemState.Changed, null);
                Save(record);
                if (!token.IsCancellationRequested && permit.AllowsAt(clock.GetUtcNow())
                    && PrivateAcl(roots.SourceHandle, roots.User, requireProtected: false, allowAdmin: true)
                    && PrivateAcl(roots.ShelfHandle, roots.User, requireProtected: true)
                    && MatchesItem(record, held, heldPath)
                    && ValidRetained(record, retained, retainedPath, default)
                    && !token.IsCancellationRequested && permit.AllowsAt(clock.GetUtcNow()))
                {
                    const int fileDispositionInformation = 13;
                    var status = NtSetInformationFile(held, out _, [1], 1, fileDispositionInformation);
                    if (status != 0)
                    {
                        Save(record with { State = QuarantineState.Quarantined });
                        return (ItemState.Denied, null);
                    }
                }
                else
                {
                    Save(record with { State = QuarantineState.Quarantined });
                    return (ItemState.Stopped, null);
                }
            }

            checkpoint?.Invoke(QuarantineCheckpoint.Removed);
            using var probe = OpenFile(heldPath, Read | ReadControl);
            if (!probe.IsInvalid || Marshal.GetLastPInvokeError() is not (2 or 3))
                return (ItemState.NeedsRecovery, null);
            Save(record with { State = QuarantineState.Purged });
            return (ItemState.Purged, record.Item.AllocatedBytes);
        }

        private string RetainedPath(QuarantineRecord record) =>
            Path.Combine(roots.Source, DownloadArchivePolicy.RetainedName(record.Item.Label)!);

        private bool ValidRetained(QuarantineRecord record, SafeFileHandle retained, string path, CancellationToken token) =>
            TryArchive(roots, retained, path, token, out var evidence, out _, out var hash)
            && record.Item.DuplicateArchive == new DuplicateArchiveEvidence(Identity(evidence), hash)
            && evidence.FileSize == record.Item.LogicalBytes;

        public VerifiedLocation Verify(QuarantineRecord record)
        {
            if (!RootMatches(record)) return VerifiedLocation.Unknown;
            var original = Observe(record, OriginalPath(record));
            var shelf = Observe(record, ShelfPath(record));
            if (original == Observation.Same && shelf == Observation.Absent) return VerifiedLocation.Original;
            // A different present original is a restore collision. Preserve both files.
            if (shelf == Observation.Same && original is Observation.Absent or Observation.Different)
                return VerifiedLocation.Quarantine;
            if (archives && record.LastPurgeApproval.HasValue && shelf == Observation.Absent
                && original is Observation.Absent or Observation.Different)
            {
                var retainedPath = RetainedPath(record);
                using var retained = OpenFile(retainedPath, Read | ReadControl);
                if (ValidRetained(record, retained, retainedPath, default)) return VerifiedLocation.Removed;
            }
            return VerifiedLocation.Unknown;
        }

        private Observation Observe(QuarantineRecord record, string path)
        {
            using var file = OpenFile(path, Read | ReadControl);
            if (file.IsInvalid) return Marshal.GetLastPInvokeError() is 2 or 3
                ? Observation.Absent : Observation.Unavailable;
            return MatchesItem(record, file, path) ? Observation.Same : Observation.Different;
        }

        private bool RootMatches(QuarantineRecord record) => (archives ? DownloadArchivePolicy.IsTarget(record.Item) : OptimizerScratchPolicy.IsTarget(record.Item))
            && record.Receipt != Guid.Empty && record.Item.RootIdentity == Identity(roots.SourceInfo)
            && MatchesResolvedPath(roots.SourceHandle, roots.Source) && MatchesResolvedPath(roots.ShelfHandle, roots.Shelf);

        private bool MatchesItem(QuarantineRecord record, SafeFileHandle handle, string source,
            CancellationToken token = default)
        {
            FileInformation file;
            long allocation;
            if (archives)
            {
                if (!TryArchive(roots, handle, source, token, out file, out allocation, out var digest)
                    || record.Item.DuplicateArchive?.Sha256 != digest) return false;
            }
            else if (!TryInspect(roots, handle, source, record.Item.Label, out file, out allocation)) return false;
            return Identity(file) == record.Item.Identity && allocation == record.Item.AllocatedBytes
                && file.LastWrite == record.Item.LastWrite?.ToFileTime();
        }

        private string OriginalPath(QuarantineRecord record) => Path.Combine(roots.Source, record.Item.Label);
        private string ShelfPath(QuarantineRecord record) => Path.Combine(roots.Shelf, ShelfName(record));
        private static string ShelfName(QuarantineRecord record) => record.Receipt.ToString("N") + ".hold";
        private enum Observation { Absent, Same, Different, Unavailable }

        public void Dispose()
        {
            stream.Dispose();
            roots.Dispose();
        }
    }

    private static bool TryInspect(Roots roots, SafeFileHandle handle, string path, string name,
        out FileInformation file, out long allocation)
    {
        allocation = 0;
        if (!TryRegularFile(roots, handle, path, out file, out allocation)
            || file.FileSize != OptimizerScratchPolicy.Length) return false;
        // A short NTFS-resident stream may report zero allocated bytes. Reserve at least its logical size.
        allocation = Math.Max(allocation, file.FileSize);
        Span<byte> actual = stackalloc byte[OptimizerScratchPolicy.Length];
        return RandomAccess.Read(handle, actual, 0) == actual.Length
            && CryptographicOperations.FixedTimeEquals(SHA256.HashData(actual), SHA256.HashData(OptimizerScratchPolicy.Contents(name)));
    }

    private static bool TryArchive(Roots roots, SafeFileHandle handle, string path, CancellationToken token,
        out FileInformation file, out long allocation, out string digest)
    {
        digest = string.Empty;
        if (!TryRegularFile(roots, handle, path, out file, out allocation)
            || file.FileSize is < 4 or > DownloadArchivePolicy.FileLimitBytes
            || !PrivateAcl(handle, roots.User, requireProtected: false, allowAdmin: true)) return false;
        if (allocation <= 0) return false;
        Span<byte> signature = stackalloc byte[4];
        if (RandomAccess.Read(handle, signature, 0) != signature.Length
            || !signature.SequenceEqual("PK\u0003\u0004"u8)) return false;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[64 * 1024];
        for (long offset = 0; offset < file.FileSize;)
        {
            token.ThrowIfCancellationRequested();
            var bytes = RandomAccess.Read(handle, buffer.AsSpan(0, (int)Math.Min(buffer.Length, file.FileSize - offset)), offset);
            if (bytes == 0) return false;
            sha.AppendData(buffer, 0, bytes);
            offset += bytes;
        }
        digest = Convert.ToHexString(sha.GetHashAndReset());
        return true;
    }

    private static bool TryRegularFile(Roots roots, SafeFileHandle handle, string path,
        out FileInformation file, out long allocation)
    {
        file = default;
        allocation = 0;
        return !handle.IsInvalid && GetFileInformationByHandle(handle, out file)
            && (file.Attributes & ProtectedFile) == 0 && file.LinkCount == 1 && file.FileId != 0
            && file.VolumeSerial == roots.SourceInfo.VolumeSerial && MatchesResolvedPath(handle, path)
            && CheckOwner(handle, roots.User) == CacheCheck.Verified
            && TryGetUnnamedStream(handle, out var length, out allocation) && length == file.FileSize;
    }

    private static SafeFileHandle OpenFile(string path, uint access, uint disposition = Existing) =>
        CreateFileW(path, access, 0, IntPtr.Zero, disposition, NoFollow, IntPtr.Zero);

    private Roots OpenRoots(bool create, CancellationToken token, bool sourceOnly = false)
    {
        if (!CleanupEnvironment.AllowsMutation())
            throw new UnauthorizedAccessException("Cleanup on this Windows product is disabled.");
        using var identity = WindowsIdentity.GetCurrent();
        var user = identity.User ?? throw new UnauthorizedAccessException("User identity unavailable.");
        var principal = new WindowsPrincipal(identity);
        var admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        if (identity.IsSystem || principal.IsInRole(admin) || identity.Groups?.Contains(admin) != false)
            throw new UnauthorizedAccessException("An ordinary non-Administrators user is required.");

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(profile) || local != Path.Combine(profile, "AppData", "Local")
            || !IsSafeLocalDirectory(local, token)) throw new IOException("Local NTFS profile scope could not be verified.");
        var handles = new List<SafeFileHandle>();
        try
        {
            var ancestors = new Stack<string>();
            for (DirectoryInfo? directory = new(local); directory is not null; directory = directory.Parent)
                ancestors.Push(directory.FullName);
            uint? volume = null;
            foreach (var ancestor in ancestors)
            {
                token.ThrowIfCancellationRequested();
                Pin(ancestor, false, out var info);
                volume ??= info.VolumeSerial;
            }
            var app = Path.Combine(local, AppDirectory);
            var source = archives ? DefaultDownloads(profile) : Path.Combine(app, ScratchDirectory);
            var shelf = Path.Combine(app, archives ? ArchiveShelfDirectory : ShelfDirectory);
            if (!sourceOnly) OpenPrivate(app);
            var sourceHandle = archives ? Pin(source, true, out _, allowAdmin: true) : OpenPrivate(source);
            if (!GetFileInformationByHandle(sourceHandle, out var sourceInfo)) throw new IOException("Source identity unavailable.");
            // Preview on a fresh profile neither creates nor requires a quarantine directory.
            var shelfHandle = sourceOnly ? sourceHandle : OpenPrivate(shelf);
            return new Roots(user, handles, source, shelf, sourceHandle, shelfHandle, sourceInfo);

            SafeFileHandle Pin(string path, bool checkPrivate, out FileInformation info, bool allowAdmin = false)
            {
                const uint forbidden = (uint)(FileAttributes.ReparsePoint | FileAttributes.Offline) | 0x00440000;
                var access = ReadAttributes | Traverse | (checkPrivate ? ReadControl : 0);
                var handle = CreateFileW(path, access, ShareWithoutDelete, IntPtr.Zero, Existing,
                    NoFollow | OpenDirectory, IntPtr.Zero);
                handles.Add(handle);
                if (handle.IsInvalid || !GetFileInformationByHandle(handle, out info) || info.FileId == 0
                    || (info.Attributes & forbidden) != 0 || (info.Attributes & (uint)FileAttributes.Directory) == 0
                    || (volume is not null && volume != info.VolumeSerial) || !MatchesResolvedPath(handle, path)
                    || (checkPrivate && !PrivateAcl(handle, user, requireProtected: !allowAdmin, allowAdmin: allowAdmin)))
                    throw new IOException("Private NTFS directory could not be verified.");
                return handle;
            }

            SafeFileHandle OpenPrivate(string path)
            {
                if (create && !Directory.Exists(path))
                {
                    var acl = new DirectorySecurity();
                    acl.SetOwner(user);
                    acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                    foreach (var sid in new[] { user, SystemSid })
                        acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                            PropagationFlags.None, AccessControlType.Allow));
                    new DirectoryInfo(path).Create(acl);
                }
                return Pin(path, true, out _);
            }
        }
        catch
        {
            foreach (var handle in handles) handle.Dispose();
            throw;
        }
    }

    private static bool PrivateAcl(SafeFileHandle handle, SecurityIdentifier user, bool requireProtected, bool allowAdmin = false)
    {
        const uint ownerAndDacl = 5;
        var result = GetFileSecurityInfo(handle, 1, ownerAndDacl, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
            IntPtr.Zero, out var descriptor);
        try
        {
            if (result != 0 || descriptor == IntPtr.Zero) return false;
            var length = GetSecurityDescriptorLength(descriptor);
            if (length is < 20 or > 65536) return false;
            var bytes = new byte[(int)length];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            var security = new RawSecurityDescriptor(bytes, 0);
            if (security.Owner is not { } owner || !user.Equals(owner) || security.DiscretionaryAcl is not { Count: > 0 } acl
                || (requireProtected && !security.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected)))
                return false;
            return acl.Cast<GenericAce>().All(ace => ace is CommonAce { AceQualifier: AceQualifier.AccessAllowed,
                IsCallback: false } access && (user.Equals(access.SecurityIdentifier) || SystemSid.Equals(access.SecurityIdentifier)
                    || (allowAdmin && AdminSid.Equals(access.SecurityIdentifier))));
        }
        finally
        {
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
        }
    }

    private static string DefaultDownloads(string profile)
    {
        var path = Path.Combine(profile, "Downloads");
        var id = DownloadsId;
        var result = SHGetKnownFolderPath(in id, 0, IntPtr.Zero, out var address);
        try
        {
            if (result != 0 || Marshal.PtrToStringUni(address) != path)
                throw new IOException("The default local Downloads folder could not be verified.");
            return path;
        }
        finally
        {
            Marshal.FreeCoTaskMem(address);
        }
    }

    [DllImport("shell32.dll", ExactSpelling = true)]
    private static extern int SHGetKnownFolderPath(in Guid folder, uint flags, IntPtr token, out IntPtr path);

    internal (string Volume, uint Serial, long Bytes)? FreeSpace()
    {
        try
        {
            using var roots = OpenRoots(create: false, default, sourceOnly: archives);
            var volume = Path.GetPathRoot(roots.Source)!;
            return (volume, roots.SourceInfo.VolumeSerial, new DriveInfo(volume).AvailableFreeSpace);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static int RenameWithoutReplacement(SafeFileHandle source, SafeFileHandle targetDirectory, string name)
    {
        // x64 FILE_RENAME_INFORMATION has a 24-byte padded header. Use the kernel API
        // for the documented directory-handle-relative rename; never resolve a mutable path here.
        var bytes = Encoding.Unicode.GetBytes(name);
        var buffer = new byte[24 + bytes.Length];
        BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(8), targetDirectory.DangerousGetHandle().ToInt64());
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(16), bytes.Length);
        bytes.CopyTo(buffer.AsSpan(20));
        return NtSetInformationFile(source, out _, buffer, (uint)buffer.Length, 10);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock
    {
        public IntPtr Status;
        public UIntPtr Information;
    }

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int NtSetInformationFile(SafeFileHandle file, out IoStatusBlock status,
        byte[] information, uint bufferSize, int fileInfoClass);

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern uint RtlNtStatusToDosError(int status);

    [DllImport("advapi32.dll", EntryPoint = "GetSecurityInfo", ExactSpelling = true)]
    private static extern uint GetFileSecurityInfo(SafeFileHandle file, uint objectType, uint flags,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

    private sealed record Roots(SecurityIdentifier User, List<SafeFileHandle> Handles, string Source,
        string Shelf, SafeFileHandle SourceHandle, SafeFileHandle ShelfHandle, FileInformation SourceInfo) : IDisposable
    {
        public void Dispose()
        {
            for (var i = Handles.Count - 1; i >= 0; i--) Handles[i].Dispose();
        }
    }
}
