using System.Buffers.Binary;
using System.Collections.Immutable;
using System.IO;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Optimizer.Core;

namespace Optimizer.Windows;

internal sealed class WindowsCacheReader : ICacheReader
{
    private const int EntryLimit = 384;
    private static readonly (CacheLocation Location, string RelativeRoot)[] Roots =
    [
        (CacheLocation.EdgeDefault, @"Microsoft\Edge\User Data\Default\Cache\Cache_Data"),
        (CacheLocation.ChromeDefault, @"Google\Chrome\User Data\Default\Cache\Cache_Data")
    ];
    private const uint RedirectedOrOffline = (uint)(FileAttributes.ReparsePoint | FileAttributes.Offline) | 0x00440000;
    internal const uint ProtectedFile = RedirectedOrOffline | (uint)(FileAttributes.ReadOnly | FileAttributes.System
        | FileAttributes.Hidden | FileAttributes.Encrypted | FileAttributes.SparseFile | FileAttributes.Compressed
        | FileAttributes.Directory | FileAttributes.Device | FileAttributes.Temporary);

    public CacheScan Read(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(local) || string.IsNullOrEmpty(profile) ||
            !string.Equals(local, Path.Combine(profile, "AppData", "Local"), StringComparison.OrdinalIgnoreCase))
            return new CacheScan([], CleanupPolicy.Scope, "Default current-user LocalAppData path was unavailable.");
        using var user = WindowsIdentity.GetCurrent();
        if (user.User is not { } userSid)
            return new CacheScan([], CleanupPolicy.Scope, "Current ownership identity is unavailable.");

        var now = DateTimeOffset.UtcNow;
        var entries = ImmutableArray.CreateBuilder<CacheEntry>();
        var coverage = new List<string>();
        foreach (var (location, relative) in Roots)
        {
            var status = ReadRoot(Path.Combine(local, relative), location, userSid, entries, now, cancellationToken);
            coverage.Add($"{CleanupPolicy.LocationName(location)}: {status}");
        }
        cancellationToken.ThrowIfCancellationRequested();
        return new CacheScan(entries.ToImmutable(), CleanupPolicy.Scope, string.Join(" ", coverage));
    }

    private static string ReadRoot(string root, CacheLocation location, SecurityIdentifier user,
        ImmutableArray<CacheEntry>.Builder entries, DateTimeOffset now, CancellationToken token)
    {
        var count = 0;
        try
        {
            token.ThrowIfCancellationRequested();
            if (!IsSafeLocalDirectory(root, token)) return "local NTFS scope could not be verified.";
            const uint readAttributes = 0x00000080;
            const uint shareReadAndWrite = 3;
            const uint openDirectoryWithoutFollowingReparse = 0x02200000;
            using var directory = CreateFileW(root, readAttributes, shareReadAndWrite, IntPtr.Zero,
                3, openDirectoryWithoutFollowingReparse, IntPtr.Zero);
            if (directory.IsInvalid || !MatchesResolvedPath(directory, root) ||
                !GetFileInformationByHandle(directory, out var folder) || (folder.Attributes & RedirectedOrOffline) != 0 ||
                (folder.Attributes & (uint)FileAttributes.Directory) == 0 || folder.FileId == 0)
                return "directory identity could not be verified.";

            var names = new FileSystemEnumerable<(string Name, FileAttributes Attributes, DateTimeOffset LastWrite)>(root,
                (ref FileSystemEntry entry) => (entry.FileName.ToString(), entry.Attributes, entry.LastWriteTimeUtc),
                new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false, RecurseSubdirectories = false });
            var rootId = Identity(folder);
            foreach (var (name, attributes, modified) in names)
            {
                token.ThrowIfCancellationRequested();
                if (count == EntryLimit) return $"partial, {EntryLimit}-entry limit reached.";
                count++;
                CacheEntry entry;
                if (!CleanupPolicy.IsRecognizedName(name))
                    entry = new CacheEntry(name, null, null, null, CacheCheck.UnsupportedName);
                else if (((uint)attributes & ProtectedFile) != 0)
                    entry = new CacheEntry(name, null, null, null, CacheCheck.Protected);
                else if (now - modified < CleanupPolicy.MinimumAge)
                    entry = new CacheEntry(name, null, modified, null, CacheCheck.Recent);
                else
                    entry = Inspect(Path.Combine(root, name), name, user, folder.VolumeSerial);
                entries.Add(entry with { Location = location, RootIdentity = rootId });
            }
            return $"{count} direct entries inspected.";
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return count == 0 ? "default directory unavailable." : "directory disappeared during partial inspection.";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
        {
            return "directory inaccessible or only partially read.";
        }
    }

    internal static bool IsSafeLocalDirectory(string root, CancellationToken token)
    {
        if (root.Length < 4 || !char.IsAsciiLetter(root[0]) || root[1] != ':' || root[2] != '\\'
            || root.AsSpan(2).Contains(':') || !string.Equals(root, Path.GetFullPath(root), StringComparison.Ordinal))
            return false;
        var volume = new DriveInfo(root[..3]);
        if (volume.DriveType != DriveType.Fixed || !string.Equals(volume.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
            return false;
        var ancestors = new Stack<string>();
        for (DirectoryInfo? directory = new(root); directory is not null; directory = directory.Parent)
            ancestors.Push(directory.FullName);
        foreach (var ancestor in ancestors)
        {
            token.ThrowIfCancellationRequested();
            var attributes = File.GetAttributes(ancestor);
            if (((uint)attributes & RedirectedOrOffline) != 0 || !attributes.HasFlag(FileAttributes.Directory)) return false;
        }
        return true;
    }

    internal static string Identity(FileInformation file) => $"{file.VolumeSerial:X8}:{file.FileId:X16}";

    internal static bool MatchesResolvedPath(SafeFileHandle handle, string path)
    {
        var resolved = new StringBuilder(1024);
        var length = GetFinalPathNameByHandleW(handle, resolved, (uint)resolved.Capacity, 0);
        return length > 0 && length < resolved.Capacity && string.Equals(resolved.ToString(), @"\\?\" + path, StringComparison.Ordinal);
    }

    private static CacheEntry Inspect(string path, string name, SecurityIdentifier user, uint volume)
    {
        CacheEntry Skip(CacheCheck check) => new(name, null, null, null, check);

        const uint read = 0x80000000;
        const uint openExisting = 3;
        const uint openReparsePoint = 0x00200000;
        using var handle = CreateFileW(path, read, 0, IntPtr.Zero, openExisting, openReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
            return Skip(Marshal.GetLastPInvokeError() switch
            {
                2 or 3 => CacheCheck.Missing,
                32 or 33 => CacheCheck.InUse,
                _ => CacheCheck.Inaccessible
            });

        if (!GetFileInformationByHandle(handle, out var file)) return Skip(CacheCheck.Inaccessible);
        if ((file.Attributes & ProtectedFile) != 0) return Skip(CacheCheck.Protected);
        if (file.LinkCount != 1) return Skip(file.LinkCount > 1 ? CacheCheck.HardLink : CacheCheck.Inaccessible);
        if (file.VolumeSerial != volume || !MatchesResolvedPath(handle, path)) return Skip(CacheCheck.UnknownScope);

        var ownerCheck = CheckOwner(handle, user);
        if (ownerCheck != CacheCheck.Verified) return Skip(ownerCheck);
        if (!TryGetUnnamedStream(handle, out var streamLength, out var allocation)) return Skip(CacheCheck.AlternateStream);
        var verifiedFraming = false;
        if (name.Length == 18)
        {
            if (file.FileSize < 49) return Skip(CacheCheck.InvalidFormat);
            Span<byte> header = stackalloc byte[24];
            Span<byte> footer = stackalloc byte[24];
            try
            {
                verifiedFraming = RandomAccess.Read(handle, header, 0) == header.Length
                    && RandomAccess.Read(handle, footer, file.FileSize - footer.Length) == footer.Length
                    && CleanupPolicy.HasSimpleCacheFraming(header, footer, file.FileSize, name);
            }
            catch (IOException)
            {
                return Skip(CacheCheck.Inaccessible);
            }
            if (!verifiedFraming) return Skip(CacheCheck.InvalidFormat);
        }
        if (!GetFileInformationByHandle(handle, out var current) || file.LastWrite != current.LastWrite
            || file.FileSize != current.FileSize || file.LinkCount != current.LinkCount
            || file.Attributes != current.Attributes || file.FileId != current.FileId
            || file.VolumeSerial != current.VolumeSerial)
            return Skip(CacheCheck.Changed);

        if (file.FileId == 0 || file.FileSize < 0 || allocation < 0
            || file.FileSize != streamLength)
            return Skip(CacheCheck.Inaccessible);
        DateTimeOffset modified;
        try
        {
            modified = DateTimeOffset.FromFileTime(file.LastWrite).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return Skip(CacheCheck.Inaccessible);
        }
        return new CacheEntry(name, file.FileSize, modified, Identity(file), CacheCheck.Verified)
        {
            AllocatedBytes = allocation,
            VerifiedFraming = verifiedFraming
        };
    }

    internal static CacheCheck CheckOwner(SafeFileHandle handle, SecurityIdentifier user)
    {
        var result = GetSecurityInfo(handle, 1, 1, out var owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out var descriptor);
        try
        {
            if (result != 0 || owner == IntPtr.Zero) return CacheCheck.OwnershipUnknown;
            return user.Equals(new SecurityIdentifier(owner)) ? CacheCheck.Verified : CacheCheck.DifferentOwner;
        }
        finally
        {
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
        }
    }

    internal static bool TryGetUnnamedStream(SafeFileHandle handle, out long length, out long allocation)
    {
        var stream = new byte[128];
        const int fileStreamInfo = 7;
        length = allocation = -1;
        if (!GetFileInformationByHandleEx(handle, fileStreamInfo, stream, (uint)stream.Length)
            || BinaryPrimitives.ReadUInt32LittleEndian(stream) != 0
            || BinaryPrimitives.ReadInt32LittleEndian(stream.AsSpan(4)) != 14
            || Encoding.Unicode.GetString(stream, 24, 14) != "::$DATA") return false;
        length = BinaryPrimitives.ReadInt64LittleEndian(stream.AsSpan(8));
        allocation = BinaryPrimitives.ReadInt64LittleEndian(stream.AsSpan(16));
        return length >= 0 && allocation >= 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FileInformation
    {
        public uint Attributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh, VolumeSerial;
        public uint SizeHigh, SizeLow, LinkCount, IndexHigh, IndexLow;
        public long LastWrite => ((long)WriteHigh << 32) | WriteLow;
        public long FileSize => ((long)SizeHigh << 32) | SizeLow;
        public ulong FileId => ((ulong)IndexHigh << 32) | IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    internal static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr attributes,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
        [Out] byte[] buffer, uint size);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, uint objectType, uint flags,
        out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    internal static extern IntPtr LocalFree(IntPtr memory);
}
