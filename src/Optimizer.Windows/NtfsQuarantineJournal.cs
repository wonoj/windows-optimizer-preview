using System.Collections.Immutable;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Optimizer.Core;

namespace Optimizer.Windows;

// The store keeps one exclusive, checked handle for the session. Each complete frame has a digest.
// A process killed during append can leave only an unterminated tail; it is never a committed intent.
internal sealed class NtfsQuarantineJournal
{
    private readonly bool _archives;
    private const int MaxBytes = 2 * 1024 * 1024;
    private const int FrameLimit = 4096;
    private readonly FileStream _stream;
    private readonly Dictionary<Guid, QuarantineRecord> _records = [];
    private long _validLength;

    internal NtfsQuarantineJournal(FileStream stream, bool archives)
    {
        _stream = stream;
        _archives = archives;
        if (stream.Length > MaxBytes) throw new IOException("Quarantine journal size is invalid.");
        var data = new byte[(int)stream.Length];
        stream.ReadExactly(data);
        for (var start = 0; start < data.Length;)
        {
            var remaining = data.AsSpan(start);
            var end = remaining.IndexOf((byte)'\n');
            if (end < 0)
            {
                if (remaining.Length > FrameLimit) throw new IOException("Invalid quarantine journal tail.");
                break;
            }
            var record = Decode(remaining[..end]);
            Remember(record);
            start += end + 1;
            _validLength = start;
        }
    }

    internal ImmutableArray<QuarantineRecord> Records => [.. _records.Values];

    internal void Save(QuarantineRecord record)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(record);
        var frame = Encoding.ASCII.GetBytes(Convert.ToHexString(SHA256.HashData(json)) + " "
            + Convert.ToBase64String(json) + "\n");
        var pending = QuarantineEngine.IsPending(record.State) && record.State != QuarantineState.NeedsRecovery;
        if (frame.Length > FrameLimit || _validLength + frame.Length + (pending ? FrameLimit : 0) > MaxBytes)
            throw new IOException("Quarantine journal capacity reached.");

        Validate(record);
        if (_stream.Length != _validLength) _stream.SetLength(_validLength);
        _stream.Position = _validLength;
        _stream.Write(frame);
        _stream.Flush(flushToDisk: true);
        _validLength += frame.Length;
        _records[record.Receipt] = record;
    }

    private void Remember(QuarantineRecord record)
    {
        Validate(record);
        _records[record.Receipt] = record;
    }

    private void Validate(QuarantineRecord record)
    {
        if (record is not { Item: { Candidate: true, Action: PlanAction.Quarantine, Protection: ProtectionClass.None,
                Id: > 0, LastWrite: not null, AllocatedBytes: > 0, Identity: not null, RootIdentity: not null } }
            || record.Receipt == Guid.Empty || record.PlanId == Guid.Empty || !Enum.IsDefined(record.State)
            || !(_archives ? DownloadArchivePolicy.IsTarget(record.Item) : OptimizerScratchPolicy.IsTarget(record.Item)))
            throw new IOException("Invalid quarantine journal record.");
        if (_records.TryGetValue(record.Receipt, out var prior))
        {
            var permitted = prior.State switch
            {
                QuarantineState.Prepared => record.State is QuarantineState.Aborted or QuarantineState.Quarantined or QuarantineState.NeedsRecovery,
                QuarantineState.Quarantined => record.State == QuarantineState.Restoring
                    || (_archives && record.State == QuarantineState.Purging),
                QuarantineState.Purging => record.State is QuarantineState.Quarantined or QuarantineState.Purged or QuarantineState.NeedsRecovery,
                QuarantineState.Restoring => record.State is QuarantineState.Quarantined or QuarantineState.Restored or QuarantineState.NeedsRecovery,
                QuarantineState.NeedsRecovery => record.State is QuarantineState.Aborted or QuarantineState.Quarantined
                    or QuarantineState.Restored or QuarantineState.NeedsRecovery
                    || (_archives && record.State == QuarantineState.Purged),
                _ => false
            };
            if (record.State == QuarantineState.Purging && (record.LastPurgeApproval is null
                || record.LastPurgeApproval == Guid.Empty || record.LastPurgeApproval == prior.LastPurgeApproval
                || record.LastPurgeGrant is null || record.LastPurgeGrant <= prior.LastPurgeGrant))
                throw new IOException("Invalid archive removal approval.");
            if (!permitted || prior.PlanId != record.PlanId || prior.Item != record.Item || prior.At != record.At)
                throw new IOException("Invalid quarantine journal transition.");
        }
        else if (record.State != QuarantineState.Prepared || _records.Count >= QuarantineEngine.RecordLimit)
        {
            throw new IOException("Invalid first quarantine journal record.");
        }
    }

    private static QuarantineRecord Decode(ReadOnlySpan<byte> frame)
    {
        if (frame.Length is < 66 or > FrameLimit || frame[64] != ' ')
            throw new IOException("Invalid quarantine journal frame.");
        try
        {
            var json = Convert.FromBase64String(Encoding.ASCII.GetString(frame[65..]));
            var digest = Convert.FromHexString(Encoding.ASCII.GetString(frame[..64]));
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(json), digest))
                throw new IOException("Quarantine journal digest mismatch.");
            return JsonSerializer.Deserialize<QuarantineRecord>(json)
                ?? throw new IOException("Empty quarantine journal record.");
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            throw new IOException("Invalid quarantine journal encoding.", ex);
        }
    }
}
