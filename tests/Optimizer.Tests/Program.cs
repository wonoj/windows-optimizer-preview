using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Security.Cryptography;
using Optimizer.Core;

#if WINDOWS
if (args is ["--native-download-worker", var downloadStage, var receipt])
    return NativeDownloadTests.CrashWorker(downloadStage, receipt);
if (args is ["--native-t05-worker", var stage, var action, var label])
    return NativeQuarantineTests.CrashWorker(stage, action, label);
if (args is ["--native-protection"])
{
    NativeProtectionTests.Run();
    NativeQuarantineTests.Run();
    NativeDownloadTests.Run();
}
#endif

var now = new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);
var clock = new FixedClock(now);
var tests = new (string Name, Func<Task> Run)[]
{
    Sync("T02 permits mutation only on the qualified native Server edition", () =>
    {
        const System.Runtime.InteropServices.Architecture x64 = global::System.Runtime.InteropServices.Architecture.X64;
        const System.Runtime.InteropServices.Architecture arm64 = global::System.Runtime.InteropServices.Architecture.Arm64;
        Version expected = new(10, 0, 26100);
        True(QualificationBoundary.AllowsMutation(expected, QualificationBoundary.ServerDatacenter, x64, x64),
            "Exact validated Windows Server product");
        True(!QualificationBoundary.AllowsMutation(expected, 0x30, x64, x64)
            && !QualificationBoundary.AllowsMutation(new Version(10, 0, 26200), QualificationBoundary.ServerDatacenter, x64, x64)
            && !QualificationBoundary.AllowsMutation(expected, QualificationBoundary.ServerDatacenter, arm64, x64)
            && !QualificationBoundary.AllowsMutation(expected, 0, x64, x64),
            "Windows client sharing the build, different build, emulation and unknown SKU are read-only");
    }),
    Sync("T02 restricts duplicate ZIP naming to one local sibling", () =>
    {
        Equal("Release-2026.1.zip", DownloadArchivePolicy.RetainedName("Release-2026.1 (1).zip"));
        foreach (var unsafeName in new[] { "release (2).zip", "release (1).zip:secret", "release (1) (1).zip",
            "nested\\release (1).zip", "../release (1).zip", "NUL (1).zip", "COM1.foo (1).zip", "秘密 (1).zip" })
            Equal(null, DownloadArchivePolicy.RetainedName(unsafeName));
    }),
    Sync("T01 sustained CPU and memory", () =>
    {
        var result = Diagnostics.Analyze(System(Series([91, 92, 93, 12], [7, 8, 9, 20], [90, 91, 92, 61])));
        Equal(FindingStatus.Pressure, result[0].Status);
        Equal(FindingStatus.Pressure, result[1].Status);
        Equal(FindingStatus.Unknown, result[2].Status);
        Equal(FindingStatus.Watch, result[3].Status);
    }),
    Sync("T01 single spike and conflicting memory", () =>
    {
        var result = Diagnostics.Analyze(System(Series([99, 5, 6, 8], [6, 6, 20, 20], [60, 61, 90, 90])));
        Equal(FindingStatus.Watch, result[0].Status);
        Equal(FindingStatus.Watch, result[1].Status);
        True(result[1].Evidence.Contains("only one threshold", StringComparison.Ordinal), "non-overlapping signals");
    }),
    Sync("T01 missing, invalid and out-of-order evidence", () =>
    {
        var samples = Series([91, double.NaN, 91, 91], [101, 6, null, 6], [90, 90, 90, null]);
        var result = Diagnostics.Analyze(System(samples));
        Equal(FindingStatus.Watch, result[0].Status);
        Equal(FindingStatus.Unknown, result[1].Status);
        Equal(FindingStatus.Unknown, Diagnostics.Analyze(System(samples.Select(sample => sample with { At = now }).ToImmutableArray()))[0].Status);
    }),
    Sync("T01 long sampling gaps break a sustained run", () =>
    {
        var samples = Series([92, 93, 94], [25, 25, 25], [50, 50, 50]);
        samples = samples.SetItem(2, samples[2] with { At = now.AddMinutes(1) });
        Equal(FindingStatus.Watch, Diagnostics.Analyze(System(samples))[0].Status);
    }),
    Sync("T01 I/O latency depends on operation rate", () =>
    {
        var baseSamples = Series([10, 20, 30], [25, 25, 25], [70, 70, 70]);
        var result = Diagnostics.Analyze(System(baseSamples.Select(sample => sample with
            { ReadsPerSecond = 0, WritesPerSecond = 0, ReadMilliseconds = 500, WriteMilliseconds = 500 }).ToImmutableArray()));
        Equal(FindingStatus.NoSustainedSignal, result[2].Status);
        result = Diagnostics.Analyze(System(baseSamples.Select(sample => sample with
            { ReadsPerSecond = 5, WritesPerSecond = null, ReadMilliseconds = 30 }).ToImmutableArray()));
        Equal(FindingStatus.Pressure, result[2].Status);
        result = Diagnostics.Analyze(System(baseSamples.Select(sample => sample with
            { ReadsPerSecond = 5, WritesPerSecond = 0, ReadMilliseconds = double.PositiveInfinity }).ToImmutableArray()));
        Equal(FindingStatus.Unknown, result[2].Status);
    }),
    Sync("T01 rejects underspaced pressure and distinguishes missing commit evidence", () =>
    {
        var samples = Series([95, 94, 96], [5, 5, 5], [null, null, null])
            .Select((sample, index) => sample with { At = now.AddMilliseconds(index * 50) }).ToImmutableArray();
        var findings = Diagnostics.Analyze(System(samples));
        Equal(FindingStatus.Unknown, findings[0].Status);
        Equal(FindingStatus.Unknown, findings[1].Status);
        True(!findings[1].Evidence.Contains("only one threshold", StringComparison.Ordinal), "missing memory samples");
        True(findings[0].Context!.Contains("Insufficient paired", StringComparison.Ordinal), "missing queue evidence");
    }),
    Sync("T01 healthy short window and unresolved capacity", () =>
    {
        var result = Diagnostics.Analyze(System(Series([15, 20, 25], [30, 40, 50], [50, 60, 70])) with
            { Volume = new VolumeReading("fake", 101, 100) });
        Equal(FindingStatus.NoSustainedSignal, result[0].Status);
        Equal(FindingStatus.NoSustainedSignal, result[1].Status);
        Equal(FindingStatus.Unknown, result[3].Status);
    }),
    Sync("T02 deny traversal, UNC, protected, and malformed names", () =>
    {
        var names = new[] { "../f_123456", @"..\f_123456", @"\\srv\share\f_123456", "f_123456:$DATA",
            "f_123456\n", "f_123456.", "f_123456 ", "CON", "data_1", "index", "f_１２３４５６", "credentials.txt" };
        var plan = CleanupPolicy.CreatePlan(names.Select(name => Entry(1) with { Name = name }), now);
        True(plan.Items.All(item => !item.Candidate && item.Label.StartsWith("Excluded item ", StringComparison.Ordinal)), "names must be denied and redacted");
        Equal(0L, plan.LogicalBytes);
    }),
    Sync("T02 deny unreconciled Windows metadata", () =>
    {
        var checks = Enum.GetValues<CacheCheck>().Where(check => check != CacheCheck.Verified).ToArray();
        var plan = CleanupPolicy.CreatePlan(checks.Select((check, i) => Entry(i) with { Check = check }), now);
        Equal(checks.Length, plan.Items.Length);
        True(plan.Items.All(item => !item.Candidate), "unverified records must not enter the preview candidate set");
    }),
    Sync("T02 known identities, age boundary, scope and lengths", () =>
    {
        var plan = CleanupPolicy.CreatePlan([
            Entry(0) with { Identity = null },
            Entry(1) with { LastWrite = now },
            Entry(2) with { LastWrite = now.AddDays(1) },
            Entry(3) with { LogicalBytes = -1 },
            Entry(4) with { LogicalBytes = null },
            Entry(5) with { LastWrite = now.AddDays(-14) },
            Entry(6) with { Identity = Entry(5).Identity },
            Entry(7),
            Entry(8) with { Check = CacheCheck.UnknownScope },
            Entry(9) with { Name = "0123456789abcdef_0" }
        ], now);
        Equal("0000010101", string.Concat(plan.Items.Select(item => item.Candidate ? "1" : "0")));
        Equal(3L, plan.LogicalBytes);
        Equal(12288L, plan.AllocatedBytes);
    }),
    Sync("T02 sum overflow preserves explicit unknown", () =>
    {
        var plan = CleanupPolicy.CreatePlan([Entry(1) with
            { LogicalBytes = long.MaxValue, AllocatedBytes = long.MaxValue }, Entry(2)], now);
        Equal(null, plan.LogicalBytes);
        Equal(null, plan.AllocatedBytes);
        Equal(2, plan.Items.Count(item => item.Candidate));
        Equal(null, CleanupPolicy.CreatePlan([Entry(3) with { AllocatedBytes = null }], now).AllocatedBytes);
    }),
    Sync("T02 plan cancellation even for empty input", () =>
    {
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        Throws<OperationCanceledException>(() => CleanupPolicy.CreatePlan([], now, cancel.Token));
    }),
    Sync("T04 absent, stale and mismatched approval denies operations", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(1)], now);
        var mock = new GuardedFixture(ItemState.Verified);
        Equal(ItemState.Denied, GuardedActions.Run(plan, null, mock, clock, default).Items[0].State);
        Equal(ItemState.Denied, GuardedActions.Run(plan, new(Guid.NewGuid(), now, [1]), mock, clock, default).Items[0].State);
        Equal(ItemState.Denied, GuardedActions.Run(plan, new(plan.Id, now.AddTicks(1), [1]), mock, clock, default).Items[0].State);
        Equal(ItemState.Denied, GuardedActions.Run(plan, Approve(plan), null, clock, default).Items[0].State);
        Equal(ItemState.Denied, GuardedActions.Run(plan, Approve(plan), mock,
            new FixedClock(now.Add(CleanupPlan.Lifetime)), default).Items[0].State);
        Equal(0, mock.Calls);
    }),
    Sync("T04 mixed outcomes stop on observed identity change", () =>
    {
        var plan = CleanupPolicy.CreatePlan([
            ActionEntry(0) with { Check = CacheCheck.Inaccessible }, ActionEntry(1), ActionEntry(2), ActionEntry(3), ActionEntry(4), ActionEntry(5), ActionEntry(6)
        ], now);
        var mock = new GuardedFixture(ItemState.Locked, ItemState.Missing, ItemState.Denied, ItemState.Verified, ItemState.Changed);
        var audit = GuardedActions.Run(plan, Approve(plan), mock, clock, default);
        Equal("Excluded,Locked,Missing,Denied,Verified,Changed,Stopped", string.Join(',', audit.Items.Select(item => item.State)));
        Equal(5, mock.Calls);
        Equal(null, audit.ObservedFreeSpaceChange);
        True(audit.Items[4].Detail.Contains("Restore requires separate approval", StringComparison.Ordinal), "rollback limitation");
        True(GuardedActions.Run(plan, Approve(plan), mock, clock, default).Items
            .Where(item => item.State != ItemState.Excluded).All(item => item.State == ItemState.Denied), "duplicate execution");
    }),
    Sync("T04 exception stops remaining targets", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(1), ActionEntry(2)], now);
        var audit = GuardedActions.Run(plan, Approve(plan), new ThrowingFixture(), clock, default);
        Equal("Error,Stopped", string.Join(',', audit.Items.Select(item => item.State)));
    }),
    Sync("T04 cancellation stops later items", () =>
    {
        using var cancel = new CancellationTokenSource();
        var plan = CleanupPolicy.CreatePlan([ActionEntry(1), ActionEntry(2)], now);
        var audit = GuardedActions.Run(plan, Approve(plan), new CancellingFixture(cancel), clock, cancel.Token);
        Equal("Verified,Stopped", string.Join(',', audit.Items.Select(item => item.State)));
    }),
    ("T03 fixture scan through preview and unchanged snapshot", async () =>
    {
        var directory = Directory.CreateTempSubdirectory("optimizer-fixture-");
        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "f_000001"), "fixture cache");
            File.WriteAllText(Path.Combine(directory.FullName, "private-document.txt"), "fixture protected content");
            var before = Snapshot(directory);
            var cache = new FixtureCache(() => directory.EnumerateFiles().OrderBy(file => file.Name)
                .Select((file, i) => Entry(i) with { Name = file.Name, LogicalBytes = file.Length }).ToImmutableArray());
            var service = new ScanService(new FixtureSystem(System(Series([87, 88, 89], [20, 20, 20], [50, 50, 50]))), cache, clock);
            var report = await service.ScanAsync(default);
            Equal(1, report.Plan.Items.Count(item => item.Candidate));
            Equal(13L, report.Plan.LogicalBytes);
            Equal(FindingStatus.Pressure, report.Findings[0].Status);
            Equal("Previewed,Excluded", string.Join(',', report.Audit.Items.Select(x => x.State)));
            Equal(null, report.Audit.ObservedFreeSpaceChange);
            Equal(before, Snapshot(directory));
        }
        finally { directory.Delete(recursive: true); }
    }),
    ("T03 cancellation after metrics prevents cache access", async () =>
    {
        using var cancel = new CancellationTokenSource();
        var cache = new FixtureCache(() => throw new InvalidOperationException("cache ran after cancellation"));
        var service = new ScanService(new FixtureSystem(System([]), cancel.Cancel), cache, clock);
        try { await service.ScanAsync(cancel.Token); }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { return; }
        throw new InvalidOperationException("Cancellation was not observed.");
    }),
    ("T04 concurrent reuse of the approved plan is denied", async () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(1)], now);
        var adapter = new GuardedFixture(ItemState.Verified);
        var tasks = Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
            GuardedActions.Run(plan, Approve(plan), adapter, clock, default))).ToArray();
        var results = await Task.WhenAll(tasks);
        Equal(1, results.Count(audit => audit.Items[0].State == ItemState.Verified));
        Equal(1, adapter.Calls);
    }),
    Sync("T01 corroboration tolerates missing counters and identifies overlapping signals", () =>
    {
        var samples = Series([91, 92, 93], [5, 6, 7], [90, 91, 92]).Select(sample => sample with
        {
            RunnableThreads = 10, PagesInputPerSecond = 30, ReadsPerSecond = 10, ReadMilliseconds = 40
        }).ToImmutableArray();
        var readings = System(samples) with { LogicalProcessors = 4 };
        var findings = Diagnostics.Analyze(readings);
        True(findings[0].Context!.Contains("3 consecutive", StringComparison.Ordinal), "CPU queue corroboration");
        True(findings[1].Context!.Contains("hard faults", StringComparison.Ordinal), "paging corroboration");
        True(findings[2].Context!.Contains("overlapped", StringComparison.Ordinal), "memory and storage interaction");
        var withoutQueue = readings with { LogicalProcessors = 0 };
        Equal(FindingStatus.Pressure, Diagnostics.Analyze(withoutQueue)[0].Status);
    }),
    Sync("T02 distinguishes protected and browser-framed files across fixed scopes", () =>
    {
        var plan = CleanupPolicy.CreatePlan([
            ActionEntry(1), ActionEntry(2) with { Location = CacheLocation.ChromeDefault },
            Entry(3), ActionEntry(4) with { Location = (CacheLocation)99 },
            ActionEntry(5) with { WholeEntryVerified = false }, ActionEntry(6) with { Name = "Login Data-journal" },
            ActionEntry(7) with { Name = "budget.xlsx" }, ActionEntry(8) with { Name = "cache.bak" },
            ActionEntry(9) with { Name = "index-dir" }
        ], now);
        Equal("Quarantine,Quarantine,ReviewOnly,Excluded,ReviewOnly,Excluded,Excluded,Excluded,Excluded",
            string.Join(',', plan.Items.Select(item => item.Action)));
        Equal("CHROME-HTTP-01", plan.Items[1].Rule);
        Equal(ProtectionClass.Credentials, plan.Items[5].Protection);
        Equal(ProtectionClass.PersonalData, plan.Items[6].Protection);
        Equal(ProtectionClass.RecoveryData, plan.Items[7].Protection);
        Equal(ProtectionClass.ProfileState, plan.Items[8].Protection);
    }),
    Sync("T02 parses only reviewed cache frame and rejects malformed size, version and flags", () =>
    {
        var header = new byte[24];
        var footer = new byte[24];
        BinaryPrimitives.WriteUInt64LittleEndian(header, 0xfcfb6d1ba7725c30);
        BinaryPrimitives.WriteUInt64LittleEndian(footer, 0xf4fa6f45970d41d8);
        header[8] = 5;
        header[12] = 30;
        footer[8] = 2;
        footer[16] = 3;
        var name = ActionEntry(1).Name;
        True(CleanupPolicy.HasSimpleCacheFraming(header, footer, 137, name), "matching frame");
        True(!CleanupPolicy.HasSimpleCacheFraming(header, footer, 136, name), "insufficient extent");
        True(!CleanupPolicy.HasSimpleCacheFraming(header, footer, 137, "f_000001"), "block file name");
        True(!CleanupPolicy.HasSimpleCacheFraming(header, footer, 137, name[..^1] + "1"), "stream-zero-only footer flag");
        header[8] = 9;
        True(!CleanupPolicy.HasSimpleCacheFraming(header, footer, 137, name), "unsupported version");
        header[8] = 5;
        footer[8] = 4;
        True(!CleanupPolicy.HasSimpleCacheFraming(header, footer, 137, name), "unsupported flag");
    }),
    Sync("T03 app inventory preserves source, versions, uncertainty and startup evidence", () =>
    {
        var rows = AppInventory.Review([
            new AppReading("Tool", "Vendor", "64-bit") { Version = "1.0", EstimatedBytes = 1000 },
            new AppReading("tool", "vendor", "32-bit") { Version = "1.0", EstimatedBytes = 999 },
            new AppReading("Tool", "Vendor", "64-bit") { Version = "2.0", EstimatedBytes = 1024L * 1024 * 1024 },
            new AppReading("Tool", null, "Startup folder") { Kind = AppKind.Logon },
            new AppReading("Installer", null, "RunOnce") { Kind = AppKind.RunOnce },
            new AppReading("Quiet", null, "64-bit")
        ]);
        Equal(5, rows.Length);
        var conflicted = rows.Single(row => row.Version == "1.0");
        Equal(null, conflicted.EstimatedBytes);
        True(conflicted.ReviewSuggested && conflicted.Evidence.Contains("same display name", StringComparison.Ordinal), "review reason");
        Equal("64-bit / 32-bit", conflicted.Sources);
        True(!rows.Single(row => row.Name == "Quiet").ReviewSuggested, "absence of evidence is not unused");
    }),
    Sync("T04 selection approval rejects duplicate, forged, excluded and review-only targets", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(0), ActionEntry(1), Entry(2)], now);
        var fixture = new GuardedFixture(ItemState.Verified);
        foreach (var selection in new[] { new[] { 1, 1 }, new[] { 1, 42 }, new[] { 1, 3 }, Array.Empty<int>() })
            True(GuardedActions.Run(plan, new(plan.Id, now, [..selection]), fixture, clock, default).Items
                .All(row => row.State == ItemState.Denied), "invalid selection");
        var exact = GuardedActions.Run(plan, new(plan.Id, now, [2]), fixture, clock, default);
        Equal("NotSelected,Verified,NotSelected", string.Join(',', exact.Items.Select(item => item.State)));
        Equal(1, fixture.Calls);
    }),
    Sync("T04 quarantine and restore check confirmation, state and collision without overwrite", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(0)], now);
        var fixture = new QuarantineFixture(plan);
        var engine = new QuarantineEngine(fixture, clock);
        Equal(ItemState.Verified, engine.Execute(plan, Approve(plan), default).Items[0].State);
        var receipt = fixture.Journal.Single().Receipt;
        fixture.Collision = true;
        var old = new RestoreApproval(receipt, Guid.NewGuid(), now.AddSeconds(-1));
        Equal(ItemState.Collision, engine.Restore(old, default));
        True(fixture.OnShelf(receipt), "collision preserves quarantine");
        Equal(ItemState.Denied, engine.Restore(old, default));
        fixture.Collision = false;
        Equal(ItemState.Restored, engine.Restore(new(receipt, Guid.NewGuid(), now), default));
        True(!fixture.OnShelf(receipt) && fixture.HasOriginal(plan.Items[0]), "restored the original");
        Equal(QuarantineState.Restored, fixture.Journal.Single().State);
        Equal(ItemState.Denied, engine.Restore(new(receipt, Guid.NewGuid(), now), default));
    }),
    Sync("T04 quota and changed identity fail closed", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(0) with { AllocatedBytes = QuarantineEngine.AllocationLimit }, ActionEntry(1)], now);
        var fixture = new QuarantineFixture(plan);
        var engine = new QuarantineEngine(fixture, clock);
        Equal("Verified,BudgetExceeded", string.Join(',', engine.Execute(plan, Approve(plan), default).Items.Select(item => item.State)));
        var changed = CleanupPolicy.CreatePlan([ActionEntry(1), ActionEntry(2)], now);
        fixture = new QuarantineFixture(changed);
        fixture.ReplaceOriginal(changed.Items[0] with { RootIdentity = "unexpected parent" });
        engine = new QuarantineEngine(fixture, clock);
        var output = engine.Execute(changed, Approve(changed), default);
        Equal("NeedsRecovery,Stopped", string.Join(',', output.Items.Select(item => item.State)));
        Equal(QuarantineState.NeedsRecovery, fixture.Journal.Single().State);
        Equal(ItemState.Denied, engine.Execute(changed, Approve(changed), default).Items[0].State);
    }),
    Sync("T04 failed durable prepare prevents move and interrupted commit reconciles after restart", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(0), ActionEntry(1)], now);
        var fixture = new QuarantineFixture(plan) { FailNextPrepared = true };
        var engine = new QuarantineEngine(fixture, clock);
        Equal("NeedsRecovery,Stopped", string.Join(',', engine.Execute(plan, Approve(plan), default).Items.Select(item => item.State)));
        Equal(0, fixture.MoveCalls);
        Equal(0, fixture.Journal.Count);
        var fresh = CleanupPolicy.CreatePlan([ActionEntry(0), ActionEntry(1)], now);
        fixture = new QuarantineFixture(fresh) { FailNextFinal = true };
        engine = new QuarantineEngine(fixture, clock);
        Equal("NeedsRecovery,Stopped", string.Join(',', engine.Execute(fresh, Approve(fresh), default).Items.Select(item => item.State)));
        Equal(QuarantineState.Prepared, fixture.Journal.Single().State);
        var recovered = new QuarantineEngine(fixture, new FixedClock(now.AddDays(7)));
        var ledger = recovered.Reconcile(default)!.Value;
        Equal(QuarantineState.Quarantined, ledger.Single().State);
        True(recovered.IsReviewDue(ledger.Single()) && fixture.OnShelf(ledger.Single().Receipt), "review age never auto-purges");
        Equal(1, fixture.MoveCalls);
        Equal(ledger.Single(), recovered.Reconcile(default)!.Value.Single());
    }),
    Sync("T04 interrupted restore preserves journal and reconciliation is safe", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(0)], now);
        var fixture = new QuarantineFixture(plan);
        var engine = new QuarantineEngine(fixture, clock);
        engine.Execute(plan, Approve(plan), default);
        var receipt = fixture.Journal.Single().Receipt;
        fixture.FailNextFinal = true;
        Equal(ItemState.NeedsRecovery, engine.Restore(new(receipt, Guid.NewGuid(), now), default));
        Equal(QuarantineState.Restoring, fixture.Journal.Single().State);
        True(fixture.HasOriginal(plan.Items[0]), "data preserved at original location");
        Equal(QuarantineState.Restored, engine.Reconcile(default)!.Value.Single().State);
    }),
    Sync("T04 corrupted journal prevents any movement", () =>
    {
        var plan = CleanupPolicy.CreatePlan([ActionEntry(0)], now);
        var fixture = new QuarantineFixture(plan);
        fixture.Journal.Add(new QuarantineRecord(Guid.Empty, plan.Id, plan.Items[0], now, QuarantineState.Quarantined));
        var engine = new QuarantineEngine(fixture, clock);
        Equal(ItemState.Denied, engine.Execute(plan, Approve(plan), default).Items[0].State);
        Equal(null, engine.Reconcile(default));
        Equal(0, fixture.MoveCalls);
    }),
    Sync("T04 persisted test-directory quarantine survives reopen and restores the same bytes", () =>
    {
        var root = Directory.CreateTempSubdirectory("optimizer-quarantine-test-");
        try
        {
            var data = Enumerable.Range(0, 512).Select(index => (byte)(index % 251)).ToArray();
            var stamp = Convert.ToHexString(SHA256.HashData(data));
            var plan = CleanupPolicy.CreatePlan([ActionEntry(0) with { Identity = stamp }], now);
            var entry = plan.Items.Single();
            var store = new DisposableQuarantineStore(root, entry, clock);
            File.WriteAllBytes(store.Original, data);
            var engine = new QuarantineEngine(store, clock);
            Equal(ItemState.Verified, engine.Execute(plan, Approve(plan), default).Items[0].State);
            True(!File.Exists(store.Original), "move crossed only the fixture boundary");
            var reopened = new QuarantineEngine(new DisposableQuarantineStore(root, entry, clock), clock);
            var receipt = reopened.Reconcile(default)!.Value.Single().Receipt;
            Equal(ItemState.Restored, reopened.Restore(new(receipt, Guid.NewGuid(), now), default));
            Equal(stamp, Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(store.Original))));
        }
        finally { root.Delete(recursive: true); }
    }),
    Sync("T04 a plan that expires while intent is saved never reaches the move boundary", () =>
    {
        var movingClock = new MutableClock(now);
        var plan = CleanupPolicy.CreatePlan([ActionEntry(0)], now);
        var store = new QuarantineFixture(plan) { AfterPendingSave = () => movingClock.Now = now.Add(CleanupPlan.Lifetime) };
        var engine = new QuarantineEngine(store, movingClock);
        Equal(ItemState.Stopped, engine.Execute(plan, Approve(plan), default).Items[0].State);
        Equal(0, store.MoveCalls);
        Equal(QuarantineState.Aborted, store.Journal.Single().State);
    }),
    Sync("T03 protected system app is never suggested for removal review", () =>
    {
        var entries = AppInventory.Review([
            new AppReading("Driver", "Fixture", "HKLM") { EstimatedBytes = long.MaxValue, SystemComponent = true },
            new AppReading("Driver", "Fixture", "HKLM view 2")
        ]);
        Equal(1, entries.Length);
        True(!entries[0].ReviewSuggested && entries[0].Evidence.Contains("Protected", StringComparison.Ordinal), "system marker takes precedence");
    }),
    Sync("T03 comparison separates observed storage change and telemetry medians", () =>
    {
        var baseline = ComparisonFixture(now, "local-volume", 10, 80, 35, 10);
        var later = ComparisonFixture(now.AddSeconds(10), "local-volume", 15, 40, 10, 11);
        var delta = ScanComparison.Between(baseline, later);
        Equal(5L, delta.FreeSpaceDelta);
        Equal(-40d, delta.Metrics[0].Delta);
        Equal(-25d, delta.Metrics[3].Delta);
        Equal(3, delta.Metrics[3].BeforeSamples);
    }),
    Sync("T03 comparison suppresses differences on stale, incompatible and under-observed samples", () =>
    {
        var baseline = ComparisonFixture(now, "local-volume", 10, 80, 35, 10);
        var slow = ComparisonFixture(now.AddSeconds(10), "local-volume", 15, 40, 10, 30);
        Equal(null, ScanComparison.Between(baseline, slow).Metrics[3].Delta);
        var other = slow with { System = slow.System with { Volume = slow.System.Volume! with { Identity = "other" } } };
        Equal(null, ScanComparison.Between(baseline, other).FreeSpaceDelta);
        var overlap = ComparisonFixture(now.AddSeconds(1), "local-volume", 15, 40, 10, 10);
        True(ScanComparison.Between(baseline, overlap).Metrics.All(metric => metric.Delta is null), "overlapping windows");
        var missing = slow with { System = slow.System with { Samples = slow.System.Samples.Take(2).ToImmutableArray() } };
        True(ScanComparison.Between(baseline, missing).Metrics.All(metric => metric.Delta is null), "missing samples");
    }),
    ("T08 512-record portable workflow, repeat and cancellation", async () =>
    {
        var fixtureItems = Enumerable.Range(0, 512).Select(Entry).ToImmutableArray();
        var service = new ScanService(new FixtureSystem(System(Series([20, 20, 20, 20], [25, 25, 25, 25], [40, 40, 40, 40]))),
            new FixtureCache(() => fixtureItems), clock);
        await service.ScanAsync(default);
        using var process = Process.GetCurrentProcess();
        var cpu = process.TotalProcessorTime;
        var watch = Stopwatch.StartNew();
        for (var i = 0; i < 30; i++)
        {
            var report = await service.ScanAsync(default);
            Equal(512, report.Audit.Items.Length);
            Equal(512L, report.Plan.LogicalBytes);
        }
        watch.Stop();
        Console.WriteLine(FormattableString.Invariant(
            $"      30 fixture scans: {watch.Elapsed.TotalMilliseconds:F2} ms wall / {(process.TotalProcessorTime - cpu).TotalMilliseconds:F2} ms process CPU. No native collectors."));
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        try { await service.ScanAsync(cancel.Token); }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { return; }
        throw new InvalidOperationException("Cancellation was not observed.");
    })
};

var failures = 0;
foreach (var (name, run) in tests)
{
    try { await run(); Console.WriteLine($"PASS  {name}"); }
    catch (Exception error)
    {
        failures++;
        Console.Error.WriteLine($"FAIL  {name}\n{error}");
    }
}
Console.WriteLine($"{tests.Length - failures}/{tests.Length} passed");
return failures == 0 ? 0 : 1;

(string, Func<Task>) Sync(string label, Action action) => (label, () =>
{
    action();
    return Task.CompletedTask;
});

ImmutableArray<MetricSample> Series(double?[] cpu, ulong?[] free, ulong?[] commit) =>
    cpu.Select((value, i) => new MetricSample(now.AddSeconds(i), value, free[i], 100, commit[i], 100, null, null, null, null))
        .ToImmutableArray();

SystemScan System(ImmutableArray<MetricSample> samples) => new(samples, new VolumeReading("Fixture", 5, 100), [], [], []);

CacheEntry Entry(int index) => new($"f_{index:x6}", 1, now.AddDays(-15), $"fixture:{index}", CacheCheck.Verified)
    { AllocatedBytes = 4096 };

CacheEntry ActionEntry(int index) => Entry(index) with
{
    Name = $"{index:x16}_0", LogicalBytes = 512, VerifiedFraming = true, WholeEntryVerified = true,
    RootIdentity = "fixture-root"
};

CleanupApproval Approve(CleanupPlan plan) =>
    new(plan.Id, now, plan.Items.Where(item => item.Action == PlanAction.Quarantine).Select(item => item.Id).ToImmutableArray());

ScanReport ComparisonFixture(DateTimeOffset at, string volume, long available, double cpu, double latency, double rate)
{
    var measurements = Series([cpu, cpu, cpu], [20, 20, 20], [70, 70, 70]).Select((sample, i) => sample with
    {
        At = at.AddSeconds(i), ReadMilliseconds = latency, ReadsPerSecond = rate
    }).ToImmutableArray();
    var scan = System(measurements) with
    {
        LogicalProcessors = 8, Volume = new VolumeReading("Fixture", available, 100) { Identity = volume }
    };
    var plan = CleanupPolicy.CreatePlan([], at);
    return new ScanReport(at, TimeSpan.FromSeconds(3), scan, Diagnostics.Analyze(scan),
        new CacheScan([], "Fixture", "Complete"), plan, CleanupAudit.Preview(plan));
}

string Snapshot(DirectoryInfo directory) => string.Join(';', directory.EnumerateFiles().OrderBy(f => f.Name)
    .Select(file => $"{file.Name}={Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file.FullName)))}:{file.LastWriteTimeUtc.Ticks}"));

static void Equal<T>(T expected, T actual)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new InvalidOperationException($"Expected '{expected}', got '{actual}'.");
}

static void True(bool valid, string explanation)
{
    if (!valid) throw new InvalidOperationException(explanation);
}

static void Throws<T>(Action action) where T : Exception
{
    try { action(); }
    catch (T) { return; }
    throw new InvalidOperationException($"Expected {typeof(T).Name}.");
}

sealed class MutableClock(DateTimeOffset time) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = time;
    public override DateTimeOffset GetUtcNow() => Now;
}

sealed class FixedClock(DateTimeOffset time) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => time;
}

sealed class FixtureSystem(SystemScan scan, Action? after = null) : ISystemReader
{
    public Task<SystemScan> SampleAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        after?.Invoke();
        return Task.FromResult(scan);
    }
}

sealed class FixtureCache(Func<ImmutableArray<CacheEntry>> inventory) : ICacheReader
{
    public CacheScan Read(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return new CacheScan(inventory(), "Disposable fixture", "Complete fixture.");
    }
}

sealed class GuardedFixture(params ItemState[] results) : IGuardedAction
{
    private int _calls;
    public int Calls => Volatile.Read(ref _calls);
    public ItemState ApplyAndVerify(PreviewItem item, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return results[Interlocked.Increment(ref _calls) - 1];
    }
}

sealed class ThrowingFixture : IGuardedAction
{
    public ItemState ApplyAndVerify(PreviewItem item, CancellationToken cancellationToken) => throw new IOException("fixture error");
}

sealed class CancellingFixture(CancellationTokenSource source) : IGuardedAction
{
    public ItemState ApplyAndVerify(PreviewItem item, CancellationToken cancellationToken)
    {
        source.Cancel();
        return ItemState.Verified;
    }
}
