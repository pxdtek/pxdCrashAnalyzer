using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media.Imaging;
using pxdCrashAnalyzer.Core;
using pxdCrashAnalyzer.Views;

namespace pxdCrashAnalyzer;

/// <summary>
/// --self-test DIR [--sample]: builds synthetic minidumps and checks the parser on them (stop code, parameters, time,
/// driver list, stack, culprit by crash address and by stack), the event and WER parsers on canned records, merging and
/// verdicts; reads this PC's crash records read-only (no admin asked for); renders the window to PNGs on the headless
/// platform (nothing on screen). --sample writes the README screenshots from made-up data. Exit code 0 = all passed.
/// </summary>
internal static class SelfTest
{
    public static string? Dir { get; set; }
    public static bool Sample { get; set; }
    public static int ExitCode { get; private set; } = 1;

    private static readonly StringBuilder R = new();
    private static int _failed;

    private static void Check(string name, bool ok, string? detail = null)
    {
        R.AppendLine($"[{(ok ? "PASS" : "FAIL")}] {name}{(detail is null ? "" : ": " + detail)}");
        if (!ok) _failed++;
    }

    public static async Task RunAsync()
    {
        R.AppendLine($"pxd Crash Analyzer {Program.Version} self-test, {DateTime.Now:yyyy-MM-dd HH:mm}");
        R.AppendLine($"Elevated: {Elevation.IsElevated}");
        R.AppendLine();
        try
        {
            Table();
            Parser();
            Records();
            Merging();
            if (!Sample) RealScan();
            await Render();
            await Placement();
            var feedback = Feedback.SelfTest(Dir!);
            Check("Send feedback: window drawn, ticket sent to a stand-in desk", feedback.Ok, feedback.Detail);
            foreach (var (name, ok, detail) in SelfTestStore.Run(Dir!, () => OffScreen(elevated: false), true))
                Check(name, ok, detail);
            SingleInstanceCheck();
            if (!Sample) await UpdateChecks();
        }
        catch (Exception ex)
        {
            Check("no crash", false, ex.ToString());
        }

        R.AppendLine();
        R.AppendLine(_failed == 0 ? "RESULT: all checks passed" : $"RESULT: {_failed} check(s) FAILED");
        ExitCode = _failed == 0 ? 0 : 1;
        await File.WriteAllTextAsync(Path.Combine(Dir!, "report.txt"), R.ToString());
    }

    // ---------- Stop codes ----------

    private static void Table()
    {
        R.AppendLine("== Stop codes ==");
        Check("At least 60 stop codes with a meaning", StopCodes.Count >= 60 && StopCodes.List.All(s => s.Meaning.Length > 20 && s.Name.Length > 3), StopCodes.Count.ToString());
        Check("No duplicate codes or names", StopCodes.List.Select(s => s.Code).Distinct().Count() == StopCodes.Count && StopCodes.List.Select(s => s.Name).Distinct().Count() == StopCodes.Count);
        Check("Address parameters only 1-4, names for all 4", StopCodes.List.All(s => s.AddressParam is >= 0 and <= 4 && (s.ParamNames is null || s.ParamNames.Length == 4)));
        Check("Lookups", StopCodes.Find(0xD1)?.Name == "DRIVER_IRQL_NOT_LESS_OR_EQUAL" && StopCodes.Describe(0x116) == "VIDEO_TDR_FAILURE (0x00000116)" && StopCodes.Describe(0x1234) == "0x00001234"
                          && StopCodes.Parse("0x0000009f") == 0x9F && StopCodes.Parse("141") == 0x141 && StopCodes.IsLive(0x117) && !StopCodes.IsLive(0x116));
        R.AppendLine();
    }

    // ---------- Minidump parser ----------

    private static void Parser()
    {
        R.AppendLine("== Minidump parser (synthetic dumps) ==");
        var t = new DateTime(2026, 3, 4, 5, 6, 7, DateTimeKind.Local);
        var bytes = Core.Sample.WifiDump(t);
        var d = DumpParser.Parse(bytes);
        Check("Header: PAGEDU64 minidump", d is { Error: null, IsKernel: true, Is64Bit: true, DumpType: 4, Format: "Minidump" }, d.Error ?? d.Format);
        Check("Header: stop code and 4 parameters", d.Code == 0xD1 && d.Params[0] == 0x18 && d.Params[1] == 2 && d.Params[3] == Core.Sample.Drivers[5].Base + 0x1A3F2C, string.Join(",", d.Params.Select(p => p.ToString("X"))));
        Check("Header: crash time", d.Time == t, d.Time?.ToString("o"));
        Check("Driver list: every driver, names and ranges", d.Drivers.Count == Core.Sample.Drivers.Length && d.Drivers.Select(x => x.Name).SequenceEqual(Core.Sample.Drivers.Select(x => x.Name))
                                                                && d.Drivers[5].Base == Core.Sample.Drivers[5].Base && d.Drivers[5].Size == Core.Sample.Drivers[5].Size && d.Drivers[5].TimeStamp == 0x6512A0B1,
            string.Join(" ", d.Drivers.Select(x => x.Name)));
        Check("Context instruction pointer", d.DriverAt(d.ContextIp ?? 0)?.Name == "ntoskrnl.exe");
        Check("Stack copy read", d.Stack.Count == 12 && d.StackHits().Count() >= 8, $"{d.Stack.Count} values, {d.StackHits().Count()} in drivers");
        Check("Address outside every driver finds none", d.DriverAt(0xFFFFF80700000000) is null && d.DriverAt(0x18) is null);

        var lookup = Core.Sample.Lookup();
        Crash Analyze(byte[] b)
        {
            var x = new Inputs { Elevated = true };
            x.Dumps.Add(new DumpRef { Path = @"C:\Windows\Minidump\test.dmp", Info = DumpParser.Parse(b), FileTime = t });
            return Analyzer.Build(x, lookup).Crashes.Single();
        }

        var wifi = Analyze(bytes);
        Check("Culprit from the crash address (0xD1 parameter 4)", wifi is { Culprit: "rtwlane601.sys", Certainty: Certainty.Certain } && wifi.Why.Contains("Parameter 4"), $"{wifi.Culprit} {wifi.Certainty}: {wifi.Why}");
        var guard = Analyze(Core.Sample.GuardDump(t));
        Check("Culprit from the stack when the address is in the kernel (0x3B)", guard is { Culprit: "ctxguard.sys", Certainty: Certainty.Likely }, $"{guard.Culprit} {guard.Certainty}: {guard.Why}");
        var gpu = Analyze(Core.Sample.GpuDump(t));
        Check("Culprit from parameter 2 of VIDEO_TDR_FAILURE", gpu is { Culprit: "nvlddmkm.sys", Certainty: Certainty.Certain }, $"{gpu.Culprit} {gpu.Certainty}");
        var mem = Analyze(Core.Sample.MemoryDump(t));
        Check("Only Windows code: kernel as a best guess, said honestly", mem is { Culprit: "ntoskrnl.exe", Certainty: Certainty.Guess }, $"{mem.Culprit} {mem.Certainty}: {mem.Why}");

        // Broken and foreign files.
        var mdmp = new byte[64];
        Encoding.ASCII.GetBytes("MDMP").CopyTo(mdmp, 0);
        Check("User-mode dump (MDMP) is recognised, not a blue screen", DumpParser.Parse(mdmp) is { Format: "User-mode dump", Error: not null });
        Check("Garbage is rejected", DumpParser.Parse(Encoding.ASCII.GetBytes("hello, this is not a dump at all")).Error is not null);
        Check("A cut-off minidump doesn't throw", DumpParser.Parse(bytes[..0x2100]) is { Code: 0xD1 } cut && cut.Drivers.Count == 0, null);
        var full = (byte[])bytes.Clone();
        BitConverter.GetBytes(5).CopyTo(full, 0xF98);
        var fd = DumpParser.Parse(full[..DumpParser.HeaderSize]);
        Check("Full memory dump: header read, says the driver list isn't", fd is { Format: "Complete memory dump", Code: 0xD1, Drivers.Count: 0 });
        var hdr32 = new byte[0x1000];
        Encoding.ASCII.GetBytes("PAGEDUMP").CopyTo(hdr32, 0);
        BitConverter.GetBytes(0x7Fu).CopyTo(hdr32, 0x28);
        BitConverter.GetBytes(8u).CopyTo(hdr32, 0x2C);
        Check("32-bit dump: stop code and parameter", DumpParser.Parse(hdr32) is { Code: 0x7F, Is64Bit: false } h && h.Params[0] == 8);

        // Written to disk so the PowerShell edition can be tested on the same files.
        var dumps = Path.Combine(Dir!, "dumps");
        Directory.CreateDirectory(dumps);
        File.WriteAllBytes(Path.Combine(dumps, "wifi-d1.dmp"), bytes);
        File.WriteAllBytes(Path.Combine(dumps, "guard-3b.dmp"), Core.Sample.GuardDump(t));
        File.WriteAllBytes(Path.Combine(dumps, "gpu-116.dmp"), Core.Sample.GpuDump(t));
        File.WriteAllBytes(Path.Combine(dumps, "memory-1a.dmp"), Core.Sample.MemoryDump(t));
        Check("ParseFile reads the file the same way", DumpParser.ParseFile(Path.Combine(dumps, "wifi-d1.dmp")) is { Code: 0xD1 } pf && pf.Drivers.Count == Core.Sample.Drivers.Length);
        R.AppendLine();
    }

    // ---------- Event and WER parsers ----------

    private static void Records()
    {
        R.AppendLine("== Event log and WER parsers (canned records) ==");
        var t = new DateTime(2026, 5, 6, 7, 8, 0);
        var b = Sources.ParseBugcheckEvent(t, ["0x0000009f (0x0000000000000003, 0xffffd30b2a8e1060, 0xfffff8050a07f750, 0xffffd30b31c6a8a0)", @"C:\WINDOWS\Minidump\050626-10234-01.dmp", "2f7f7a8e-0b9c-4a8f-9d0f-123456789abc"], "");
        Check("Event 1001: code, parameters, dump, report id", b is { Code: 0x9F, DumpPath: @"C:\WINDOWS\Minidump\050626-10234-01.dmp", ReportId: "2f7f7a8e-0b9c-4a8f-9d0f-123456789abc" } && b.Params[0] == 3 && b.Params[3] == 0xffffd30b31c6a8a0, b?.ToString());
        var bm = Sources.ParseBugcheckEvent(t, [], "The computer has rebooted from a bugcheck.  The bugcheck was: 0x00000133 (0x0000000000000001, 0x0000000000001e00, 0xfffff8027cafb320, 0x0000000000000000). A dump was saved in: C:\\WINDOWS\\MEMORY.DMP. Report Id: 0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0.");
        Check("Event 1001 from the message text", bm is { Code: 0x133, DumpPath: @"C:\WINDOWS\MEMORY.DMP", ReportId: "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0" }, bm?.ToString());
        const string xml41 = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='BugcheckCode'>209</Data><Data Name='BugcheckParameter1'>0x18</Data><Data Name='BugcheckParameter2'>0x2</Data><Data Name='BugcheckParameter3'>0x0</Data><Data Name='BugcheckParameter4'>0xfffff8061a3a3f2c</Data><Data Name='SleepInProgress'>0</Data><Data Name='PowerButtonTimestamp'>0</Data></EventData></Event>";
        var p = Sources.ParsePowerEvent(t, xml41);
        Check("Kernel-Power 41 with a stop code", p is { BugcheckCode: 0xD1, PowerButton: false, Sleeping: false } && p.Params[3] == 0xfffff8061a3a3f2c);
        var pb = Sources.ParsePowerEvent(t, "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='BugcheckCode'>0</Data><Data Name='SleepInProgress'>0</Data><Data Name='PowerButtonTimestamp'>133458812345</Data></EventData></Event>");
        Check("Kernel-Power 41: power button held", pb is { BugcheckCode: 0, PowerButton: true });

        string[] werProps = ["LKD_0x141_Tdr:6_IMAGE_nvlddmkm.sys_Ada_3D", "0", "LiveKernelEvent", "Not available", "0", "141", "ffffb30a61e1c010", "fffff8061d0f3b30", "0", "3d18", "10_0_26100", "0_0", "256_1", "", "",
            "\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20260506-0708.dmp\n\\\\?\\C:\\WINDOWS\\SystemTemp\\WER-1-0.sysdata.xml", "\\\\?\\C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\Kernel_141_abc_00000000_11111111-2222-3333-4444-555555555555", "", "0", "11111111-2222-3333-4444-555555555555"];
        var w = Sources.ParseWerEvent(t, werProps);
        Check("WER event: live kernel event, code, parameters, driver from the bucket", w is { EventType: "LiveKernelEvent", Code: 0x141, Live: true, ReportId: "11111111-2222-3333-4444-555555555555" } && w.Params[0] == 0xffffb30a61e1c010 && w.Modules.SequenceEqual(["nvlddmkm.sys"]) && w.Files.Count == 2,
            w is null ? "null" : string.Join(",", w.Modules));
        var hidden = Sources.ParseWerEvent(t, ["", "0", "LiveKernelEvent", "Not available", "0", "117", "aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaa", "10_0_26200"]);
        Check("WER event: hidden parameters stay unknown", hidden is { Code: 0x117 } && hidden.Params.All(x => x is null) && hidden.Modules.Count == 0);
        Check("WER event: application crashes are ignored", Sources.ParseWerEvent(t, ["", "0", "APPCRASH", "", "", "notepad.exe"]) is null);
        var rw = Sources.ParseReportWer("Version=1\r\nEventType=BlueScreen\r\nEventTime=134220000000000000\r\nSig[0].Name=Code\r\nSig[0].Value=d1\r\nSig[1].Name=Parameter 1\r\nSig[1].Value=18\r\nSig[2].Name=Parameter 2\r\nSig[2].Value=2\r\nSig[3].Name=Parameter 3\r\nSig[3].Value=0\r\nSig[4].Name=Parameter 4\r\nSig[4].Value=fffff8061a3a3f2c\r\nResponse.BucketId=AV_rtwlane601!unknown_function\r\nReportIdentifier=99999999-8888-7777-6666-555555555555\r\n");
        Check("Report.wer: blue screen, parameters, driver from the bucket", rw is { EventType: "BlueScreen", Code: 0xD1, ReportId: "99999999-8888-7777-6666-555555555555" } && rw.Params[3] == 0xfffff8061a3a3f2c && rw.Modules.Contains("rtwlane601.sys") && rw.Time.Year == 2026,
            rw is null ? "null" : string.Join(",", rw.Modules) + " " + rw.Time);
        Check("Image paths", RealDriverLookup.NormalizeImagePath(@"\SystemRoot\System32\drivers\x.sys", @"C:\Windows") == @"C:\Windows\System32\drivers\x.sys"
                             && RealDriverLookup.NormalizeImagePath(@"System32\drivers\y.sys", @"C:\Windows") == @"C:\Windows\System32\drivers\y.sys"
                             && RealDriverLookup.NormalizeImagePath(@"\??\C:\Tools\z.sys", @"C:\Windows") == @"C:\Tools\z.sys");
        Check("Known drivers", KnownDrivers.Find("Netwtw14.sys")?.Vendor == "Intel" && KnownDrivers.Find("nvlddmkm.sys")?.Microsoft == false && KnownDrivers.IsGraphics("amdkmdag.sys") && !KnownDrivers.IsGraphics("dxgkrnl.sys") && KnownDrivers.IsCore("ntkrnlmp.exe"));
        R.AppendLine();
    }

    // ---------- Putting it together ----------

    private static void Merging()
    {
        R.AppendLine("== Merging and verdicts (made-up history) ==");
        var a = Analyzer.Build(Core.Sample.Inputs(), Core.Sample.Lookup());
        Check("Dump + event 1001 + Kernel-Power 41 of one crash = one crash", a.BlueScreens.Count() == 7, $"{a.BlueScreens.Count()} blue screens: " + string.Join(", ", a.BlueScreens.Select(c => c.CodeHex)));
        var first = a.BlueScreens.First();
        Check("The newest crash has all three records", first.Sources.Count == 3 && first.Dump is not null && first.HasEvent1001 && first.HasPower41, string.Join(" | ", first.Sources));
        Check("Live kernel events kept apart", a.LiveEvents.Count() == 4 && a.LiveEvents.All(c => c.Culprit == "nvlddmkm.sys" && c.Certainty == Certainty.Likely));
        Check("Unexpected shutdowns (no stop code), power button noticed", a.Shutdowns.Count() == 3 && a.Shutdowns.Count(s => s.PowerButton) == 1);
        var wifi = a.Groups.FirstOrDefault(g => g.Key == "rtwlane601.sys");
        Check("Repeat offender grouped, listed first", a.Groups[0] == wifi && wifi is { Crashes.Count: 3, Repeat: true, Tone: "bad" }, string.Join(" | ", a.Groups.Select(g => $"{g.Key}x{g.Crashes.Count}")));
        Check("Verdict names the driver, vendor and what to do", wifi?.Verdict is { } v && v.StartsWith("Update or remove rtwlane601.sys") && v.Contains("Realtek Semiconductor Corp.") && v.Contains("repeat offender"), wifi?.Verdict);
        var gpu = a.Groups.FirstOrDefault(g => g.Key == "nvlddmkm.sys");
        Check("Graphics driver: blue screen and live events together", gpu is { Crashes.Count: 5 } && gpu.Verdict.Contains("clean install"), gpu?.Headline);
        var nt = a.Groups.FirstOrDefault(g => g.Key == "ntoskrnl.exe");
        Check("Microsoft driver: says it is rarely the cause, suggests RAM", nt is { IsMicrosoft: true, Tone: "info" } && nt.Verdict.Contains("rarely the real cause") && nt.Verdict.Contains("RAM"), nt?.Verdict);
        var hw = a.Groups.FirstOrDefault(g => g.IsHardware);
        Check("WHEA_UNCORRECTABLE_ERROR = hardware, not a driver", hw is { Crashes.Count: 1 } && hw.Verdict.Contains("isn't a driver problem"));
        Check("Main suspect", a.MainSuspect?.Key == "rtwlane601.sys", a.Summary);
        var text = Report.Text(a, Core.Sample.Lookup(), Program.Version);
        Check("Text report", text.Contains("== Verdicts ==") && text.Contains("rtwlane601.sys") && text.Contains("Unexpected shutdowns") && text.Contains("ctxguard.sys"));

        var bare = new Inputs { Elevated = false };
        bare.Bugchecks.Add(new BugcheckEvent(new DateTime(2026, 1, 2, 3, 4, 0), 0xD1, [0x18, 2, 0, 0xFFFFF8061A3A3F2C], @"C:\WINDOWS\Minidump\010226-1-01.dmp", null));
        bare.Dumps.Add(new DumpRef { Path = @"C:\WINDOWS\Minidump\010226-1-01.dmp", FileTime = new DateTime(2026, 1, 2, 3, 3, 0), Denied = true, Error = "Needs administrator rights to read." });
        var ba = Analyzer.Build(bare, Core.Sample.Lookup());
        Check("Without admin: one crash, driver not known, says to run as administrator", ba.Crashes.Count == 1 && ba.Crashes[0] is { Culprit: null, Code: 0xD1 } && ba.Crashes[0].Why.Contains("administrator") && ba.Groups[0].Verdict.Contains("Restart as administrator"),
            ba.Crashes[0].Why);
        R.AppendLine();
    }

    // ---------- This PC (read-only) ----------

    private static void RealScan()
    {
        R.AppendLine("== This PC (read-only) ==");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var lookup = new RealDriverLookup();
        var x = Sources.ReadAll();
        var a = Analyzer.Build(x, lookup);
        Check("Crash records read without errors", true, $"{x.Dumps.Count} dumps ({x.Dumps.Count(d => d.Denied)} need admin), {x.Bugchecks.Count} bugcheck events, {x.Power.Count} Kernel-Power 41, {x.Wer.Count} WER reports, {sw.ElapsedMilliseconds} ms");
        R.AppendLine("  " + a.Summary);
        foreach (var g in a.Groups) R.AppendLine($"  - {g.Headline}");
        foreach (var n in x.NeedsAdmin) R.AppendLine("  needs admin: " + n);
        foreach (var n in x.Notes) R.AppendLine("  note: " + n);
        var nt = lookup.Lookup("ntoskrnl.exe");
        var tcp = lookup.Lookup("tcpip.sys");
        Check("Driver files found on disk with company and version", nt is { Found: true, IsMicrosoft: true } && tcp is { Found: true, IsMicrosoft: true } && tcp.Version is not null, $"{tcp.Company} {tcp.Version}");
        File.WriteAllText(Path.Combine(Dir!, "this-pc.txt"), Report.Text(a, lookup, Program.Version));
        R.AppendLine();
    }

    // ---------- Window ----------

    private static MainWindow OffScreen(Analysis? a = null, bool elevated = true) => new(a ?? Analyzer.Build(Core.Sample.Inputs(), Core.Sample.Lookup()), Core.Sample.Lookup(), elevated)
    {
        WindowStartupLocation = WindowStartupLocation.Manual,
        Position = new PixelPoint(-30000, -30000),
        ShowActivated = false,
        ShowInTaskbar = false,
    };

    private static void Shot(Window w, string file)
    {
        w.UpdateLayout();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        using var bmp = new RenderTargetBitmap(new PixelSize((int)w.Width, (int)w.Height));
        bmp.Render(w);
        var dir = Sample ? Path.Combine(Dir!, "screenshots") : Dir!;
        Directory.CreateDirectory(dir);
        bmp.Save(Path.Combine(dir, file), PngBitmapEncoderOptions.Default);
    }

    private static async Task Render()
    {
        R.AppendLine("== Window ==");
        var w = OffScreen();
        w.Show();
        await Task.Delay(100);
        Check("Verdicts page: a card per culprit plus shutdowns", w.CurrentPage == 0 && w.Cards == w.Analysis!.Groups.Count + 1, w.Cards.ToString());
        Shot(w, "verdicts.png");
        w.ShowPage(1);
        await Task.Delay(30);
        Check("Blue screens listed, newest selected", w.Shown == 7 && w.Selected == w.Analysis!.BlueScreens.First());
        Shot(w, "blue-screens.png");
        var guard = w.Analysis!.BlueScreens.First(c => c.Culprit == "ctxguard.sys");
        w.Select(guard);
        await Task.Delay(30);
        Check("Selecting a crash shows it", w.Selected == guard);
        Shot(w, "stack-culprit.png");
        w.ShowPage(2);
        await Task.Delay(30);
        Check("Live kernel events page", w.Shown == 4);
        Shot(w, "live-events.png");
        w.ShowPage(3);
        await Task.Delay(30);
        Check("Unexpected shutdowns page", w.Shown == 3);
        w.ShowPage(4);
        await Task.Delay(30);
        Check("Drivers page lists every driver in the dumps", w.Cards == Core.Sample.Drivers.Length, w.Cards.ToString());
        Shot(w, "drivers.png");
        w.Open(w.Analysis.Groups[0].Crashes[0]);
        Check("A verdict's crash button jumps to the crash", w.CurrentPage == 1 && w.Selected == w.Analysis.Groups[0].Crashes[0]);
        Check("Copy report text", w.ReportText().Contains("rtwlane601.sys"));
        w.Close();

        // Not elevated: the notice and the restart button (nothing is started).
        var bare = new Inputs { Elevated = false };
        bare.NeedsAdmin.Add(@"Minidumps in C:\Windows\Minidump");
        bare.Power.Add(new PowerEvent(Core.Sample.Base.AddDays(-2), 0, [0, 0, 0, 0], false, false));
        var u = OffScreen(Analyzer.Build(bare, Core.Sample.Lookup()), elevated: false);
        u.Show();
        await Task.Delay(60);
        Check("Without admin: window opens with the notice", u.Analysis!.Shutdowns.Count() == 1);
        Shot(u, "not-admin.png");
        u.Close();

        if (!Sample)
        {
            var icon = Path.Combine(Dir!, "icon.png");
            BrandIcon.Write(icon);
            Check("Icon renders", new FileInfo(icon).Length > 1000);
        }

        R.AppendLine();
    }

    private static async Task Placement()
    {
        R.AppendLine("== Window placement ==");
        const string key = "selftest";
        var file = Path.Combine(Program.DataFolder, "windows.json");
        if (File.Exists(file)) File.Delete(file);
        var a = OffScreen();
        pxdStandard.pxdChrome.RememberPlacement(a, key);
        a.Show();
        await Task.Delay(50);
        a.Width = 1100;
        a.Height = 700;
        a.Position = new PixelPoint(-29000, -29000);
        a.UpdateLayout();
        await Task.Delay(50);
        a.Close();
        var json = File.Exists(file) ? await File.ReadAllTextAsync(file) : "";
        Check("Placement saved", json.Contains("\"selftest\"") && json.Contains("\"Width\":1100") && json.Contains("\"Height\":700"), json);
        var b = OffScreen();
        pxdStandard.pxdChrome.RememberPlacement(b, key);
        Check("Placement restored (size), off-screen spot ignored", b.Width == 1100 && b.Height == 700 && b.Position == new PixelPoint(-30000, -30000), $"{b.Width}x{b.Height} at {b.Position}");
        R.AppendLine();
    }

    private static void SingleInstanceCheck()
    {
        R.AppendLine("== Single instance ==");
        var name = "pxdCrashAnalyzer-selftest-" + Guid.NewGuid().ToString("N")[..8];
        string[]? got = null;
        using var done = new ManualResetEventSlim();
        using (SingleInstance.Listen(name, args => { got = args; done.Set(); }))
        {
            var sent = SingleInstance.Send(name, ["--from-second-start"]);
            done.Wait(3000);
            Check("Second start reaches the running copy", sent && got is ["--from-second-start"], got is null ? "nothing received" : string.Join("|", got));
        }

        R.AppendLine();
    }

    private static async Task UpdateChecks()
    {
        R.AppendLine("== Update before start (local fake release, temp folders) ==");
        foreach (var (name, ok, detail) in await SelfTestUpdate.RunAsync(Dir!))
            Check(name, ok, detail.Length > 0 ? detail : null);
        R.AppendLine();
    }
}
