using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace pxdCrashAnalyzer.Core;

/// <summary>A dump file found on disk (parsed when it could be read).</summary>
public sealed class DumpRef
{
    public required string Path { get; init; }
    public long Size { get; init; }
    public DateTime FileTime { get; init; }
    public DumpInfo? Info { get; set; }
    public string? Error { get; set; }
    public bool Denied { get; set; }
    /// <summary>A live kernel report (C:\Windows\LiveKernelReports): no blue screen happened.</summary>
    public bool Live { get; init; }
    public string Name => System.IO.Path.GetFileName(Path);
}

/// <summary>System log, event 1001 from Microsoft-Windows-WER-SystemErrorReporting: "rebooted from a bugcheck".</summary>
public sealed record BugcheckEvent(DateTime Time, uint Code, ulong[] Params, string? DumpPath, string? ReportId);

/// <summary>System log, event 41 from Microsoft-Windows-Kernel-Power: "rebooted without cleanly shutting down".</summary>
public sealed record PowerEvent(DateTime Time, uint BugcheckCode, ulong[] Params, bool PowerButton, bool Sleeping);

/// <summary>A Windows Error Reporting report for a blue screen or a live kernel event.</summary>
public sealed class WerReport
{
    public DateTime Time { get; set; }
    public required string EventType { get; init; }   // BlueScreen / LiveKernelEvent
    public uint? Code { get; set; }
    /// <summary>Null entries were hidden by Windows ("aaaa…") or missing.</summary>
    public ulong?[] Params { get; set; } = new ulong?[4];
    public string? Bucket { get; set; }
    public List<string> Modules { get; } = [];
    public string? ReportId { get; set; }
    public string? Folder { get; set; }
    public List<string> Files { get; } = [];
    public string Source { get; set; } = "WER report";
    public bool Live => EventType.Equals("LiveKernelEvent", StringComparison.OrdinalIgnoreCase) || (Code is { } c && StopCodes.IsLive(c));
}

/// <summary>Everything read from the PC (or made up by the self-test), before it is put together.</summary>
public sealed class Inputs
{
    public List<DumpRef> Dumps { get; } = [];
    public List<BugcheckEvent> Bugchecks { get; } = [];
    public List<PowerEvent> Power { get; } = [];
    public List<WerReport> Wer { get; } = [];
    public bool Elevated { get; set; }
    /// <summary>What couldn't be read and why (shown in the window and report).</summary>
    public List<string> Notes { get; } = [];
    /// <summary>Things that only an administrator can read here.</summary>
    public List<string> NeedsAdmin { get; } = [];
    public string? DumpFolderNote { get; set; }
}

/// <summary>Reads the crash records on this PC. Read-only; whatever needs administrator rights is listed, not forced.</summary>
public static class Sources
{
    public static string Windows => Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    public static string ProgramData => Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

    public static Inputs ReadAll(IEnumerable<string>? extraDumps = null)
    {
        var x = new Inputs { Elevated = Elevation.IsElevated };
        ReadDumps(x, extraDumps);
        ReadSystemLog(x);
        ReadWer(x);
        return x;
    }

    // ---------- Dump files ----------

    public static void ReadDumps(Inputs x, IEnumerable<string>? extra = null)
    {
        var mini = System.IO.Path.Combine(Windows, "Minidump");
        var files = new List<(string Path, bool Live)>();
        try
        {
            if (Directory.Exists(mini))
            {
                files.AddRange(Directory.EnumerateFiles(mini, "*.dmp").Select(f => (f, false)));
                if (files.Count == 0 && !x.Elevated)
                    x.DumpFolderNote = @"C:\Windows\Minidump looks empty, but Windows only shows its files to administrators.";
            }
            else
            {
                x.DumpFolderNote = @"There is no C:\Windows\Minidump folder: Windows hasn't saved a minidump here (or small dumps are turned off).";
            }
        }
        catch (UnauthorizedAccessException)
        {
            x.NeedsAdmin.Add(@"Minidumps in C:\Windows\Minidump");
        }
        catch (Exception ex)
        {
            x.Notes.Add(@"C:\Windows\Minidump couldn't be listed: " + ex.Message);
        }

        var memory = System.IO.Path.Combine(Windows, "MEMORY.DMP");
        try
        {
            if (File.Exists(memory)) files.Add((memory, false));
        }
        catch { }

        var live = System.IO.Path.Combine(Windows, "LiveKernelReports");
        try
        {
            if (Directory.Exists(live))
                files.AddRange(Directory.EnumerateFiles(live, "*.dmp", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 2, IgnoreInaccessible = false }).Select(f => (f, true)));
        }
        catch (UnauthorizedAccessException)
        {
            x.NeedsAdmin.Add(@"Live kernel reports in C:\Windows\LiveKernelReports");
        }
        catch { }

        foreach (var f in extra ?? []) files.Add((System.IO.Path.GetFullPath(f), false));

        foreach (var (path, isLive) in files.DistinctBy(f => f.Path.ToLowerInvariant()))
        {
            FileInfo fi;
            try { fi = new FileInfo(path); } catch { continue; }
            var r = new DumpRef { Path = path, Size = Safe(() => fi.Length), FileTime = Safe(() => fi.LastWriteTime), Live = isLive };
            try
            {
                r.Info = DumpParser.ParseFile(path);
                if (r.Info.Error is { } e) r.Error = e;
            }
            catch (UnauthorizedAccessException)
            {
                r.Denied = true;
                r.Error = "Needs administrator rights to read.";
            }
            catch (IOException ex)
            {
                r.Error = ex.Message;
            }

            x.Dumps.Add(r);
        }

        var denied = x.Dumps.Count(d => d.Denied);
        if (denied > 0) x.NeedsAdmin.Add($"{denied} dump file(s) found but not readable without administrator rights");
    }

    private static T Safe<T>(Func<T> f)
    {
        try { return f(); } catch { return default!; }
    }

    // ---------- System log ----------

    private static void ReadSystemLog(Inputs x)
    {
        const string q = "*[System[(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41)]]";
        try
        {
            using var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, q) { ReverseDirection = true });
            for (var n = 0; n < 2000 && reader.ReadEvent() is { } e; n++)
                using (e)
                {
                    var time = e.TimeCreated ?? DateTime.MinValue;
                    if (e.Id == 1001)
                    {
                        var props = e.Properties.Select(p => p.Value?.ToString() ?? "").ToList();
                        string msg = "";
                        try { msg = e.FormatDescription() ?? ""; } catch { }
                        if (ParseBugcheckEvent(time, props, msg) is { } b) x.Bugchecks.Add(b);
                    }
                    else
                    {
                        x.Power.Add(ParsePowerEvent(time, e.ToXml()));
                    }
                }
        }
        catch (Exception ex)
        {
            x.Notes.Add("The System event log couldn't be read: " + ex.Message);
        }
    }

    private static readonly Regex BugcheckText = new(@"0x([0-9a-fA-F]{1,8})\s*\(\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*\)", RegexOptions.Compiled);
    private static readonly Regex DumpPathText = new(@"([A-Za-z]:\\[^\r\n]*?\.dmp)", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex ReportIdText = new(@"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b", RegexOptions.Compiled);

    /// <summary>Event 1001: properties are "0x… (0x…, 0x…, 0x…, 0x…)", the dump path and the report id.</summary>
    public static BugcheckEvent? ParseBugcheckEvent(DateTime time, IReadOnlyList<string> props, string message)
    {
        var text = string.Join("\n", props) + "\n" + message;
        var m = BugcheckText.Match(text);
        if (!m.Success) return null;
        var p = new ulong[4];
        for (var i = 0; i < 4; i++) p[i] = ulong.Parse(m.Groups[i + 2].Value, NumberStyles.HexNumber);
        var dump = props.Count > 1 && props[1].EndsWith(".dmp", StringComparison.OrdinalIgnoreCase) ? props[1] : DumpPathText.Match(text) is { Success: true } d ? d.Groups[1].Value : null;
        var id = props.Count > 2 && ReportIdText.IsMatch(props[2]) ? props[2] : ReportIdText.Match(message) is { Success: true } r ? r.Groups[1].Value : null;
        return new BugcheckEvent(time, uint.Parse(m.Groups[1].Value, NumberStyles.HexNumber), p, dump?.Trim(), id);
    }

    /// <summary>Event 41, read by field name from its XML (the field order changed between Windows versions).</summary>
    public static PowerEvent ParsePowerEvent(DateTime time, string xml)
    {
        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var el in XDocument.Parse(xml).Descendants().Where(e => e.Name.LocalName == "Data"))
                if (el.Attribute("Name")?.Value is { } n) data[n] = el.Value;
        }
        catch { }

        ulong Num(string k) => data.TryGetValue(k, out var v) ? ParseNumber(v) : 0;
        var p = new[] { Num("BugcheckParameter1"), Num("BugcheckParameter2"), Num("BugcheckParameter3"), Num("BugcheckParameter4") };
        var button = Num("PowerButtonTimestamp") != 0 || (data.TryGetValue("LongPowerButtonPressDetected", out var l) && l.Equals("true", StringComparison.OrdinalIgnoreCase));
        var sleeping = data.TryGetValue("SleepInProgress", out var s) && s != "0" && !s.Equals("false", StringComparison.OrdinalIgnoreCase);
        return new PowerEvent(time, (uint)Num("BugcheckCode"), p, button, sleeping);
    }

    public static ulong ParseNumber(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return 0;
        s = s.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return ulong.TryParse(s[2..], NumberStyles.HexNumber, null, out var h) ? h : 0;
        if (ulong.TryParse(s, out var v)) return v;
        return long.TryParse(s, out var neg) ? unchecked((ulong)neg) : 0;
    }

    // ---------- Windows Error Reporting ----------

    private static void ReadWer(Inputs x)
    {
        // Application log, "Windows Error Reporting" 1001: readable without admin. Windows logs the same report again on
        // every upload try, so reports are kept once per report id.
        var byId = new Dictionary<string, WerReport>(StringComparer.OrdinalIgnoreCase);
        try
        {
            const string q = "*[System[Provider[@Name='Windows Error Reporting'] and EventID=1001]]";
            using var reader = new EventLogReader(new EventLogQuery("Application", PathType.LogName, q) { ReverseDirection = true });
            for (var n = 0; n < 5000 && reader.ReadEvent() is { } e; n++)
                using (e)
                {
                    var props = e.Properties.Select(p => p.Value?.ToString() ?? "").ToList();
                    if (ParseWerEvent(e.TimeCreated ?? DateTime.MinValue, props) is not { } r) continue;
                    var key = r.ReportId ?? r.Folder ?? Guid.NewGuid().ToString();
                    if (byId.TryGetValue(key, out var old))
                    {
                        if (r.Time < old.Time) old.Time = r.Time;
                        continue;
                    }

                    byId[key] = r;
                }
        }
        catch (Exception ex)
        {
            x.Notes.Add("The Application event log couldn't be read: " + ex.Message);
        }

        // The report folders: their names carry the code, their creation time the real time; Report.wer (admin only)
        // adds the parameters and sometimes the driver.
        var denied = 0;
        foreach (var sub in new[] { "ReportArchive", "ReportQueue" })
        {
            var root = System.IO.Path.Combine(ProgramData, "Microsoft", "Windows", "WER", sub);
            IEnumerable<string> dirs;
            try { dirs = Directory.EnumerateDirectories(root).ToList(); } catch { continue; }
            foreach (var dir in dirs)
            {
                var name = System.IO.Path.GetFileName(dir);
                var m = Regex.Match(name, @"^(?:Kernel|BlueScreen|LiveKernelEvent)_([0-9a-fA-F]{1,8})_", RegexOptions.IgnoreCase);
                if (!m.Success) continue;
                var code = uint.Parse(m.Groups[1].Value, NumberStyles.HexNumber);
                var id = Regex.Match(name, @"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$") is { Success: true } g ? g.Groups[1].Value : null;
                WerReport? fromFile = null;
                try
                {
                    var wer = System.IO.Path.Combine(dir, "Report.wer");
                    if (File.Exists(wer)) fromFile = ParseReportWer(File.ReadAllText(wer));
                }
                catch (UnauthorizedAccessException) { denied++; }
                catch { }

                var created = Safe(() => Directory.GetCreationTime(dir));
                var existing = (id is not null && byId.TryGetValue(id, out var ex) ? ex : null)
                               ?? byId.Values.FirstOrDefault(v => v.Folder is { } f && f.EndsWith(name, StringComparison.OrdinalIgnoreCase));
                var r = existing ?? fromFile ?? new WerReport { EventType = StopCodes.IsLive(code) ? "LiveKernelEvent" : "BlueScreen", Code = code, Source = "WER report folder" };
                r.Folder ??= dir;
                r.ReportId ??= id;
                r.Code ??= code;
                if (created > DateTime.MinValue && created.Year > 2000) r.Time = created;
                if (fromFile is not null && !ReferenceEquals(r, fromFile))
                {
                    for (var i = 0; i < 4; i++) r.Params[i] ??= fromFile.Params[i];
                    r.Bucket ??= fromFile.Bucket;
                    foreach (var mod in fromFile.Modules) if (!r.Modules.Contains(mod, StringComparer.OrdinalIgnoreCase)) r.Modules.Add(mod);
                }

                if (existing is null) byId[id ?? dir] = r;
            }
        }

        if (denied > 0) x.NeedsAdmin.Add($"{denied} Windows Error Reporting file(s) (Report.wer) with the crash details");
        x.Wer.AddRange(byId.Values);
    }

    /// <summary>The WER event: [0] bucket, [2] event name, [5..14] P1..P10, [15] attached files, [16] report folder, [19] report id.</summary>
    public static WerReport? ParseWerEvent(DateTime time, IReadOnlyList<string> p)
    {
        string At(int i) => i < p.Count ? p[i] : "";
        var type = At(2);
        if (!type.Equals("BlueScreen", StringComparison.OrdinalIgnoreCase) && !type.Equals("LiveKernelEvent", StringComparison.OrdinalIgnoreCase)) return null;
        var r = new WerReport { EventType = type, Time = time, Source = "WER event" };
        r.Code = StopCodes.Parse(At(5));
        for (var i = 0; i < 4; i++) r.Params[i] = ParseParam(At(6 + i));
        r.Bucket = At(0).Length > 0 ? At(0) : null;
        foreach (var f in At(15).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            r.Files.Add(f.StartsWith(@"\\?\", StringComparison.Ordinal) ? f[4..] : f);
        var folder = At(16);
        r.Folder = folder.Length > 0 ? (folder.StartsWith(@"\\?\", StringComparison.Ordinal) ? folder[4..] : folder) : null;
        r.ReportId = ReportIdText.IsMatch(At(19)) ? At(19) : null;
        AddModules(r, r.Bucket);
        return r;
    }

    /// <summary>A parameter, or null when Windows hid it (a string of "a"s) or it isn't hex.</summary>
    public static ulong? ParseParam(string s)
    {
        s = s.Trim();
        if (s.Length == 0 || Regex.IsMatch(s, "^a{8,}$", RegexOptions.IgnoreCase)) return null;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        return ulong.TryParse(s, NumberStyles.HexNumber, null, out var v) ? v : null;
    }

    /// <summary>Report.wer: key=value lines (Sig[0].Name=Code, Sig[0].Value=116, …).</summary>
    public static WerReport? ParseReportWer(string text)
    {
        var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in text.Split('\n'))
        {
            var i = line.IndexOf('=');
            if (i > 0) kv[line[..i].Trim()] = line[(i + 1)..].Trim();
        }

        if (!kv.TryGetValue("EventType", out var type)) return null;
        if (!type.Equals("BlueScreen", StringComparison.OrdinalIgnoreCase) && !type.Equals("LiveKernelEvent", StringComparison.OrdinalIgnoreCase)) return null;
        var r = new WerReport { EventType = type, Source = "Report.wer" };
        if (kv.TryGetValue("EventTime", out var et) && long.TryParse(et, out var ft) && ft > 0) r.Time = DateTime.FromFileTimeUtc(ft).ToLocalTime();
        for (var i = 0; i < 12; i++)
        {
            if (!kv.TryGetValue($"Sig[{i}].Name", out var n) || !kv.TryGetValue($"Sig[{i}].Value", out var v)) continue;
            if (n.Equals("Code", StringComparison.OrdinalIgnoreCase) || n.Equals("BCCode", StringComparison.OrdinalIgnoreCase)) r.Code = StopCodes.Parse(v);
            var pm = Regex.Match(n, @"^(?:Parameter|BCP)\s*(\d)$", RegexOptions.IgnoreCase);
            if (pm.Success && int.Parse(pm.Groups[1].Value) is var k && k is >= 1 and <= 4) r.Params[k - 1] = ParseParam(v);
        }

        r.Bucket = kv.TryGetValue("Response.BucketId", out var b) ? b : kv.TryGetValue("Bucket", out var b2) ? b2 : null;
        if (kv.TryGetValue("ReportIdentifier", out var rid)) r.ReportId = rid;
        AddModules(r, text);
        return r;
    }

    private static readonly Regex SysName = new(@"(?<![A-Za-z0-9\-])([A-Za-z0-9\-]{2,40}\.sys)(?![A-Za-z0-9])", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex BangName = new(@"(?:^|_)([A-Za-z][A-Za-z0-9]{1,40})!", RegexOptions.Compiled);

    /// <summary>Driver names in a bucket ("LKD_0x141_Tdr:6_IMAGE_nvlddmkm.sys_…", "0xd1_e1d68x64!…") or report text.</summary>
    public static void AddModules(WerReport r, string? text)
    {
        if (string.IsNullOrEmpty(text)) return;
        void Add(string n)
        {
            if (!r.Modules.Contains(n, StringComparer.OrdinalIgnoreCase)) r.Modules.Add(n);
        }

        foreach (Match m in SysName.Matches(text)) Add(m.Groups[1].Value.ToLowerInvariant());
        foreach (Match m in BangName.Matches(text))
        {
            var n = m.Groups[1].Value.ToLowerInvariant();
            Add(n == "nt" ? "ntoskrnl.exe" : n + ".sys");
        }
    }
}
