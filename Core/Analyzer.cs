namespace pxdCrashAnalyzer.Core;

public enum CrashKind { BlueScreen, LiveKernelEvent, UnexpectedShutdown }

/// <summary>How sure the culprit is: the crash address is in it, it's on the stack, a best guess, or not known.</summary>
public enum Certainty { Certain, Likely, Guess, Hardware, Unknown }

/// <summary>One crash, put together from every record of it (dump, System log, WER).</summary>
public sealed class Crash
{
    public DateTime Time { get; set; }
    public CrashKind Kind { get; set; }
    public uint? Code { get; set; }
    public ulong?[] Params { get; set; } = new ulong?[4];
    public List<string> Sources { get; } = [];
    public DumpRef? Dump { get; set; }
    public string? DumpPath { get; set; }
    public WerReport? Wer { get; set; }
    public string? ReportId { get; set; }
    public bool PowerButton { get; set; }
    public bool Sleeping { get; set; }
    public bool HasEvent1001 { get; set; }
    public bool HasPower41 { get; set; }

    public string? Culprit { get; set; }
    public Certainty Certainty { get; set; } = Certainty.Unknown;
    public string Why { get; set; } = "";
    /// <summary>Other drivers that aren't Windows' own, seen on the crashing thread's stack.</summary>
    public List<string> AlsoOnStack { get; } = [];

    public StopCode? Stop => StopCodes.Find(Code);
    public string CodeName => Kind == CrashKind.UnexpectedShutdown && Code is null or 0 ? (PowerButton ? "Power button held" : "Power lost or reset") : StopCodes.NameOf(Code);
    public string CodeHex => Code is { } c ? StopCodes.Hex(c) : "";
    public string KindText => Kind switch
    {
        CrashKind.BlueScreen => "Blue screen",
        CrashKind.LiveKernelEvent => "Live kernel event",
        _ => "Unexpected shutdown",
    };

    public string Meaning => Stop?.Meaning ?? Kind switch
    {
        CrashKind.UnexpectedShutdown when PowerButton => "The PC was turned off by holding the power button, so Windows didn't shut down. Usually because it had frozen.",
        CrashKind.UnexpectedShutdown => "Windows started again without shutting down first and without a blue screen: the power was cut, the PC was reset, or it froze hard.",
        _ when Code is null => "The stop code wasn't recorded where this tool could read it.",
        _ => "A stop code this tool has no description for. Search for its number to learn more.",
    };
}

/// <summary>Crashes that point at the same driver (or at hardware, or at nothing known), with the verdict.</summary>
public sealed class CulpritGroup
{
    public required string Key { get; init; }
    public DriverFile? File { get; init; }
    public List<Crash> Crashes { get; } = [];
    public string Headline { get; set; } = "";
    public string Verdict { get; set; } = "";
    /// <summary>bad / warn / info / muted: the colour of the card.</summary>
    public string Tone { get; set; } = "warn";
    public bool IsHardware => Key == Analyzer.HardwareKey;
    public bool IsUnknown => Key == Analyzer.UnknownKey;
    public bool IsMicrosoft => File?.IsMicrosoft == true;
    public bool Repeat => Crashes.Count > 1;
    public DateTime Last => Crashes.Max(c => c.Time);
    public string Codes => string.Join(", ", Crashes.Where(c => c.Code is not null).GroupBy(c => c.Code).OrderByDescending(g => g.Count()).Select(g => StopCodes.Find(g.Key)?.Name ?? StopCodes.Hex(g.Key!.Value)));
}

public sealed class Analysis
{
    public required Inputs Inputs { get; init; }
    public List<Crash> Crashes { get; } = [];
    public List<CulpritGroup> Groups { get; } = [];
    public DateTime At { get; init; } = DateTime.Now;
    public IEnumerable<Crash> BlueScreens => Crashes.Where(c => c.Kind == CrashKind.BlueScreen);
    public IEnumerable<Crash> LiveEvents => Crashes.Where(c => c.Kind == CrashKind.LiveKernelEvent);
    public IEnumerable<Crash> Shutdowns => Crashes.Where(c => c.Kind == CrashKind.UnexpectedShutdown);
    public CulpritGroup? MainSuspect => Groups.FirstOrDefault(g => !g.IsUnknown && !g.IsMicrosoft && g.Crashes.Any(c => c.Kind == CrashKind.BlueScreen))
                                        ?? Groups.FirstOrDefault(g => !g.IsUnknown);

    public string Summary
    {
        get
        {
            int b = BlueScreens.Count(), l = LiveEvents.Count(), s = Shutdowns.Count();
            if (b + l + s == 0) return "No blue screens, live kernel events or unexpected shutdowns are on record.";
            var parts = new List<string>();
            if (b > 0) parts.Add(Plural(b, "blue screen"));
            if (l > 0) parts.Add(Plural(l, "live kernel event"));
            if (s > 0) parts.Add(Plural(s, "unexpected shutdown"));
            var since = Crashes.Min(c => c.Time);
            var text = string.Join(", ", parts) + $" since {since:d MMM yyyy}.";
            if (MainSuspect is { } m) text += m.IsHardware ? " Main suspect: hardware." : $" Main suspect: {m.Key}.";
            return text;
        }
    }

    public static string Plural(int n, string word) => n == 1 ? $"1 {word}" : $"{n} {word}s";
}

/// <summary>Puts the records together into crashes, finds each crash's driver and writes the verdicts.</summary>
public static class Analyzer
{
    public const string HardwareKey = "Hardware";
    public const string UnknownKey = "Unknown driver";
    private static readonly TimeSpan Near = TimeSpan.FromHours(3);

    private static readonly string[] GraphicsDrivers = ["nvlddmkm.sys", "amdkmdag.sys", "atikmdag.sys", "igdkmd64.sys", "igdkmdn64.sys", "igdkmdnd64.sys"];

    public static Analysis Build(Inputs x, IDriverLookup lookup)
    {
        var a = new Analysis { Inputs = x };
        var list = a.Crashes;

        // 1. Dump files.
        foreach (var d in x.Dumps)
        {
            if (d.Info is { Error: not null }) continue;   // not a kernel dump
            var c = new Crash
            {
                Kind = d.Live || (d.Info is { } i0 && StopCodes.IsLive(i0.Code)) ? CrashKind.LiveKernelEvent : CrashKind.BlueScreen,
                Time = d.Info?.Time ?? d.FileTime, Dump = d, DumpPath = d.Path,
            };
            if (d.Info is { } i)
            {
                c.Code = i.Code;
                for (var k = 0; k < 4; k++) c.Params[k] = i.Params[k];
            }

            c.Sources.Add(d.Denied ? $"{d.Info?.Format ?? "Dump"} {d.Name} (needs administrator rights to read)" : $"{d.Info?.Format ?? "Dump"} {d.Name}");
            list.Add(c);
        }

        // 2. System log 1001: "rebooted from a bugcheck", with the dump's path.
        foreach (var e in x.Bugchecks.OrderBy(e => e.Time))
        {
            var c = (e.DumpPath is { } p ? list.FirstOrDefault(c => c.DumpPath is { } dp && Path.GetFileName(dp).Equals(Path.GetFileName(p), StringComparison.OrdinalIgnoreCase)) : null)
                    ?? list.FirstOrDefault(c => !c.HasEvent1001 && c.Kind == CrashKind.BlueScreen && (c.Code is null || c.Code == e.Code) && c.Time <= e.Time.AddMinutes(10) && e.Time - c.Time < Near);
            if (c is null)
            {
                c = new Crash { Kind = CrashKind.BlueScreen, Time = e.Time, DumpPath = e.DumpPath };
                list.Add(c);
            }

            c.HasEvent1001 = true;
            c.Code ??= e.Code;
            for (var k = 0; k < 4; k++) c.Params[k] ??= e.Params[k];
            c.ReportId ??= e.ReportId;
            c.DumpPath ??= e.DumpPath;
            c.Sources.Add($"System log, event 1001 ({e.Time:yyyy-MM-dd HH:mm})");
        }

        // 3. Windows Error Reporting.
        foreach (var w in x.Wer.OrderBy(w => w.Time))
        {
            var kind = w.Live ? CrashKind.LiveKernelEvent : CrashKind.BlueScreen;
            var window = kind == CrashKind.LiveKernelEvent ? TimeSpan.FromMinutes(10) : Near;
            var c = (w.ReportId is { } id ? list.FirstOrDefault(c => c.ReportId is { } r && r.Equals(id, StringComparison.OrdinalIgnoreCase)) : null)
                    ?? list.FirstOrDefault(c => c.Wer is null && c.Kind == kind && (c.Code is null || c.Code == w.Code) && (c.Time - w.Time).Duration() < window);
            if (c is null)
            {
                c = new Crash { Kind = kind, Time = w.Time };
                list.Add(c);
            }

            c.Wer = w;
            c.Code ??= w.Code;
            for (var k = 0; k < 4; k++) c.Params[k] ??= w.Params[k];
            c.ReportId ??= w.ReportId;
            c.Sources.Add(w.Source == "WER report folder" ? "Windows Error Reporting folder" : $"Windows Error Reporting ({w.Source})");
        }

        // 4. Kernel-Power 41: a restart without a clean shutdown.
        foreach (var p in x.Power.OrderBy(p => p.Time))
        {
            if (p.BugcheckCode != 0)
            {
                var c = list.FirstOrDefault(c => !c.HasPower41 && c.Kind == CrashKind.BlueScreen && (c.Code is null || c.Code == p.BugcheckCode) && c.Time <= p.Time.AddMinutes(10) && p.Time - c.Time < TimeSpan.FromHours(12));
                if (c is null)
                {
                    c = new Crash { Kind = CrashKind.BlueScreen, Time = p.Time };
                    list.Add(c);
                }

                c.HasPower41 = true;
                c.Code ??= p.BugcheckCode;
                for (var k = 0; k < 4; k++) c.Params[k] ??= p.Params[k];
                c.Sources.Add($"System log, Kernel-Power 41 ({p.Time:yyyy-MM-dd HH:mm})");
            }
            else
            {
                var c = new Crash { Kind = CrashKind.UnexpectedShutdown, Time = p.Time, PowerButton = p.PowerButton, Sleeping = p.Sleeping, HasPower41 = true };
                c.Sources.Add("System log, Kernel-Power 41");
                list.Add(c);
            }
        }

        list.Sort((p, q) => q.Time.CompareTo(p.Time));
        foreach (var c in list) FindCulprit(c, lookup, x.Elevated);
        BuildGroups(a, lookup);
        return a;
    }

    // ---------- The culprit ----------

    private static bool IsWindows(string name, IDriverLookup lookup) => KnownDrivers.IsCore(name) || lookup.Lookup(name).IsMicrosoft;

    public static void FindCulprit(Crash c, IDriverLookup lookup, bool elevated)
    {
        if (c.Kind == CrashKind.UnexpectedShutdown)
        {
            c.Why = c.PowerButton ? "The power button was held, so there is no crash record to read." : "No blue screen was recorded, so there is no driver to name.";
            return;
        }

        var stop = c.Stop;
        if (c.Code is 0x124 or 0x9C or 0x80 or 0x2E or 0x12B or 0x127)
        {
            c.Culprit = HardwareKey;
            c.Certainty = Certainty.Hardware;
            c.Why = "This stop code is the hardware reporting its own error, not a driver.";
            return;
        }

        var info = c.Dump?.Info;
        if (info is { Drivers.Count: > 0 })
        {
            DumpDriver? core = null;
            // a. The parameter that holds the address of the code that crashed.
            if (stop is { AddressParam: > 0 } && info.Params[stop.AddressParam - 1] is var addr && info.DriverAt(addr) is { } hit)
            {
                if (!KnownDrivers.IsCore(hit.Name))
                {
                    Set(c, hit.Name, Certainty.Certain, $"Parameter {stop.AddressParam} (0x{addr:X}) is an address inside {hit.Name}: that's the code that crashed.");
                    StackExtras(c, info, lookup);
                    return;
                }

                core = hit;
            }

            // b. Where the crashing thread was.
            if (info.ContextIp is { } ip && info.DriverAt(ip) is { } at && !IsWindows(at.Name, lookup))
            {
                Set(c, at.Name, Certainty.Likely, $"The crashing thread was running inside {at.Name} (0x{ip:X}).");
                StackExtras(c, info, lookup);
                return;
            }

            // c. The stack: the first driver that isn't Windows' own.
            var hits = info.StackHits().ToList();
            if (hits.FirstOrDefault(h => !IsWindows(h.Driver.Name, lookup)) is { } s)
            {
                Set(c, s.Driver.Name, Certainty.Likely, $"{s.Driver.Name} is on the crashing thread's stack ({hits.Count(h => h.Driver == s.Driver)} of {hits.Count} code addresses there); it's the first driver there that isn't part of Windows.");
                StackExtras(c, info, lookup);
                return;
            }

            // d. Graphics problems: the graphics driver that was loaded.
            if (stop?.Kind is StopKind.Graphics or StopKind.Live && info.Drivers.FirstOrDefault(d => GraphicsDrivers.Contains(d.Name, StringComparer.OrdinalIgnoreCase)) is { } gpu)
            {
                Set(c, gpu.Name, Certainty.Likely, $"Graphics stop code, and {gpu.Name} was the graphics driver loaded.");
                return;
            }

            // e. Only Windows' own code.
            if (hits.FirstOrDefault(h => !KnownDrivers.IsCore(h.Driver.Name)) is { } ms)
            {
                Set(c, ms.Driver.Name, Certainty.Guess, $"Only Windows' own drivers are on the stack; {ms.Driver.Name} is the first after the kernel.");
                return;
            }

            if (core is not null || hits.Count > 0 || info.ContextIp is not null)
            {
                Set(c, "ntoskrnl.exe", Certainty.Guess, "Only the Windows kernel shows up in this minidump, so no driver can be named from it.");
                return;
            }

            c.Why = "The minidump has a driver list but no address in it points into any of them.";
            return;
        }

        // No readable minidump: what Windows Error Reporting named.
        if (c.Wer is { Modules.Count: > 0 } w)
        {
            var named = w.Modules.FirstOrDefault(m => !KnownDrivers.IsCore(m)) ?? w.Modules[0];
            Set(c, named, KnownDrivers.IsCore(named) ? Certainty.Guess : Certainty.Likely, $"Windows Error Reporting named {named} for this crash{(w.Bucket is { } b ? $" ({b})" : "")}.");
            return;
        }

        if (stop?.Kind is StopKind.Graphics or StopKind.Live && IsGraphicsCode(c.Code))
        {
            var installed = GraphicsDrivers.Select(lookup.Lookup).FirstOrDefault(f => f.Found);
            if (installed is not null)
            {
                Set(c, installed.Name, Certainty.Guess, $"Graphics timeouts and resets come from the graphics driver; on this PC that is {installed.Name}. No dump was readable to confirm it.");
                return;
            }
        }

        var dumpNote = c.Dump is { Denied: true } || (!elevated && c.Kind == CrashKind.BlueScreen)
            ? "Run as administrator so the minidump can be read; it holds the driver list."
            : c.Dump?.Info is { DumpType: not 4 } ? "Only a full or kernel memory dump was saved, and its driver list isn't read by this tool."
            : "Windows didn't save a minidump for this crash, so the driver can't be told.";
        c.Why = dumpNote;
    }

    public static bool IsGraphicsCode(uint? code) => code is 0x116 or 0x117 or 0x141 or 0x113 or 0x119 or 0x10E or 0xEA or 0x193 or 0x1B8 or 0x19C or 0x1A1 or 0x190;

    private static void Set(Crash c, string name, Certainty how, string why)
    {
        c.Culprit = name.ToLowerInvariant() is "ntkrnlmp.exe" or "ntkrnlpa.exe" or "ntkrpamp.exe" ? "ntoskrnl.exe" : name;
        c.Certainty = how;
        c.Why = why;
    }

    private static void StackExtras(Crash c, DumpInfo info, IDriverLookup lookup)
    {
        foreach (var h in info.StackHits())
            if (!h.Driver.Name.Equals(c.Culprit, StringComparison.OrdinalIgnoreCase) && !IsWindows(h.Driver.Name, lookup) && !c.AlsoOnStack.Contains(h.Driver.Name, StringComparer.OrdinalIgnoreCase))
                c.AlsoOnStack.Add(h.Driver.Name);
    }

    // ---------- Groups and verdicts ----------

    private static void BuildGroups(Analysis a, IDriverLookup lookup)
    {
        foreach (var g in a.Crashes.Where(c => c.Kind != CrashKind.UnexpectedShutdown).GroupBy(c => c.Culprit ?? UnknownKey, StringComparer.OrdinalIgnoreCase))
        {
            var key = g.Key;
            var file = key is HardwareKey or UnknownKey ? null : lookup.Lookup(key);
            var grp = new CulpritGroup { Key = key, File = file };
            grp.Crashes.AddRange(g.OrderByDescending(c => c.Time));
            Verdict(grp, a.Inputs.Elevated);
            a.Groups.Add(grp);
        }

        a.Groups.Sort((p, q) =>
        {
            int Rank(CulpritGroup g) => g.IsUnknown ? 3 : g.IsMicrosoft ? 2 : g.Crashes.All(c => c.Kind == CrashKind.LiveKernelEvent) ? 1 : 0;
            var r = Rank(p).CompareTo(Rank(q));
            if (r != 0) return r;
            int Bsod(CulpritGroup g) => g.Crashes.Count(c => c.Kind == CrashKind.BlueScreen);
            var n = Bsod(q).CompareTo(Bsod(p));
            if (n != 0) return n;
            n = q.Crashes.Count.CompareTo(p.Crashes.Count);
            if (n != 0) return n;
            n = q.Last.CompareTo(p.Last);
            return n != 0 ? n : string.Compare(p.Key, q.Key, StringComparison.OrdinalIgnoreCase);
        });
    }

    public static void Verdict(CulpritGroup g, bool elevated)
    {
        int bsod = g.Crashes.Count(c => c.Kind == CrashKind.BlueScreen), live = g.Crashes.Count(c => c.Kind == CrashKind.LiveKernelEvent);
        var counted = string.Join(" and ", new[] { bsod > 0 ? Analysis.Plural(bsod, "blue screen") : null, live > 0 ? Analysis.Plural(live, "live kernel event") : null }.Where(s => s is not null));
        var sure = g.Crashes.Min(c => c.Certainty);
        var hedge = sure switch
        {
            Certainty.Certain => "",
            Certainty.Likely => " It's a strong suspect (found on the stack or named by Windows), not a certainty.",
            _ => " This is a best guess: nothing in the records named a driver for certain.",
        };

        if (g.IsHardware)
        {
            g.Tone = "bad";
            g.Headline = $"Hardware error ({counted})";
            g.Verdict = "The hardware itself reported a fatal error, so this isn't a driver problem. Undo any overclock, undervolt or XMP/EXPO memory profile, update the BIOS, check CPU and GPU temperatures and the power supply, and test the RAM (Windows Memory Diagnostic or MemTest86). If it keeps happening, the CPU, RAM or motherboard may be failing.";
            return;
        }

        if (g.IsUnknown)
        {
            g.Tone = "muted";
            g.Headline = $"Driver not known ({counted})";
            g.Verdict = !elevated
                ? "No driver could be named from what Windows lets a normal user read. Restart as administrator: the minidumps in C:\\Windows\\Minidump hold the list of loaded drivers and the crash address."
                : "No driver could be named: Windows didn't keep a minidump for these. Turn small memory dumps on (System > About > Advanced system settings > Startup and Recovery > Write debugging information: Small memory dump) so the next crash can be traced.";
            return;
        }

        var f = g.File!;
        var name = g.Key;
        var graphics = IsGraphicsCode(g.Crashes.First().Code) || KnownDrivers.IsGraphics(name) || f.What.Contains("graphics", StringComparison.OrdinalIgnoreCase) || f.What.Contains("display", StringComparison.OrdinalIgnoreCase);
        if (f.IsMicrosoft || KnownDrivers.IsCore(name))
        {
            g.Tone = "info";
            g.Headline = $"{name}: part of Windows ({counted})";
            var lower = name.ToLowerInvariant();
            var hint = g.Crashes.Any(c => c.Stop?.Kind == StopKind.Memory) || KnownDrivers.IsCore(name)
                ? "With these stop codes faulty RAM is common: run Windows Memory Diagnostic or MemTest86 and turn off XMP/EXPO, then update chipset, graphics, network and storage drivers and the BIOS."
                : lower is "tcpip.sys" or "ndis.sys" or "netio.sys" or "afd.sys" ? "Update the network adapter's driver (and remove VPN or firewall software that adds its own network drivers)."
                : lower is "storport.sys" or "stornvme.sys" or "storahci.sys" or "ntfs.sys" or "fltmgr.sys" or "volmgr.sys" ? "Update the SSD's firmware and the chipset/storage drivers, check the drive's health, and look at antivirus or backup software that filters the disk."
                : lower.StartsWith("dxg") || lower == "watchdog.sys" || lower.StartsWith("win32k") ? "Update the graphics driver (a clean install), and undo any GPU overclock."
                : lower.StartsWith("usb") || lower.StartsWith("ucx") ? "Unplug USB hubs and devices one at a time, and update the chipset driver."
                : "Update chipset, graphics, network and storage drivers and the BIOS, and test the RAM.";
            g.Verdict = $"{name} ({f.What}) is Microsoft's. Windows' own drivers are rarely the real cause: usually another driver or the hardware handed them bad data. {hint}";
            return;
        }

        var vendor = (f.Company ?? f.KnownVendor)?.TrimEnd('.');
        g.Tone = bsod > 0 ? (g.Crashes.Count > 1 || sure == Certainty.Certain ? "bad" : "warn") : "warn";
        g.Headline = $"{name}{(vendor is null ? "" : " from " + vendor)} ({counted})";
        var what = f.Description ?? f.KnownAs;
        var advice = graphics
            ? $"Install the newest graphics driver from {vendor ?? "the card maker"}'s website as a clean install (or go back one version if this started after an update), and undo any GPU overclock."
            : $"Get the newest version from {vendor ?? "its maker"}'s website (Windows Update is often behind), or uninstall the program or device that installed it.";
        var missing = f.Found ? "" : " The file isn't on this PC any more, so it may already have been removed or updated.";
        g.Verdict = $"Update or remove {name}{(what is null ? "" : $" ({what})")}{(vendor is null ? "" : $" from {vendor}")}. It is behind {counted}{(g.Repeat ? ", so it's a repeat offender" : "")}. {advice}{missing}{hedge}";
    }
}
