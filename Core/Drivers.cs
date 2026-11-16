using System.Diagnostics;
using Microsoft.Win32;

namespace pxdCrashAnalyzer.Core;

/// <summary>A driver file as found on this PC (or what is known about it when it isn't there).</summary>
public sealed record DriverFile(string Name, string? Path, string? Company, string? Description, string? Version, DateTime? Date, bool IsMicrosoft, string? KnownAs)
{
    /// <summary>"NVIDIA graphics driver (NVIDIA Corporation)" style label for verdicts.</summary>
    public string What => Description ?? KnownAs ?? "driver";
    public string Vendor => Company ?? KnownVendor ?? "its maker";
    public string? KnownVendor { get; init; }
    public bool Found => Path is not null;
}

public interface IDriverLookup
{
    DriverFile Lookup(string name);
}

/// <summary>Well-known drivers, so a verdict can name the maker even when the file isn't on this PC.</summary>
public static class KnownDrivers
{
    private static readonly (string Pattern, string What, string Vendor, bool Microsoft)[] Table =
    [
        ("ntoskrnl.exe", "Windows kernel", "Microsoft", true), ("ntkrnlmp.exe", "Windows kernel", "Microsoft", true), ("hal.dll", "Windows hardware layer", "Microsoft", true),
        ("nvlddmkm.sys", "NVIDIA graphics driver", "NVIDIA", false), ("nvhda64v.sys", "NVIDIA HDMI audio driver", "NVIDIA", false),
        ("amdkmdag.sys", "AMD graphics driver", "AMD", false), ("atikmdag.sys", "AMD graphics driver", "AMD", false), ("atikmpag.sys", "AMD graphics driver", "AMD", false),
        ("igdkmd64.sys", "Intel graphics driver", "Intel", false), ("igdkmdn64.sys", "Intel graphics driver", "Intel", false), ("igdkmdnd64.sys", "Intel graphics driver", "Intel", false),
        ("dxgkrnl.sys", "DirectX graphics kernel", "Microsoft", true), ("dxgmms2.sys", "DirectX graphics memory manager", "Microsoft", true), ("watchdog.sys", "Windows watchdog", "Microsoft", true),
        ("rt640x64.sys", "Realtek network driver", "Realtek", false), ("rtwlane*.sys", "Realtek Wi-Fi driver", "Realtek", false), ("rtux64w10.sys", "Realtek USB network driver", "Realtek", false),
        ("e1d*.sys", "Intel network driver", "Intel", false), ("e1i*.sys", "Intel network driver", "Intel", false), ("netwtw*.sys", "Intel Wi-Fi driver", "Intel", false), ("netwbw*.sys", "Intel Wi-Fi driver", "Intel", false),
        ("iastor*.sys", "Intel Rapid Storage driver", "Intel", false), ("iacamera64.sys", "Intel camera driver", "Intel", false),
        ("killer*.sys", "Killer network driver", "Rivet Networks / Intel", false), ("bwcw10x64.sys", "Killer network driver", "Rivet Networks / Intel", false),
        ("athw*.sys", "Qualcomm Atheros Wi-Fi driver", "Qualcomm", false), ("qcwlan*.sys", "Qualcomm Wi-Fi driver", "Qualcomm", false), ("bcmwl63*.sys", "Broadcom Wi-Fi driver", "Broadcom", false),
        ("mtkwl*.sys", "MediaTek Wi-Fi driver", "MediaTek", false), ("amdppm.sys", "AMD processor power driver", "Microsoft", true), ("amdpsp.sys", "AMD security processor driver", "AMD", false),
        ("amdsafd.sys", "AMD storage driver", "AMD", false), ("rtkvhd64.sys", "Realtek audio driver", "Realtek", false), ("rtkvhd*.sys", "Realtek audio driver", "Realtek", false),
        ("vgk.sys", "Riot Vanguard anti-cheat", "Riot Games", false), ("easyanticheat*.sys", "Easy Anti-Cheat", "Epic Games", false), ("bedaisy.sys", "BattlEye anti-cheat", "BattlEye", false),
        ("aswsp.sys", "Avast antivirus", "Avast", false), ("aswsnx.sys", "Avast antivirus", "Avast", false), ("avgsp.sys", "AVG antivirus", "AVG", false), ("klif.sys", "Kaspersky antivirus", "Kaspersky", false),
        ("mfehidk.sys", "McAfee antivirus", "McAfee", false), ("bdselfpr.sys", "Bitdefender antivirus", "Bitdefender", false), ("epfwwfp.sys", "ESET firewall", "ESET", false), ("eamonm.sys", "ESET antivirus", "ESET", false),
        ("wdfilter.sys", "Microsoft Defender filter", "Microsoft", true), ("tcpip.sys", "Windows network stack", "Microsoft", true), ("ndis.sys", "Windows network driver layer", "Microsoft", true),
        ("storport.sys", "Windows storage driver", "Microsoft", true), ("stornvme.sys", "Windows NVMe driver", "Microsoft", true), ("ntfs.sys", "Windows NTFS file system", "Microsoft", true),
        ("usbxhci.sys", "Windows USB 3 driver", "Microsoft", true), ("ucx01000.sys", "Windows USB driver", "Microsoft", true), ("win32k*.sys", "Windows graphics subsystem", "Microsoft", true),
        ("fltmgr.sys", "Windows filter manager", "Microsoft", true), ("vboxdrv.sys", "VirtualBox driver", "Oracle", false), ("vmx86.sys", "VMware driver", "VMware", false),
        ("ene.sys", "ENE RGB lighting driver", "ENE Technology", false), ("iqvw64e.sys", "Intel network diagnostic driver", "Intel", false), ("gdrv*.sys", "Gigabyte utility driver", "Gigabyte", false),
        ("asio*.sys", "ASUS utility driver", "ASUS", false), ("atkwmiacpi64.sys", "ASUS ACPI driver", "ASUS", false), ("msio64.sys", "MSI utility driver", "MSI", false), ("winring0*.sys", "WinRing0 hardware monitor driver", "open source (used by fan/RGB tools)", false),
        ("cpuz*.sys", "CPU-Z driver", "CPUID", false), ("hwinfo*.sys", "HWiNFO driver", "REALiX", false), ("rzudd.sys", "Razer driver", "Razer", false), ("lgbusenum.sys", "Logitech driver", "Logitech", false),
        ("nvvad64v.sys", "NVIDIA virtual audio", "NVIDIA", false), ("vmbus.sys", "Hyper-V bus", "Microsoft", true), ("wintun.sys", "WireGuard/Wintun VPN driver", "WireGuard", false), ("tap0901.sys", "OpenVPN TAP driver", "OpenVPN", false),
    ];

    public static (string What, string Vendor, bool Microsoft)? Find(string name)
    {
        foreach (var (p, what, vendor, ms) in Table)
            if (p.EndsWith('*') ? false : p.Equals(name, StringComparison.OrdinalIgnoreCase))
                return (what, vendor, ms);
        foreach (var (p, what, vendor, ms) in Table)
        {
            var star = p.IndexOf('*');
            if (star >= 0 && name.StartsWith(p[..star], StringComparison.OrdinalIgnoreCase) && name.EndsWith(p[(star + 1)..], StringComparison.OrdinalIgnoreCase))
                return (what, vendor, ms);
        }

        return null;
    }

    /// <summary>Windows' core files: they show up in every crash, so the culprit search looks past them first.</summary>
    public static bool IsCore(string name) => name.ToLowerInvariant() is "ntoskrnl.exe" or "ntkrnlmp.exe" or "ntkrnlpa.exe" or "ntkrpamp.exe" or "hal.dll" or "nt";

    /// <summary>Graphics drivers, for live kernel events that don't name one.</summary>
    public static bool IsGraphics(string name) => Find(name) is { } k && k.What.Contains("graphics driver", StringComparison.Ordinal) && !k.Microsoft;
}

/// <summary>Finds driver files on this PC: the service list's ImagePath, System32\drivers, then the DriverStore.</summary>
public sealed class RealDriverLookup : IDriverLookup
{
    private Dictionary<string, string>? _index;
    private readonly Dictionary<string, DriverFile> _cache = new(StringComparer.OrdinalIgnoreCase);

    private Dictionary<string, string> Index()
    {
        if (_index is not null) return _index;
        var idx = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        void Add(string path)
        {
            try
            {
                var n = System.IO.Path.GetFileName(path);
                if (n.Length > 0 && !idx.ContainsKey(n) && File.Exists(path)) idx[n] = path;
            }
            catch { }
        }

        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (var s in services?.GetSubKeyNames() ?? [])
            {
                try
                {
                    using var k = services!.OpenSubKey(s);
                    if (k?.GetValue("ImagePath") is not string ip || !ip.Contains(".sys", StringComparison.OrdinalIgnoreCase)) continue;
                    Add(NormalizeImagePath(ip, win));
                }
                catch { }
            }
        }
        catch { }

        foreach (var dir in new[] { System.IO.Path.Combine(win, "System32", "drivers"), System.IO.Path.Combine(win, "System32") })
            try
            {
                foreach (var f in Directory.EnumerateFiles(dir, "*.sys")) Add(f);
            }
            catch { }

        try
        {
            foreach (var d in Directory.EnumerateDirectories(System.IO.Path.Combine(win, "System32", "DriverStore", "FileRepository")))
                try
                {
                    foreach (var f in Directory.EnumerateFiles(d, "*.sys")) Add(f);
                }
                catch { }
        }
        catch { }

        foreach (var core in new[] { "ntoskrnl.exe", "hal.dll" }) Add(System.IO.Path.Combine(win, "System32", core));
        return _index = idx;
    }

    public static string NormalizeImagePath(string ip, string win)
    {
        var p = Environment.ExpandEnvironmentVariables(ip.Trim().Trim('"'));
        if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p[4..];
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = System.IO.Path.Combine(win, p[12..]);
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase)) p = System.IO.Path.Combine(win, p);
        return p;
    }

    public DriverFile Lookup(string name)
    {
        if (_cache.TryGetValue(name, out var c)) return c;
        var known = KnownDrivers.Find(name);
        DriverFile result;
        if (Index().TryGetValue(name, out var path))
        {
            string? company = null, desc = null, ver = null;
            DateTime? date = null;
            try
            {
                var v = FileVersionInfo.GetVersionInfo(path);
                company = Clean(v.CompanyName);
                desc = Clean(v.FileDescription);
                ver = Clean(v.FileVersion)?.Split(' ')[0];
            }
            catch { }

            try { date = File.GetLastWriteTime(path); } catch { }
            var ms = company?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ?? known?.Microsoft ?? false;
            result = new DriverFile(name, path, company, desc, ver, date, ms, known?.What) { KnownVendor = known?.Vendor };
        }
        else
        {
            result = new DriverFile(name, null, null, null, null, null, known?.Microsoft ?? false, known?.What) { KnownVendor = known?.Vendor };
        }

        return _cache[name] = result;
    }

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}

/// <summary>A fixed set of made-up drivers (self-test, screenshots): nothing is looked up on this PC.</summary>
public sealed class FakeDriverLookup(IEnumerable<DriverFile> files) : IDriverLookup
{
    private readonly Dictionary<string, DriverFile> _files = files.ToDictionary(f => f.Name, StringComparer.OrdinalIgnoreCase);

    public DriverFile Lookup(string name) => _files.TryGetValue(name, out var f) ? f
        : KnownDrivers.Find(name) is { } k ? new DriverFile(name, null, null, null, null, null, k.Microsoft, k.What) { KnownVendor = k.Vendor }
        : new DriverFile(name, null, null, null, null, null, false, null);
}
