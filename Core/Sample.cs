namespace pxdCrashAnalyzer.Core;

/// <summary>
/// Made-up crash history for the README screenshots and the self-test: synthetic minidumps (built and then read back
/// by the real parser), canned events and WER reports, and made-up driver files. Nothing comes from this PC.
/// </summary>
public static class Sample
{
    public static readonly DateTime Base = new(2026, 11, 14, 21, 40, 0, DateTimeKind.Local);

    private const ulong Nt = 0xFFFFF80612000000, Hal = 0xFFFFF80611E00000, Tcpip = 0xFFFFF80619800000, Ndis = 0xFFFFF80619400000;
    private const ulong Wifi = 0xFFFFF8061A200000, Gpu = 0xFFFFF8061C000000, Guard = 0xFFFFF8061B100000, Dxg = 0xFFFFF8061B800000, Stor = 0xFFFFF80618E00000;

    public static readonly SyntheticDump.Driver[] Drivers =
    [
        new("ntoskrnl.exe", Nt, 0x1046000), new("hal.dll", Hal, 0xA6000), new("storport.sys", Stor, 0xF4000), new("ndis.sys", Ndis, 0x18A000),
        new("tcpip.sys", Tcpip, 0x330000), new("rtwlane601.sys", Wifi, 0x5C0000, 0x6512A0B1), new("ctxguard.sys", Guard, 0x4E000, 0x6420F3C2),
        new("dxgkrnl.sys", Dxg, 0x47C000), new("nvlddmkm.sys", Gpu, 0x3A1F000, 0x67E1D4A0),
    ];

    /// <summary>Made-up driver files (company, version, date) for the drivers above.</summary>
    public static FakeDriverLookup Lookup() => new(
    [
        new DriverFile("rtwlane601.sys", @"C:\Windows\System32\drivers\rtwlane601.sys", "Realtek Semiconductor Corp.", "Realtek 8822CE Wireless LAN PCI-E NIC", "2024.10.139.3", new DateTime(2023, 9, 26), false, "Realtek Wi-Fi driver"),
        new DriverFile("nvlddmkm.sys", @"C:\Windows\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_0f1e2d3c4b5a6978\nvlddmkm.sys", "NVIDIA Corporation", "NVIDIA Windows Kernel Mode Driver, Version 566.36", "32.0.15.6636", new DateTime(2025, 3, 25), false, "NVIDIA graphics driver"),
        new DriverFile("ctxguard.sys", @"C:\Windows\System32\drivers\ctxguard.sys", "Contoso Security Ltd.", "Contoso Guard file-system filter", "4.2.0.118", new DateTime(2023, 3, 27), false, null),
        new DriverFile("ntoskrnl.exe", @"C:\Windows\System32\ntoskrnl.exe", "Microsoft Corporation", "NT Kernel & System", "10.0.26100.2605", new DateTime(2026, 10, 14), true, "Windows kernel"),
        new DriverFile("hal.dll", @"C:\Windows\System32\hal.dll", "Microsoft Corporation", "Hardware Abstraction Layer DLL", "10.0.26100.1", new DateTime(2026, 10, 14), true, null),
        new DriverFile("tcpip.sys", @"C:\Windows\System32\drivers\tcpip.sys", "Microsoft Corporation", "TCP/IP Driver", "10.0.26100.2605", new DateTime(2026, 10, 14), true, null),
        new DriverFile("ndis.sys", @"C:\Windows\System32\drivers\ndis.sys", "Microsoft Corporation", "Network Driver Interface Specification (NDIS)", "10.0.26100.2605", new DateTime(2026, 10, 14), true, null),
        new DriverFile("dxgkrnl.sys", @"C:\Windows\System32\drivers\dxgkrnl.sys", "Microsoft Corporation", "DirectX Graphics Kernel", "10.0.26100.2605", new DateTime(2026, 10, 14), true, null),
        new DriverFile("storport.sys", @"C:\Windows\System32\drivers\storport.sys", "Microsoft Corporation", "Microsoft Storage Port Driver", "10.0.26100.2605", new DateTime(2026, 10, 14), true, null),
    ]);

    private static ulong[] NoiseStack(params ulong[] interesting)
    {
        var s = new List<ulong> { Nt + 0x3F2A10, 0xFFFFB30A5C1E7000, Nt + 0x41C8B0, 0x0000000000000002 };
        s.AddRange(interesting);
        s.AddRange([Nt + 0x2A7110, 0xFFFFB30A5C1E7A40, Hal + 0x1A2C0, Nt + 0x40F7E5]);
        return s.ToArray();
    }

    public static byte[] WifiDump(DateTime t) => SyntheticDump.Build(0xD1, [0x0000000000000018, 0x2, 0x0, Wifi + 0x1A3F2C], t, Drivers, Nt + 0x3F7A20, NoiseStack(Wifi + 0x1A3F2C, Ndis + 0x2C1E0, Wifi + 0x9C104, Tcpip + 0x51A08));
    public static byte[] GuardDump(DateTime t) => SyntheticDump.Build(0x3B, [0xC0000005, Nt + 0x2B1450, 0xFFFFC5813A4F6920, 0], t, Drivers, Nt + 0x3F7A20, NoiseStack(Nt + 0x2B1450, Guard + 0x1C2E8, Guard + 0x8A10, Stor + 0x31F0));
    public static byte[] GpuDump(DateTime t) => SyntheticDump.Build(0x116, [0xFFFFB30A61E1C010, Gpu + 0x10F3B30, 0xFFFFFFFFC000009A, 0x4], t, Drivers, Nt + 0x3F7A20, NoiseStack(Dxg + 0x1B5A20, Gpu + 0x10F3B30));
    public static byte[] MemoryDump(DateTime t) => SyntheticDump.Build(0x1A, [0x41792, 0xFFFFE6FF4A3C1000, 0x80000000000, 0], t, Drivers, Nt + 0x3F7A20, NoiseStack(Nt + 0x28C9F0, Nt + 0x30A114));

    private static DumpRef Dump(string name, byte[] bytes, DateTime t) => new() { Path = @"C:\Windows\Minidump\" + name, Size = bytes.Length, FileTime = t.AddMinutes(1), Info = DumpParser.Parse(bytes) };

    public static Inputs Inputs()
    {
        var x = new Inputs { Elevated = true };
        var t1 = Base.AddHours(-20);
        var t2 = Base.AddDays(-3).AddHours(-2.5);
        var t3 = Base.AddDays(-9).AddHours(4);
        var t4 = Base.AddDays(-5).AddHours(-7);
        var t5 = Base.AddDays(-12).AddHours(-1);
        var t6 = Base.AddDays(-16).AddHours(3);
        var t7 = Base.AddDays(-23);
        string Mini(DateTime t, int n) => $"{t:MMddyy}-{8800 + n * 137}-01.dmp";

        x.Dumps.Add(Dump(Mini(t1, 1), WifiDump(t1), t1));
        x.Dumps.Add(Dump(Mini(t2, 2), WifiDump(t2), t2));
        x.Dumps.Add(Dump(Mini(t3, 3), WifiDump(t3), t3));
        x.Dumps.Add(Dump(Mini(t4, 4), GuardDump(t4), t4));
        x.Dumps.Add(Dump(Mini(t5, 5), GpuDump(t5), t5));
        x.Dumps.Add(Dump(Mini(t6, 6), MemoryDump(t6), t6));

        foreach (var (t, n, code, p) in new[] { (t1, 1, 0xD1u, Drivers[5].Base), (t2, 2, 0xD1u, Drivers[5].Base), (t4, 4, 0x3Bu, 0ul), (t5, 5, 0x116u, 0ul) })
            x.Bugchecks.Add(new BugcheckEvent(t.AddMinutes(2), code, [0x18, 0x2, 0, p], @"C:\Windows\Minidump\" + Mini(t, n), Guid.NewGuid().ToString()));
        // A blue screen with no dump left (only the event): hardware.
        x.Bugchecks.Add(new BugcheckEvent(t7.AddMinutes(2), 0x124, [0, 0xFFFFC00A1B2C3028, 0xBE000000, 0x800400], null, null));
        x.Power.Add(new PowerEvent(t7.AddMinutes(1), 0x124, [0, 0xFFFFC00A1B2C3028, 0xBE000000, 0x800400], false, false));
        x.Power.Add(new PowerEvent(t1.AddMinutes(1), 0xD1, [0x18, 0x2, 0, Drivers[5].Base + 0x1A3F2C], false, false));
        // Restarts without a blue screen.
        x.Power.Add(new PowerEvent(Base.AddDays(-7).AddHours(1.2), 0, [0, 0, 0, 0], true, false));
        x.Power.Add(new PowerEvent(Base.AddDays(-19).AddHours(-3), 0, [0, 0, 0, 0], false, false));
        x.Power.Add(new PowerEvent(Base.AddDays(-26), 0, [0, 0, 0, 0], false, false));

        // Graphics resets (live kernel events) from Windows Error Reporting.
        for (var i = 0; i < 4; i++)
        {
            var w = new WerReport
            {
                EventType = "LiveKernelEvent", Time = Base.AddDays(-1 - i * 2.3).AddHours(-i), Code = i % 2 == 0 ? 0x141u : 0x117u,
                Params = [null, null, null, null], Bucket = $"LKD_0x{(i % 2 == 0 ? "141" : "117")}_Tdr:6_IMAGE_nvlddmkm.sys_Ada_3D", ReportId = Guid.NewGuid().ToString(), Source = "WER event",
            };
            Sources.AddModules(w, w.Bucket);
            x.Wer.Add(w);
        }

        return x;
    }
}
