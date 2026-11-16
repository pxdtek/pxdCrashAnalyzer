using System.Buffers.Binary;
using System.Text;

namespace pxdCrashAnalyzer.Core;

/// <summary>A driver loaded at the time of the crash, from the dump's driver list.</summary>
public sealed record DumpDriver(string Name, ulong Base, uint Size, uint TimeStamp)
{
    public bool Contains(ulong address) => address >= Base && address < Base + Size;
    public DateTime? LinkTime => TimeStamp is 0 or 0xFFFFFFFF ? null : DateTime.UnixEpoch.AddSeconds(TimeStamp);
}

/// <summary>An address that pointed into a driver, and where in the dump it was found.</summary>
public sealed record AddressHit(DumpDriver Driver, ulong Address, string Where);

/// <summary>What a dump file says: the stop code and its parameters, and for minidumps the loaded drivers and stack.</summary>
public sealed class DumpInfo
{
    public string Format { get; set; } = "Unknown";
    public bool IsKernel { get; set; }
    public bool Is64Bit { get; set; }
    /// <summary>1 full, 2 kernel, 4 minidump (triage), 5 automatic/full (bitmap), 6 kernel (bitmap), 0 unknown.</summary>
    public int DumpType { get; set; }
    public uint Code { get; set; }
    public ulong[] Params { get; set; } = new ulong[4];
    public DateTime? Time { get; set; }
    public uint Build { get; set; }
    public int Processors { get; set; }
    public List<DumpDriver> Drivers { get; } = [];
    /// <summary>The instruction pointer of the crashing thread's saved context (often inside KeBugCheckEx).</summary>
    public ulong? ContextIp { get; set; }
    /// <summary>Values found on the crashing thread's stack, top first.</summary>
    public List<ulong> Stack { get; } = [];
    public string? Error { get; set; }
    /// <summary>Notes about what could and couldn't be read (shown in the details).</summary>
    public List<string> Notes { get; } = [];

    public DumpDriver? DriverAt(ulong address) => address < 0x10000 ? null : Drivers.FirstOrDefault(d => d.Contains(address));

    /// <summary>Stack values that point into a driver, in stack order (the same driver can appear more than once).</summary>
    public IEnumerable<AddressHit> StackHits()
    {
        for (var i = 0; i < Stack.Count; i++)
            if (DriverAt(Stack[i]) is { } d)
                yield return new AddressHit(d, Stack[i], $"stack slot {i}");
    }
}

/// <summary>
/// Reads Windows crash dumps without WinDbg or symbols. Kernel dumps ("PAGEDU64", "PAGEDUMP") start with a DUMP_HEADER
/// whose stop code, parameters and time are at fixed offsets. A minidump (dump type 4, "triage") also carries, after the
/// 0x2000-byte header, a TRIAGE_DUMP block with the loaded driver list (names in a string pool), the crashing thread's
/// context and a copy of its stack; those are read here. Full and kernel memory dumps (MEMORY.DMP) only have their
/// header read: finding the driver list there means walking kernel memory, which this doesn't do. User-mode dumps
/// ("MDMP") are recognised and reported as not being blue screens.
/// </summary>
public static class DumpParser
{
    public const int HeaderSize = 0x2000;
    private const long MaxRead = 64L * 1024 * 1024;

    public static DumpInfo ParseFile(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var len = fs.Length;
        var head = new byte[(int)Math.Min(len, HeaderSize + 0x100)];
        fs.ReadExactly(head);
        var info = ParseHeader(head, len);
        if (info.DumpType == 4 && len <= MaxRead)
        {
            var all = new byte[len];
            fs.Position = 0;
            fs.ReadExactly(all);
            return Parse(all);
        }

        if (info is { IsKernel: true, Is64Bit: true, DumpType: not 4 })
            info.Notes.Add("This is a full or kernel memory dump: only its header (stop code and parameters) is read, not its driver list.");
        return info;
    }

    /// <summary>Parses a whole dump held in memory (minidumps are small).</summary>
    public static DumpInfo Parse(byte[] data)
    {
        var info = ParseHeader(data, data.Length);
        if (info.Error is null && info.Is64Bit && info.DumpType == 4)
            ReadTriage(data, info);
        return info;
    }

    private static uint U32(byte[] d, long o) => o >= 0 && o + 4 <= d.Length ? BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan((int)o)) : 0;
    private static ulong U64(byte[] d, long o) => o >= 0 && o + 8 <= d.Length ? BinaryPrimitives.ReadUInt64LittleEndian(d.AsSpan((int)o)) : 0;

    public static DumpInfo ParseHeader(byte[] d, long fileLength)
    {
        var info = new DumpInfo();
        if (d.Length < 8)
        {
            info.Error = "The file is too short to be a dump.";
            return info;
        }

        var sig = Encoding.ASCII.GetString(d, 0, 4);
        var valid = Encoding.ASCII.GetString(d, 4, 4);
        if (sig == "MDMP")
        {
            info.Format = "User-mode dump";
            info.Error = "This is a dump of a program (user mode), not of Windows itself, so it isn't a blue screen.";
            return info;
        }

        if (sig != "PAGE" || (valid != "DU64" && valid != "DUMP"))
        {
            info.Error = "Not a Windows crash dump (unknown signature).";
            return info;
        }

        info.IsKernel = true;
        if (valid == "DU64")
        {
            if (d.Length < 0x1000)
            {
                info.Error = "The dump header is cut short.";
                return info;
            }

            info.Is64Bit = true;
            info.Build = U32(d, 0x0C);
            info.Processors = (int)U32(d, 0x34);
            info.Code = U32(d, 0x38);
            for (var i = 0; i < 4; i++) info.Params[i] = U64(d, 0x40 + 8 * i);
            info.DumpType = (int)U32(d, 0xF98);
            var ft = (long)U64(d, 0xFA8);
            if (ft > 0 && ft < DateTime.MaxValue.ToFileTimeUtc()) info.Time = DateTime.FromFileTimeUtc(ft).ToLocalTime();
        }
        else
        {
            // 32-bit Windows: DUMP_HEADER32, stop code at 0x20... read the code and parameters only.
            info.Build = U32(d, 0x0C);
            info.Processors = (int)U32(d, 0x24);
            info.Code = U32(d, 0x28);
            for (var i = 0; i < 4; i++) info.Params[i] = U32(d, 0x2C + 4 * i);
            info.Notes.Add("32-bit dump: only the stop code and parameters are read.");
        }

        info.Format = info.DumpType switch
        {
            4 => "Minidump",
            1 or 5 => "Complete memory dump",
            2 or 6 => "Kernel memory dump",
            _ => "Kernel dump",
        };
        return info;
    }

    private static bool IsKernelAddress(ulong a) => a >= 0xFFFF800000000000UL;

    private static string? DumpString(byte[] d, long offset)
    {
        var n = U32(d, offset);
        if (offset <= 0 || n == 0 || n > 260 || offset + 4 + n * 2 > d.Length) return null;
        var s = Encoding.Unicode.GetString(d, (int)offset + 4, (int)n * 2).TrimEnd('\0');
        if (s.Length == 0 || s.Any(c => c < 0x20 || c > 0x7E)) return null;
        return s;
    }

    /// <summary>The TRIAGE_DUMP64 block at 0x2000: driver list, context, stack.</summary>
    private static void ReadTriage(byte[] d, DumpInfo info)
    {
        const int t = HeaderSize;
        if (d.Length < t + 0x60)
        {
            info.Notes.Add("The minidump has no triage block, so its driver list can't be read.");
            return;
        }

        var size = U32(d, t + 0x04);
        var contextOffset = U32(d, t + 0x0C);
        var stackOffset = U32(d, t + 0x28);
        var stackSize = U32(d, t + 0x2C);
        var driverOffset = U32(d, t + 0x30);
        var driverCount = U32(d, t + 0x34);
        if (size != 0 && size != d.Length)
            info.Notes.Add($"The minidump says it is {size:N0} bytes but the file is {d.Length:N0}.");

        // Driver list: DUMP_DRIVER_ENTRY64 = name offset, then KLDR_DATA_TABLE_ENTRY64 (DllBase at +0x38, SizeOfImage at
        // +0x48, TimeDateStamp at +0x88). The entry size isn't written in the dump, so the first size whose every entry
        // makes sense is used; nothing is guessed when none fits.
        if (driverCount is > 0 and < 4096 && driverOffset > 0)
        {
            List<DumpDriver>? best = null;
            foreach (var stride in new[] { 0x90, 0x98, 0xA0, 0x88 })
            {
                var list = new List<DumpDriver>();
                for (var i = 0; i < driverCount; i++)
                {
                    long e = driverOffset + (long)i * stride;
                    if (e + 0x50 > d.Length) break;
                    var name = DumpString(d, U32(d, e));
                    var dllBase = U64(d, e + 0x38);
                    var image = U32(d, e + 0x48);
                    if (name is null || !IsKernelAddress(dllBase) || image == 0 || image > 0x20000000) break;
                    list.Add(new DumpDriver(Path.GetFileName(name), dllBase, image, stride >= 0x90 ? U32(d, e + 0x88) : 0));
                }

                if (list.Count == driverCount)
                {
                    best = list;
                    break;
                }

                if (best is null || list.Count > best.Count) best = list;
            }

            if (best is { Count: > 0 })
            {
                info.Drivers.AddRange(best);
                if (best.Count < driverCount)
                    info.Notes.Add($"Only {best.Count} of the {driverCount} drivers in the minidump's list could be read.");
            }
            else
            {
                info.Notes.Add("The minidump's driver list couldn't be read (a layout this tool doesn't know).");
            }
        }
        else
        {
            info.Notes.Add("The minidump has no driver list.");
        }

        // Saved context of the crashing thread (x64 CONTEXT: Rip at +0xF8).
        if (contextOffset > 0 && contextOffset + 0x100 <= d.Length)
        {
            var rip = U64(d, contextOffset + 0xF8);
            if (IsKernelAddress(rip)) info.ContextIp = rip;
        }

        // A copy of the crashing thread's stack.
        if (stackOffset > 0 && stackSize > 0 && stackOffset + (long)stackSize <= d.Length)
        {
            for (long o = stackOffset; o + 8 <= stackOffset + stackSize && info.Stack.Count < 8192; o += 8)
                info.Stack.Add(U64(d, o));
        }
        else
        {
            info.Notes.Add("The minidump has no copy of the crashing thread's stack.");
        }
    }
}

/// <summary>Builds small made-up minidumps in the layout <see cref="DumpParser"/> reads (self-test and samples).</summary>
public static class SyntheticDump
{
    public sealed record Driver(string Name, ulong Base, uint Size, uint TimeStamp = 0x65000000);

    public static byte[] Build(uint code, ulong[] parameters, DateTime time, IReadOnlyList<Driver> drivers, ulong contextIp, IReadOnlyList<ulong> stack, int build = 26100)
    {
        const int t = DumpParser.HeaderSize;
        const int stride = 0x90;
        var driverOffset = t + 0x100;
        var stringOffset = driverOffset + drivers.Count * stride;
        var strings = new MemoryStream();
        var nameOffsets = new List<int>();
        foreach (var dr in drivers)
        {
            nameOffsets.Add(stringOffset + (int)strings.Length);
            var bytes = Encoding.Unicode.GetBytes(dr.Name + "\0");
            strings.Write(BitConverter.GetBytes((uint)dr.Name.Length));
            strings.Write(bytes);
            while (strings.Length % 8 != 0) strings.WriteByte(0);
        }

        var contextOffset = stringOffset + (int)strings.Length;
        var stackOffset = contextOffset + 0x4D0;
        var total = stackOffset + stack.Count * 8 + 0x40;
        var d = new byte[total];
        void W32(int o, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(o), v);
        void W64(int o, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(o), v);
        Encoding.ASCII.GetBytes("PAGEDU64").CopyTo(d, 0);
        W32(0x08, 0xF);
        W32(0x0C, (uint)build);
        W32(0x30, 0x8664);
        W32(0x34, 8);
        W32(0x38, code);
        for (var i = 0; i < 4; i++) W64(0x40 + 8 * i, i < parameters.Length ? parameters[i] : 0);
        W32(0xF98, 4);
        W64(0xFA8, (ulong)time.ToUniversalTime().ToFileTimeUtc());
        W32(t + 0x04, (uint)total);
        W32(t + 0x0C, (uint)contextOffset);
        W32(t + 0x28, (uint)stackOffset);
        W32(t + 0x2C, (uint)(stack.Count * 8));
        W32(t + 0x30, (uint)driverOffset);
        W32(t + 0x34, (uint)drivers.Count);
        W32(t + 0x38, (uint)stringOffset);
        W32(t + 0x3C, (uint)strings.Length);
        W64(t + 0x48, 0xFFFFF00012345000UL);
        for (var i = 0; i < drivers.Count; i++)
        {
            var e = driverOffset + i * stride;
            W32(e, (uint)nameOffsets[i]);
            W64(e + 0x38, drivers[i].Base);
            W64(e + 0x40, drivers[i].Base + 0x1000);
            W32(e + 0x48, drivers[i].Size);
            W32(e + 0x88, drivers[i].TimeStamp);
        }

        strings.ToArray().CopyTo(d, stringOffset);
        W64(contextOffset + 0xF8, contextIp);
        for (var i = 0; i < stack.Count; i++) W64(stackOffset + i * 8, stack[i]);
        return d;
    }
}
