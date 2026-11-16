namespace pxdCrashAnalyzer.Core;

/// <summary>What sort of problem a stop code usually points at (it decides the advice).</summary>
public enum StopKind { Driver, Memory, Disk, Graphics, Hardware, Power, System, Boot, Live }

/// <summary>
/// A stop code: its name, what it means in plain English, the usual fix, and which parameter (1-4), if any, holds an
/// address inside the code that crashed (that address finds the driver in a minidump).
/// </summary>
public sealed record StopCode(uint Code, string Name, StopKind Kind, string Meaning, int AddressParam = 0, string[]? ParamNames = null)
{
    public string Hex => StopCodes.Hex(Code);
    public bool IsLive => Kind == StopKind.Live || StopCodes.LiveCodes.Contains(Code);
}

/// <summary>
/// The common stop codes (names from the pxd Event Viewer table, extended). Unknown codes still show their hex number.
/// </summary>
public static class StopCodes
{
    public static string Hex(uint code) => "0x" + code.ToString("X8");

    private static readonly string[] IrqlParams = ["Memory address referenced", "IRQL at the time", "0 = read, 1 = write, 8 = execute", "Address of the code that did it"];
    private static readonly string[] ExceptionParams = ["Exception code", "Address where it happened", "Exception record / parameter", "Context record / parameter"];
    private static readonly string[] TdrParams = ["TDR recovery context", "Address inside the responsible driver", "Error code", "Reason"];

    private static readonly StopCode[] All =
    [
        new(0x01, "APC_INDEX_MISMATCH", StopKind.Driver, "A driver left the kernel's APC state unbalanced. This is a driver bug, often in antivirus or VPN software."),
        new(0x0A, "IRQL_NOT_LESS_OR_EQUAL", StopKind.Driver, "Kernel code touched memory it wasn't allowed to at a high priority level. Usually a faulty driver, sometimes bad RAM.", 4, IrqlParams),
        new(0x12, "TRAP_CAUSE_UNKNOWN", StopKind.Hardware, "The processor raised a trap Windows couldn't explain. Often unstable hardware or overclocking."),
        new(0x18, "REFERENCE_BY_POINTER", StopKind.Driver, "An object's reference count went wrong. A driver released something it didn't own."),
        new(0x19, "BAD_POOL_HEADER", StopKind.Memory, "Kernel memory (the pool) was found damaged. A driver wrote past its buffer, or the RAM is faulty."),
        new(0x1A, "MEMORY_MANAGEMENT", StopKind.Memory, "Windows' memory manager found its own records damaged. Very often faulty RAM or an unstable memory overclock (XMP/EXPO), sometimes a driver.", 0, ["Subtype", "Detail", "Detail", "Detail"]),
        new(0x1E, "KMODE_EXCEPTION_NOT_HANDLED", StopKind.Driver, "Kernel code raised an exception that nothing caught. The address points at the driver that did it.", 2, ExceptionParams),
        new(0x20, "KERNEL_APC_PENDING_DURING_EXIT", StopKind.Driver, "A thread ended with kernel work still queued. A driver bug."),
        new(0x24, "NTFS_FILE_SYSTEM", StopKind.Disk, "The NTFS file system hit a problem. Disk errors, a failing drive, or a file-system filter (antivirus, backup, encryption)."),
        new(0x27, "RDR_FILE_SYSTEM", StopKind.Driver, "The network file redirector (SMB) failed. Network drivers or network-drive software."),
        new(0x2E, "DATA_BUS_ERROR", StopKind.Hardware, "A parity error in memory or on the bus. Faulty RAM or another hardware fault."),
        new(0x35, "NO_MORE_IRP_STACK_LOCATIONS", StopKind.Driver, "A request passed through more drivers than it had room for. A filter driver (antivirus, disk tools) misbehaved."),
        new(0x3B, "SYSTEM_SERVICE_EXCEPTION", StopKind.Driver, "An exception happened while Windows ran a system call. Often a graphics, antivirus or outdated driver.", 2, ["Exception code", "Address of the instruction", "Context record", "Not used"]),
        new(0x3D, "INTERRUPT_EXCEPTION_NOT_HANDLED", StopKind.Driver, "An exception happened while handling a hardware interrupt. A driver or hardware fault."),
        new(0x3F, "NO_MORE_SYSTEM_PTES", StopKind.Driver, "Windows ran out of system page-table entries. A driver is leaking them."),
        new(0x44, "MULTIPLE_IRP_COMPLETE_REQUESTS", StopKind.Driver, "A driver finished the same I/O request twice. A driver bug."),
        new(0x4A, "IRQL_GT_ZERO_AT_SYSTEM_SERVICE", StopKind.Driver, "A thread returned to a program at a raised priority level. A driver bug."),
        new(0x4E, "PFN_LIST_CORRUPT", StopKind.Memory, "Windows' list of memory pages is damaged. Faulty RAM, or a driver that passed a bad memory list."),
        new(0x50, "PAGE_FAULT_IN_NONPAGED_AREA", StopKind.Driver, "Invalid memory was referenced. A faulty driver, antivirus, or bad RAM.", 3, ["Memory address referenced", "0 = read, 1 = write, 2 = execute", "Address of the instruction", "Type of fault"]),
        new(0x51, "REGISTRY_ERROR", StopKind.Disk, "The registry couldn't be read or written. Disk errors or a damaged registry hive."),
        new(0x5C, "HAL_INITIALIZATION_FAILED", StopKind.Boot, "The hardware layer couldn't start. BIOS settings or firmware."),
        new(0x6B, "PROCESS1_INITIALIZATION_FAILED", StopKind.Boot, "Windows couldn't start its first process. Damaged system files or a failing drive."),
        new(0x74, "BAD_SYSTEM_CONFIG_INFO", StopKind.Boot, "The SYSTEM registry hive is damaged. Startup Repair or System Restore usually fixes it."),
        new(0x77, "KERNEL_STACK_INPAGE_ERROR", StopKind.Disk, "Kernel data couldn't be read back from the page file. A failing drive, cable or storage controller."),
        new(0x7A, "KERNEL_DATA_INPAGE_ERROR", StopKind.Disk, "Kernel data couldn't be read back from the drive. A failing drive, a loose cable or storage drivers, sometimes RAM.", 0, ["Lock type / status", "Error status", "Page table entry", "Address"]),
        new(0x7B, "INACCESSIBLE_BOOT_DEVICE", StopKind.Boot, "Windows lost access to the boot drive while starting. Storage mode changed in the BIOS (AHCI/RAID), a storage driver, or a failing drive."),
        new(0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", StopKind.Driver, "A system thread raised an exception nothing caught. The address points at the driver that did it.", 2, ExceptionParams),
        new(0x7F, "UNEXPECTED_KERNEL_MODE_TRAP", StopKind.Hardware, "The processor hit a trap the kernel can't recover from. Often hardware, overclocking, or a driver overflowing its stack."),
        new(0x80, "NMI_HARDWARE_FAILURE", StopKind.Hardware, "The hardware raised a non-maskable interrupt: a hardware fault (RAM, motherboard)."),
        new(0x8E, "KERNEL_MODE_EXCEPTION_NOT_HANDLED", StopKind.Driver, "Kernel code raised an exception nothing caught.", 2, ExceptionParams),
        new(0x9C, "MACHINE_CHECK_EXCEPTION", StopKind.Hardware, "The processor reported a fatal hardware error (older form of 0x124)."),
        new(0x9E, "USER_MODE_HEALTH_MONITOR", StopKind.System, "A critical service stopped responding and Windows restarted the PC (usually on servers)."),
        new(0x9F, "DRIVER_POWER_STATE_FAILURE", StopKind.Power, "A driver didn't finish going to sleep or waking up in time. Usually a network, USB, graphics or storage driver.", 0, ["Subtype (3 = a request took too long)", "Device object", "Timeout / detail", "Blocked request"]),
        new(0xA0, "INTERNAL_POWER_ERROR", StopKind.Power, "The power manager hit a fatal error. Often the hibernation file, a driver, or the BIOS."),
        new(0xA5, "ACPI_BIOS_ERROR", StopKind.Boot, "The BIOS's power tables (ACPI) are broken. Update the BIOS."),
        new(0xBE, "ATTEMPTED_WRITE_TO_READONLY_MEMORY", StopKind.Driver, "A driver tried to write to read-only memory. A driver bug."),
        new(0xC1, "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION", StopKind.Driver, "Driver Verifier caught a driver writing outside its memory."),
        new(0xC2, "BAD_POOL_CALLER", StopKind.Driver, "A driver made a bad memory request (freed memory twice, wrong size). A driver bug."),
        new(0xC4, "DRIVER_VERIFIER_DETECTED_VIOLATION", StopKind.Driver, "Driver Verifier caught a driver breaking the rules. Turn Verifier off when done (verifier /reset)."),
        new(0xC5, "DRIVER_CORRUPTED_EXPOOL", StopKind.Driver, "A driver damaged kernel memory at a high priority level.", 4, IrqlParams),
        new(0xC7, "TIMER_OR_DPC_INVALID", StopKind.Driver, "A kernel timer or deferred call was left in memory that was freed. A driver bug."),
        new(0xCA, "PNP_DETECTED_FATAL_ERROR", StopKind.Driver, "Plug and Play found a fatal problem with a device driver."),
        new(0xCE, "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS", StopKind.Driver, "A driver unloaded with work still pending. A driver bug."),
        new(0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL", StopKind.Driver, "A driver touched memory it wasn't allowed to at a high priority level. Almost always the driver named; often network, Wi-Fi or USB drivers.", 4, IrqlParams),
        new(0xD5, "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", StopKind.Driver, "A driver used memory after freeing it (caught by Driver Verifier).", 3),
        new(0xD6, "DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION", StopKind.Driver, "A driver read past the end of its memory (caught by Driver Verifier).", 3),
        new(0xDA, "SYSTEM_PTE_MISUSE", StopKind.Driver, "A driver misused system page-table entries."),
        new(0xE2, "MANUALLY_INITIATED_CRASH", StopKind.System, "Someone crashed the PC on purpose (keyboard crash or a debugger). Not a fault."),
        new(0xEA, "THREAD_STUCK_IN_DEVICE_DRIVER", StopKind.Graphics, "A thread was stuck in a device driver, usually the graphics driver waiting for the GPU."),
        new(0xED, "UNMOUNTABLE_BOOT_VOLUME", StopKind.Boot, "The boot drive couldn't be mounted. File-system damage (chkdsk), a cable, or a failing drive."),
        new(0xEF, "CRITICAL_PROCESS_DIED", StopKind.System, "A process Windows can't run without stopped. Damaged system files (sfc /scannow), a failing drive, malware or security software.", 0, ["Process object", "Detail", "Detail", "Detail"]),
        new(0xF4, "CRITICAL_OBJECT_TERMINATION", StopKind.Disk, "A critical process or thread ended unexpectedly. Often the system drive stopped answering."),
        new(0xF7, "DRIVER_OVERRAN_STACK_BUFFER", StopKind.Driver, "A driver overran a buffer on its stack. A driver bug."),
        new(0xFC, "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", StopKind.Driver, "Something tried to run code from memory that isn't code. A driver bug or memory damage."),
        new(0xFE, "BUGCODE_USB_DRIVER", StopKind.Driver, "The USB driver stack hit a fatal error. A USB device, hub or its driver."),
        new(0x101, "CLOCK_WATCHDOG_TIMEOUT", StopKind.Hardware, "A processor core stopped responding. Usually the CPU, an overclock or undervolt, or the BIOS; rarely a driver."),
        new(0x109, "CRITICAL_STRUCTURE_CORRUPTION", StopKind.Memory, "Kernel code or data was changed. A driver patching the kernel (cheat/anti-cheat, old security tools) or faulty RAM."),
        new(0x10D, "WDF_VIOLATION", StopKind.Driver, "A driver built on the driver framework (WDF) broke its rules. The driver named."),
        new(0x10E, "VIDEO_MEMORY_MANAGEMENT_INTERNAL", StopKind.Graphics, "The graphics memory manager hit a fatal error. The graphics driver, or the graphics card."),
        new(0x113, "VIDEO_DXGKRNL_FATAL_ERROR", StopKind.Graphics, "The DirectX graphics kernel hit a fatal error. The graphics driver."),
        new(0x116, "VIDEO_TDR_FAILURE", StopKind.Graphics, "The graphics card stopped responding and couldn't be reset. The graphics driver, an overclock, overheating or the card's power.", 2, TdrParams),
        new(0x117, "VIDEO_TDR_TIMEOUT_DETECTED", StopKind.Live, "The graphics card stopped responding and Windows reset it (the screen goes black for a moment). The graphics driver or the card.", 2, TdrParams),
        new(0x119, "VIDEO_SCHEDULER_INTERNAL_ERROR", StopKind.Graphics, "The graphics scheduler found a fatal error. The graphics driver or card."),
        new(0x124, "WHEA_UNCORRECTABLE_ERROR", StopKind.Hardware, "The hardware reported an error it couldn't correct: CPU, RAM, motherboard or PCIe device. Undo overclocks and XMP/EXPO, update the BIOS, check temperatures and power.", 0, ["Error source (0 = machine check)", "WHEA record", "Detail", "Detail"]),
        new(0x127, "PAGE_NOT_ZERO", StopKind.Memory, "A memory page that should be empty wasn't. Faulty RAM."),
        new(0x12B, "FAULTY_HARDWARE_CORRUPTED_PAGE", StopKind.Memory, "Windows found memory corrupted by hardware. Faulty RAM."),
        new(0x133, "DPC_WATCHDOG_VIOLATION", StopKind.Driver, "A driver kept the processor busy at a high priority for too long. Often storage (SSD firmware, RST), network or graphics drivers.", 0, ["0 = one call too long, 1 = all calls too long", "Time count", "Time limit", "Detail"]),
        new(0x139, "KERNEL_SECURITY_CHECK_FAILURE", StopKind.Driver, "The kernel found a damaged data structure (a security check failed). Usually a driver, sometimes RAM.", 0, ["Type of corruption", "Trap frame", "Exception record", "Not used"]),
        new(0x13A, "KERNEL_MODE_HEAP_CORRUPTION", StopKind.Driver, "The kernel heap was damaged. A driver bug, sometimes RAM."),
        new(0x141, "VIDEO_ENGINE_TIMEOUT_DETECTED", StopKind.Live, "One of the graphics card's engines stopped responding and Windows reset it. The graphics driver or the card.", 2, TdrParams),
        new(0x144, "BUGCODE_USB3_DRIVER", StopKind.Live, "The USB 3 driver stack found a problem with a device or controller (often recorded without a blue screen)."),
        new(0x14F, "PDC_WATCHDOG_TIMEOUT", StopKind.Power, "A component didn't respond in time during sleep (Modern Standby). Drivers or firmware."),
        new(0x154, "UNEXPECTED_STORE_EXCEPTION", StopKind.Disk, "The memory compression store hit an error. Often the system drive (SSD firmware, failing drive) or antivirus."),
        new(0x156, "WINSOCK_DETECTED_HUNG_CLOSESOCKET_LIVEDUMP", StopKind.Live, "A network socket hung while closing. A network or firewall driver."),
        new(0x15F, "CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP", StopKind.Live, "Modern Standby took too long. A driver or firmware kept the PC awake."),
        new(0x161, "LIVE_SYSTEM_DUMP", StopKind.Live, "Windows saved a snapshot of the kernel without crashing (asked for by a tool or a driver)."),
        new(0x18B, "SECURE_KERNEL_ERROR", StopKind.System, "The secure kernel (virtualization-based security) hit an error. Drivers that aren't compatible with Memory Integrity, or the BIOS."),
        new(0x190, "WIN32K_CRITICAL_FAILURE_LIVEDUMP", StopKind.Live, "The Windows graphics subsystem (win32k) hit an error and recovered."),
        new(0x193, "VIDEO_DXGKRNL_LIVEDUMP", StopKind.Live, "The DirectX graphics kernel saved a snapshot after a graphics problem (often goes with a 0x117 or 0x141)."),
        new(0x19C, "WIN32K_POWER_WATCHDOG_TIMEOUT", StopKind.Power, "The display didn't turn on or off in time. The graphics driver or a monitor/dock."),
        new(0x1A1, "WIN32K_CALLOUT_WATCHDOG_LIVEDUMP", StopKind.Live, "The Windows graphics subsystem waited too long on a call and saved a snapshot."),
        new(0x1B8, "VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP", StopKind.Live, "The graphics driver reported a black screen and saved a snapshot."),
        new(0x1C8, "MANUALLY_INITIATED_POWER_BUTTON_HOLD", StopKind.System, "The power button was held down, so Windows saved a dump and restarted. Not a fault in itself: the PC had probably frozen."),
    ];

    private static readonly Dictionary<uint, StopCode> ByCode = All.ToDictionary(s => s.Code);

    /// <summary>Codes Windows records as live kernel events (it saved a dump and carried on, no blue screen).</summary>
    public static readonly HashSet<uint> LiveCodes = [0x117, 0x141, 0x142, 0x144, 0x156, 0x15C, 0x15D, 0x15E, 0x15F, 0x161, 0x188, 0x190, 0x193, 0x195, 0x198, 0x1A1, 0x1A3, 0x1A8, 0x1B0, 0x1B8, 0x1C4, 0x1C5, 0x1CC];

    public static int Count => All.Length;
    public static IReadOnlyList<StopCode> List => All;

    public static StopCode? Find(uint? code) => code is { } c && ByCode.TryGetValue(c, out var s) ? s : null;

    /// <summary>"0x000000D1 DRIVER_IRQL_NOT_LESS_OR_EQUAL", or just the hex for codes not in the table.</summary>
    public static string Describe(uint? code) => code is not { } c ? "unknown stop code" : Find(c) is { } s ? $"{s.Name} ({Hex(c)})" : Hex(c);

    public static string NameOf(uint? code) => code is not { } c ? "Unknown stop code" : Find(c)?.Name ?? "Stop code " + Hex(c);

    public static bool IsLive(uint code) => LiveCodes.Contains(code);

    /// <summary>Parses "0x000000d1", "d1", "D1", "209" (decimal only with leading 0d / when no hex letters and asked).</summary>
    public static uint? Parse(string? s, bool hexDefault = true)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        s = s.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        if (hexDefault)
            return ulong.TryParse(s, System.Globalization.NumberStyles.HexNumber, null, out var h) ? (uint)h : null;
        return uint.TryParse(s, out var d) ? d : null;
    }
}
