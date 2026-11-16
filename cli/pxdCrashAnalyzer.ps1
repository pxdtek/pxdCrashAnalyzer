#Requires -Version 5.1
<#
.SYNOPSIS
    pxd Crash Analyzer (CLI) - every blue screen on this PC, the driver behind it, and what to do about it.

.DESCRIPTION
    The console edition of pxd Crash Analyzer. Nothing is installed or changed: it only reads. Run it from the web:

        irm pxdtek.com/ca | iex

    (pxdtek.com serves the latest copy of
        https://raw.githubusercontent.com/pxdtek/pxdCrashAnalyzer/main/cli/pxdCrashAnalyzer.ps1)

    It lists every blue screen with its date, stop code (name, number and what it means) and parameters, finds the
    driver that caused it, and gives a verdict per driver ("update or remove X from Y"), with repeat offenders
    grouped. It reads:
      - minidumps in C:\Windows\Minidump and C:\Windows\MEMORY.DMP (administrators only): the stop code, the driver
        list and the crashing thread's stack, matched against the drivers' address ranges. No WinDbg, no symbols.
      - the System log: BugCheck event 1001 and Kernel-Power 41 (restarts without a clean shutdown)
      - Windows Error Reporting: blue-screen and live kernel event reports (graphics resets and the like)
    Without administrator rights it reads what it can (event logs, WER folder names) and says what needs admin
    (A restarts it elevated). Driver files are looked up on this PC for their maker, version and date.

    With parameters through the web:
        & ([scriptblock]::Create((irm pxdtek.com/ca))) -Report C:\Temp\crashes.txt

.PARAMETER Report
    Non-interactive: write the analysis as plain text to this file and return.
.PARAMETER List
    Non-interactive: print the analysis and return.
.PARAMETER Dump
    Also read these dump files (for testing, or dumps copied from another PC).
.PARAMETER DumpsOnly
    Read only the -Dump files: not this PC's dumps, event logs or WER reports.
#>
[CmdletBinding()]
param(
    [string]$Report = '',
    [switch]$List,
    [string[]]$Dump = @(),
    [switch]$DumpsOnly
)

$script:PcaVersion = '1.0.0'
$script:PcaUrl = 'pxdtek.com/ca'
# In-memory mode (set by the pxd Toolkit console while it runs this script). This edition saves nothing anyway; only
# S (save report) writes a file, because you asked for it. The mode is carried over to an elevated window (A).
$script:PcaInMemory = $env:PXD_INMEMORY -eq '1'
$script:PcaEof = $false
$script:PcaSink = $null
$script:PcaKernelMin = [decimal][Convert]::ToUInt64('FFFF800000000000', 16)
$script:PcaDot = [string][char]0x2022       # built at run time so the file stays ASCII (safe for irm | iex)

# ======================================================================================
#  Stop codes: name, kind, the parameter (1-4) holding the crash address, meaning (same table as the app)
# ======================================================================================

$script:PcaStops = @{
    0x01 = @('APC_INDEX_MISMATCH', 'Driver', 0, 'A driver left the kernel''s APC state unbalanced. This is a driver bug, often in antivirus or VPN software.')
    0x0A = @('IRQL_NOT_LESS_OR_EQUAL', 'Driver', 4, 'Kernel code touched memory it wasn''t allowed to at a high priority level. Usually a faulty driver, sometimes bad RAM.')
    0x12 = @('TRAP_CAUSE_UNKNOWN', 'Hardware', 0, 'The processor raised a trap Windows couldn''t explain. Often unstable hardware or overclocking.')
    0x18 = @('REFERENCE_BY_POINTER', 'Driver', 0, 'An object''s reference count went wrong. A driver released something it didn''t own.')
    0x19 = @('BAD_POOL_HEADER', 'Memory', 0, 'Kernel memory (the pool) was found damaged. A driver wrote past its buffer, or the RAM is faulty.')
    0x1A = @('MEMORY_MANAGEMENT', 'Memory', 0, 'Windows'' memory manager found its own records damaged. Very often faulty RAM or an unstable memory overclock (XMP/EXPO), sometimes a driver.')
    0x1E = @('KMODE_EXCEPTION_NOT_HANDLED', 'Driver', 2, 'Kernel code raised an exception that nothing caught. The address points at the driver that did it.')
    0x20 = @('KERNEL_APC_PENDING_DURING_EXIT', 'Driver', 0, 'A thread ended with kernel work still queued. A driver bug.')
    0x24 = @('NTFS_FILE_SYSTEM', 'Disk', 0, 'The NTFS file system hit a problem. Disk errors, a failing drive, or a file-system filter (antivirus, backup, encryption).')
    0x27 = @('RDR_FILE_SYSTEM', 'Driver', 0, 'The network file redirector (SMB) failed. Network drivers or network-drive software.')
    0x2E = @('DATA_BUS_ERROR', 'Hardware', 0, 'A parity error in memory or on the bus. Faulty RAM or another hardware fault.')
    0x35 = @('NO_MORE_IRP_STACK_LOCATIONS', 'Driver', 0, 'A request passed through more drivers than it had room for. A filter driver (antivirus, disk tools) misbehaved.')
    0x3B = @('SYSTEM_SERVICE_EXCEPTION', 'Driver', 2, 'An exception happened while Windows ran a system call. Often a graphics, antivirus or outdated driver.')
    0x3D = @('INTERRUPT_EXCEPTION_NOT_HANDLED', 'Driver', 0, 'An exception happened while handling a hardware interrupt. A driver or hardware fault.')
    0x3F = @('NO_MORE_SYSTEM_PTES', 'Driver', 0, 'Windows ran out of system page-table entries. A driver is leaking them.')
    0x44 = @('MULTIPLE_IRP_COMPLETE_REQUESTS', 'Driver', 0, 'A driver finished the same I/O request twice. A driver bug.')
    0x4A = @('IRQL_GT_ZERO_AT_SYSTEM_SERVICE', 'Driver', 0, 'A thread returned to a program at a raised priority level. A driver bug.')
    0x4E = @('PFN_LIST_CORRUPT', 'Memory', 0, 'Windows'' list of memory pages is damaged. Faulty RAM, or a driver that passed a bad memory list.')
    0x50 = @('PAGE_FAULT_IN_NONPAGED_AREA', 'Driver', 3, 'Invalid memory was referenced. A faulty driver, antivirus, or bad RAM.')
    0x51 = @('REGISTRY_ERROR', 'Disk', 0, 'The registry couldn''t be read or written. Disk errors or a damaged registry hive.')
    0x5C = @('HAL_INITIALIZATION_FAILED', 'Boot', 0, 'The hardware layer couldn''t start. BIOS settings or firmware.')
    0x6B = @('PROCESS1_INITIALIZATION_FAILED', 'Boot', 0, 'Windows couldn''t start its first process. Damaged system files or a failing drive.')
    0x74 = @('BAD_SYSTEM_CONFIG_INFO', 'Boot', 0, 'The SYSTEM registry hive is damaged. Startup Repair or System Restore usually fixes it.')
    0x77 = @('KERNEL_STACK_INPAGE_ERROR', 'Disk', 0, 'Kernel data couldn''t be read back from the page file. A failing drive, cable or storage controller.')
    0x7A = @('KERNEL_DATA_INPAGE_ERROR', 'Disk', 0, 'Kernel data couldn''t be read back from the drive. A failing drive, a loose cable or storage drivers, sometimes RAM.')
    0x7B = @('INACCESSIBLE_BOOT_DEVICE', 'Boot', 0, 'Windows lost access to the boot drive while starting. Storage mode changed in the BIOS (AHCI/RAID), a storage driver, or a failing drive.')
    0x7E = @('SYSTEM_THREAD_EXCEPTION_NOT_HANDLED', 'Driver', 2, 'A system thread raised an exception nothing caught. The address points at the driver that did it.')
    0x7F = @('UNEXPECTED_KERNEL_MODE_TRAP', 'Hardware', 0, 'The processor hit a trap the kernel can''t recover from. Often hardware, overclocking, or a driver overflowing its stack.')
    0x80 = @('NMI_HARDWARE_FAILURE', 'Hardware', 0, 'The hardware raised a non-maskable interrupt: a hardware fault (RAM, motherboard).')
    0x8E = @('KERNEL_MODE_EXCEPTION_NOT_HANDLED', 'Driver', 2, 'Kernel code raised an exception nothing caught.')
    0x9C = @('MACHINE_CHECK_EXCEPTION', 'Hardware', 0, 'The processor reported a fatal hardware error (older form of 0x124).')
    0x9E = @('USER_MODE_HEALTH_MONITOR', 'System', 0, 'A critical service stopped responding and Windows restarted the PC (usually on servers).')
    0x9F = @('DRIVER_POWER_STATE_FAILURE', 'Power', 0, 'A driver didn''t finish going to sleep or waking up in time. Usually a network, USB, graphics or storage driver.')
    0xA0 = @('INTERNAL_POWER_ERROR', 'Power', 0, 'The power manager hit a fatal error. Often the hibernation file, a driver, or the BIOS.')
    0xA5 = @('ACPI_BIOS_ERROR', 'Boot', 0, 'The BIOS''s power tables (ACPI) are broken. Update the BIOS.')
    0xBE = @('ATTEMPTED_WRITE_TO_READONLY_MEMORY', 'Driver', 0, 'A driver tried to write to read-only memory. A driver bug.')
    0xC1 = @('SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION', 'Driver', 0, 'Driver Verifier caught a driver writing outside its memory.')
    0xC2 = @('BAD_POOL_CALLER', 'Driver', 0, 'A driver made a bad memory request (freed memory twice, wrong size). A driver bug.')
    0xC4 = @('DRIVER_VERIFIER_DETECTED_VIOLATION', 'Driver', 0, 'Driver Verifier caught a driver breaking the rules. Turn Verifier off when done (verifier /reset).')
    0xC5 = @('DRIVER_CORRUPTED_EXPOOL', 'Driver', 4, 'A driver damaged kernel memory at a high priority level.')
    0xC7 = @('TIMER_OR_DPC_INVALID', 'Driver', 0, 'A kernel timer or deferred call was left in memory that was freed. A driver bug.')
    0xCA = @('PNP_DETECTED_FATAL_ERROR', 'Driver', 0, 'Plug and Play found a fatal problem with a device driver.')
    0xCE = @('DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS', 'Driver', 0, 'A driver unloaded with work still pending. A driver bug.')
    0xD1 = @('DRIVER_IRQL_NOT_LESS_OR_EQUAL', 'Driver', 4, 'A driver touched memory it wasn''t allowed to at a high priority level. Almost always the driver named; often network, Wi-Fi or USB drivers.')
    0xD5 = @('DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL', 'Driver', 3, 'A driver used memory after freeing it (caught by Driver Verifier).')
    0xD6 = @('DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION', 'Driver', 3, 'A driver read past the end of its memory (caught by Driver Verifier).')
    0xDA = @('SYSTEM_PTE_MISUSE', 'Driver', 0, 'A driver misused system page-table entries.')
    0xE2 = @('MANUALLY_INITIATED_CRASH', 'System', 0, 'Someone crashed the PC on purpose (keyboard crash or a debugger). Not a fault.')
    0xEA = @('THREAD_STUCK_IN_DEVICE_DRIVER', 'Graphics', 0, 'A thread was stuck in a device driver, usually the graphics driver waiting for the GPU.')
    0xED = @('UNMOUNTABLE_BOOT_VOLUME', 'Boot', 0, 'The boot drive couldn''t be mounted. File-system damage (chkdsk), a cable, or a failing drive.')
    0xEF = @('CRITICAL_PROCESS_DIED', 'System', 0, 'A process Windows can''t run without stopped. Damaged system files (sfc /scannow), a failing drive, malware or security software.')
    0xF4 = @('CRITICAL_OBJECT_TERMINATION', 'Disk', 0, 'A critical process or thread ended unexpectedly. Often the system drive stopped answering.')
    0xF7 = @('DRIVER_OVERRAN_STACK_BUFFER', 'Driver', 0, 'A driver overran a buffer on its stack. A driver bug.')
    0xFC = @('ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY', 'Driver', 0, 'Something tried to run code from memory that isn''t code. A driver bug or memory damage.')
    0xFE = @('BUGCODE_USB_DRIVER', 'Driver', 0, 'The USB driver stack hit a fatal error. A USB device, hub or its driver.')
    0x101 = @('CLOCK_WATCHDOG_TIMEOUT', 'Hardware', 0, 'A processor core stopped responding. Usually the CPU, an overclock or undervolt, or the BIOS; rarely a driver.')
    0x109 = @('CRITICAL_STRUCTURE_CORRUPTION', 'Memory', 0, 'Kernel code or data was changed. A driver patching the kernel (cheat/anti-cheat, old security tools) or faulty RAM.')
    0x10D = @('WDF_VIOLATION', 'Driver', 0, 'A driver built on the driver framework (WDF) broke its rules. The driver named.')
    0x10E = @('VIDEO_MEMORY_MANAGEMENT_INTERNAL', 'Graphics', 0, 'The graphics memory manager hit a fatal error. The graphics driver, or the graphics card.')
    0x113 = @('VIDEO_DXGKRNL_FATAL_ERROR', 'Graphics', 0, 'The DirectX graphics kernel hit a fatal error. The graphics driver.')
    0x116 = @('VIDEO_TDR_FAILURE', 'Graphics', 2, 'The graphics card stopped responding and couldn''t be reset. The graphics driver, an overclock, overheating or the card''s power.')
    0x117 = @('VIDEO_TDR_TIMEOUT_DETECTED', 'Live', 2, 'The graphics card stopped responding and Windows reset it (the screen goes black for a moment). The graphics driver or the card.')
    0x119 = @('VIDEO_SCHEDULER_INTERNAL_ERROR', 'Graphics', 0, 'The graphics scheduler found a fatal error. The graphics driver or card.')
    0x124 = @('WHEA_UNCORRECTABLE_ERROR', 'Hardware', 0, 'The hardware reported an error it couldn''t correct: CPU, RAM, motherboard or PCIe device. Undo overclocks and XMP/EXPO, update the BIOS, check temperatures and power.')
    0x127 = @('PAGE_NOT_ZERO', 'Memory', 0, 'A memory page that should be empty wasn''t. Faulty RAM.')
    0x12B = @('FAULTY_HARDWARE_CORRUPTED_PAGE', 'Memory', 0, 'Windows found memory corrupted by hardware. Faulty RAM.')
    0x133 = @('DPC_WATCHDOG_VIOLATION', 'Driver', 0, 'A driver kept the processor busy at a high priority for too long. Often storage (SSD firmware, RST), network or graphics drivers.')
    0x139 = @('KERNEL_SECURITY_CHECK_FAILURE', 'Driver', 0, 'The kernel found a damaged data structure (a security check failed). Usually a driver, sometimes RAM.')
    0x13A = @('KERNEL_MODE_HEAP_CORRUPTION', 'Driver', 0, 'The kernel heap was damaged. A driver bug, sometimes RAM.')
    0x141 = @('VIDEO_ENGINE_TIMEOUT_DETECTED', 'Live', 2, 'One of the graphics card''s engines stopped responding and Windows reset it. The graphics driver or the card.')
    0x144 = @('BUGCODE_USB3_DRIVER', 'Live', 0, 'The USB 3 driver stack found a problem with a device or controller (often recorded without a blue screen).')
    0x14F = @('PDC_WATCHDOG_TIMEOUT', 'Power', 0, 'A component didn''t respond in time during sleep (Modern Standby). Drivers or firmware.')
    0x154 = @('UNEXPECTED_STORE_EXCEPTION', 'Disk', 0, 'The memory compression store hit an error. Often the system drive (SSD firmware, failing drive) or antivirus.')
    0x156 = @('WINSOCK_DETECTED_HUNG_CLOSESOCKET_LIVEDUMP', 'Live', 0, 'A network socket hung while closing. A network or firewall driver.')
    0x15F = @('CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP', 'Live', 0, 'Modern Standby took too long. A driver or firmware kept the PC awake.')
    0x161 = @('LIVE_SYSTEM_DUMP', 'Live', 0, 'Windows saved a snapshot of the kernel without crashing (asked for by a tool or a driver).')
    0x18B = @('SECURE_KERNEL_ERROR', 'System', 0, 'The secure kernel (virtualization-based security) hit an error. Drivers that aren''t compatible with Memory Integrity, or the BIOS.')
    0x190 = @('WIN32K_CRITICAL_FAILURE_LIVEDUMP', 'Live', 0, 'The Windows graphics subsystem (win32k) hit an error and recovered.')
    0x193 = @('VIDEO_DXGKRNL_LIVEDUMP', 'Live', 0, 'The DirectX graphics kernel saved a snapshot after a graphics problem (often goes with a 0x117 or 0x141).')
    0x19C = @('WIN32K_POWER_WATCHDOG_TIMEOUT', 'Power', 0, 'The display didn''t turn on or off in time. The graphics driver or a monitor/dock.')
    0x1A1 = @('WIN32K_CALLOUT_WATCHDOG_LIVEDUMP', 'Live', 0, 'The Windows graphics subsystem waited too long on a call and saved a snapshot.')
    0x1B8 = @('VIDEO_MINIPORT_BLACK_SCREEN_LIVEDUMP', 'Live', 0, 'The graphics driver reported a black screen and saved a snapshot.')
    0x1C8 = @('MANUALLY_INITIATED_POWER_BUTTON_HOLD', 'System', 0, 'The power button was held down, so Windows saved a dump and restarted. Not a fault in itself: the PC had probably frozen.')
}

# Codes Windows records as live kernel events (a dump was saved, no blue screen).
$script:PcaLive = @(0x117, 0x141, 0x142, 0x144, 0x156, 0x15C, 0x15D, 0x15E, 0x15F, 0x161, 0x188, 0x190, 0x193, 0x195, 0x198, 0x1A1, 0x1A3, 0x1A8, 0x1B0, 0x1B8, 0x1C4, 0x1C5, 0x1CC)
$script:PcaGraphicsCodes = @(0x116, 0x117, 0x141, 0x113, 0x119, 0x10E, 0xEA, 0x193, 0x1B8, 0x19C, 0x1A1, 0x190)
$script:PcaHardwareCodes = @(0x124, 0x9C, 0x80, 0x2E, 0x12B, 0x127)
$script:PcaGpuDrivers = @('nvlddmkm.sys', 'amdkmdag.sys', 'atikmdag.sys', 'igdkmd64.sys', 'igdkmdn64.sys', 'igdkmdnd64.sys')

# Well-known drivers: pattern, what it is, maker, Microsoft's (same table as the app).
$script:PcaKnown = @(
    @('ntoskrnl.exe', 'Windows kernel', 'Microsoft', $true),
    @('ntkrnlmp.exe', 'Windows kernel', 'Microsoft', $true),
    @('hal.dll', 'Windows hardware layer', 'Microsoft', $true),
    @('nvlddmkm.sys', 'NVIDIA graphics driver', 'NVIDIA', $false),
    @('nvhda64v.sys', 'NVIDIA HDMI audio driver', 'NVIDIA', $false),
    @('amdkmdag.sys', 'AMD graphics driver', 'AMD', $false),
    @('atikmdag.sys', 'AMD graphics driver', 'AMD', $false),
    @('atikmpag.sys', 'AMD graphics driver', 'AMD', $false),
    @('igdkmd64.sys', 'Intel graphics driver', 'Intel', $false),
    @('igdkmdn64.sys', 'Intel graphics driver', 'Intel', $false),
    @('igdkmdnd64.sys', 'Intel graphics driver', 'Intel', $false),
    @('dxgkrnl.sys', 'DirectX graphics kernel', 'Microsoft', $true),
    @('dxgmms2.sys', 'DirectX graphics memory manager', 'Microsoft', $true),
    @('watchdog.sys', 'Windows watchdog', 'Microsoft', $true),
    @('rt640x64.sys', 'Realtek network driver', 'Realtek', $false),
    @('rtwlane*.sys', 'Realtek Wi-Fi driver', 'Realtek', $false),
    @('rtux64w10.sys', 'Realtek USB network driver', 'Realtek', $false),
    @('e1d*.sys', 'Intel network driver', 'Intel', $false),
    @('e1i*.sys', 'Intel network driver', 'Intel', $false),
    @('netwtw*.sys', 'Intel Wi-Fi driver', 'Intel', $false),
    @('netwbw*.sys', 'Intel Wi-Fi driver', 'Intel', $false),
    @('iastor*.sys', 'Intel Rapid Storage driver', 'Intel', $false),
    @('iacamera64.sys', 'Intel camera driver', 'Intel', $false),
    @('killer*.sys', 'Killer network driver', 'Rivet Networks / Intel', $false),
    @('bwcw10x64.sys', 'Killer network driver', 'Rivet Networks / Intel', $false),
    @('athw*.sys', 'Qualcomm Atheros Wi-Fi driver', 'Qualcomm', $false),
    @('qcwlan*.sys', 'Qualcomm Wi-Fi driver', 'Qualcomm', $false),
    @('bcmwl63*.sys', 'Broadcom Wi-Fi driver', 'Broadcom', $false),
    @('mtkwl*.sys', 'MediaTek Wi-Fi driver', 'MediaTek', $false),
    @('amdppm.sys', 'AMD processor power driver', 'Microsoft', $true),
    @('amdpsp.sys', 'AMD security processor driver', 'AMD', $false),
    @('amdsafd.sys', 'AMD storage driver', 'AMD', $false),
    @('rtkvhd64.sys', 'Realtek audio driver', 'Realtek', $false),
    @('rtkvhd*.sys', 'Realtek audio driver', 'Realtek', $false),
    @('vgk.sys', 'Riot Vanguard anti-cheat', 'Riot Games', $false),
    @('easyanticheat*.sys', 'Easy Anti-Cheat', 'Epic Games', $false),
    @('bedaisy.sys', 'BattlEye anti-cheat', 'BattlEye', $false),
    @('aswsp.sys', 'Avast antivirus', 'Avast', $false),
    @('aswsnx.sys', 'Avast antivirus', 'Avast', $false),
    @('avgsp.sys', 'AVG antivirus', 'AVG', $false),
    @('klif.sys', 'Kaspersky antivirus', 'Kaspersky', $false),
    @('mfehidk.sys', 'McAfee antivirus', 'McAfee', $false),
    @('bdselfpr.sys', 'Bitdefender antivirus', 'Bitdefender', $false),
    @('epfwwfp.sys', 'ESET firewall', 'ESET', $false),
    @('eamonm.sys', 'ESET antivirus', 'ESET', $false),
    @('wdfilter.sys', 'Microsoft Defender filter', 'Microsoft', $true),
    @('tcpip.sys', 'Windows network stack', 'Microsoft', $true),
    @('ndis.sys', 'Windows network driver layer', 'Microsoft', $true),
    @('storport.sys', 'Windows storage driver', 'Microsoft', $true),
    @('stornvme.sys', 'Windows NVMe driver', 'Microsoft', $true),
    @('ntfs.sys', 'Windows NTFS file system', 'Microsoft', $true),
    @('usbxhci.sys', 'Windows USB 3 driver', 'Microsoft', $true),
    @('ucx01000.sys', 'Windows USB driver', 'Microsoft', $true),
    @('win32k*.sys', 'Windows graphics subsystem', 'Microsoft', $true),
    @('fltmgr.sys', 'Windows filter manager', 'Microsoft', $true),
    @('vboxdrv.sys', 'VirtualBox driver', 'Oracle', $false),
    @('vmx86.sys', 'VMware driver', 'VMware', $false),
    @('ene.sys', 'ENE RGB lighting driver', 'ENE Technology', $false),
    @('iqvw64e.sys', 'Intel network diagnostic driver', 'Intel', $false),
    @('gdrv*.sys', 'Gigabyte utility driver', 'Gigabyte', $false),
    @('asio*.sys', 'ASUS utility driver', 'ASUS', $false),
    @('atkwmiacpi64.sys', 'ASUS ACPI driver', 'ASUS', $false),
    @('msio64.sys', 'MSI utility driver', 'MSI', $false),
    @('winring0*.sys', 'WinRing0 hardware monitor driver', 'open source (used by fan/RGB tools)', $false),
    @('cpuz*.sys', 'CPU-Z driver', 'CPUID', $false),
    @('hwinfo*.sys', 'HWiNFO driver', 'REALiX', $false),
    @('rzudd.sys', 'Razer driver', 'Razer', $false),
    @('lgbusenum.sys', 'Logitech driver', 'Logitech', $false),
    @('nvvad64v.sys', 'NVIDIA virtual audio', 'NVIDIA', $false),
    @('vmbus.sys', 'Hyper-V bus', 'Microsoft', $true),
    @('wintun.sys', 'WireGuard/Wintun VPN driver', 'WireGuard', $false),
    @('tap0901.sys', 'OpenVPN TAP driver', 'OpenVPN', $false)
)

# ======================================================================================
#  Helpers
# ======================================================================================

function Test-PcaAdmin {
    try { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $false }
}

function Format-PcaHex([decimal]$Value, [int]$Width = 0) {
    $u = [uint64]$Value
    if ($Width -gt 0) { return '0x' + $u.ToString('X' + $Width) }
    '0x' + $u.ToString('X')
}

function Format-PcaCode($Code) { if ($null -eq $Code) { return '' }; '0x' + ([uint32]$Code).ToString('X8') }

function Get-PcaStop($Code) {
    if ($null -eq $Code) { return $null }
    $k = [int]$Code
    if ($script:PcaStops.ContainsKey($k)) { $s = $script:PcaStops[$k]; return @{ Name = $s[0]; Kind = $s[1]; AddressParam = $s[2]; Meaning = $s[3] } }
    $null
}

function Get-PcaCodeName($Code) {
    if ($null -eq $Code) { return 'Unknown stop code' }
    $s = Get-PcaStop $Code
    if ($s) { return $s.Name }
    'Stop code ' + (Format-PcaCode $Code)
}

function Test-PcaLive($Code) { $null -ne $Code -and ($script:PcaLive -contains [int]$Code) }

# "0x0000009f", "9f", "141" (hex) -> [uint32], or $null.
function ConvertFrom-PcaHexCode([string]$s) {
    if (-not $s) { return $null }
    $s = $s.Trim() -replace '^(?i)0x', ''
    if ($s -notmatch '^[0-9a-fA-F]{1,16}$') { return $null }
    if ($s.Length -gt 8) { $s = $s.Substring($s.Length - 8) }
    [Convert]::ToUInt32($s, 16)
}

# A parameter, or $null when Windows hid it ("aaaa...") or it isn't hex.
function ConvertFrom-PcaParam([string]$s) {
    if ($null -eq $s) { return $null }
    $s = $s.Trim()
    if (-not $s -or $s -match '^(?i)a{8,}$') { return $null }
    $s = $s -replace '^(?i)0x', ''
    if ($s -notmatch '^[0-9a-fA-F]{1,16}$') { return $null }
    [decimal][Convert]::ToUInt64($s, 16)
}

function ConvertFrom-PcaNumber([string]$s) {
    if (-not $s) { return [decimal]0 }
    $s = $s.Trim()
    if ($s -match '^(?i)0x([0-9a-f]{1,16})$') { return [decimal][Convert]::ToUInt64($Matches[1], 16) }
    $d = [decimal]0
    if ([decimal]::TryParse($s, [ref]$d)) { if ($d -lt 0) { $d += [decimal]18446744073709551616 }; return $d }
    [decimal]0
}

function Get-PcaPlural([int]$n, [string]$word) { if ($n -eq 1) { "1 $word" } else { "$n $($word)s" } }

function Find-PcaKnown([string]$Name) {
    foreach ($k in $script:PcaKnown) { if (-not $k[0].EndsWith('*') -and $k[0] -eq $Name) { return $k } }
    foreach ($k in $script:PcaKnown) { if ($k[0].EndsWith('*') -or $k[0].Contains('*')) { if ($Name -like $k[0]) { return $k } } }
    $null
}

function Test-PcaCore([string]$Name) { @('ntoskrnl.exe', 'ntkrnlmp.exe', 'ntkrnlpa.exe', 'ntkrpamp.exe', 'hal.dll', 'nt') -contains $Name.ToLowerInvariant() }

# ======================================================================================
#  Driver files on this PC (maker, version, date)
# ======================================================================================

$script:PcaDriverIndex = $null
$script:PcaDriverCache = @{}

function Get-PcaDriverIndex {
    if ($script:PcaDriverIndex) { return $script:PcaDriverIndex }
    $idx = @{}
    $win = $env:windir; if (-not $win) { $win = 'C:\Windows' }
    $add = { param($p) try { $n = [IO.Path]::GetFileName($p).ToLowerInvariant(); if ($n -and -not $idx.ContainsKey($n) -and [IO.File]::Exists($p)) { $idx[$n] = $p } } catch { } }
    try {
        $svc = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
        if ($svc) {
            foreach ($s in $svc.GetSubKeyNames()) {
                try {
                    $k = $svc.OpenSubKey($s); if (-not $k) { continue }
                    $ip = [string]$k.GetValue('ImagePath', '', 'DoNotExpandEnvironmentNames'); $k.Close()
                    if ($ip -notmatch '(?i)\.sys') { continue }
                    $p = [Environment]::ExpandEnvironmentVariables($ip.Trim().Trim('"'))
                    if ($p.StartsWith('\??\')) { $p = $p.Substring(4) }
                    if ($p -match '^(?i)\\SystemRoot\\') { $p = Join-Path $win $p.Substring(12) }
                    elseif ($p -match '^(?i)(System32|SysWOW64)\\') { $p = Join-Path $win $p }
                    & $add $p
                } catch { }
            }
            $svc.Close()
        }
    } catch { }
    foreach ($dir in @((Join-Path $win 'System32\drivers'), (Join-Path $win 'System32'))) {
        try { foreach ($f in [IO.Directory]::GetFiles($dir, '*.sys')) { & $add $f } } catch { }
    }
    try {
        foreach ($d in [IO.Directory]::GetDirectories((Join-Path $win 'System32\DriverStore\FileRepository'))) {
            try { foreach ($f in [IO.Directory]::GetFiles($d, '*.sys')) { & $add $f } } catch { }
        }
    } catch { }
    foreach ($core in 'ntoskrnl.exe', 'hal.dll') { & $add (Join-Path $win "System32\$core") }
    $script:PcaDriverIndex = $idx
    $idx
}

function Get-PcaDriverFile([string]$Name) {
    $key = $Name.ToLowerInvariant()
    if ($script:PcaDriverCache.ContainsKey($key)) { return $script:PcaDriverCache[$key] }
    $known = Find-PcaKnown $Name
    $f = [pscustomobject]@{ Name = $Name; Path = $null; Company = $null; Description = $null; Version = $null; Date = $null
        IsMs = [bool]($known -and $known[3]); KnownAs = $(if ($known) { $known[1] } else { $null }); KnownVendor = $(if ($known) { $known[2] } else { $null }); Found = $false }
    $idx = Get-PcaDriverIndex
    if ($idx.ContainsKey($key)) {
        $f.Path = $idx[$key]; $f.Found = $true
        try {
            $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($f.Path)
            if ($v.CompanyName) { $f.Company = $v.CompanyName.Trim() }
            if ($v.FileDescription) { $f.Description = $v.FileDescription.Trim() }
            if ($v.FileVersion) { $f.Version = ($v.FileVersion.Trim() -split ' ')[0] }
        } catch { }
        try { $f.Date = [IO.File]::GetLastWriteTime($f.Path) } catch { }
        if ($f.Company) { $f.IsMs = $f.Company -match '(?i)Microsoft' }
    }
    $script:PcaDriverCache[$key] = $f
    $f
}

function Test-PcaWindowsDriver([string]$Name) { (Test-PcaCore $Name) -or (Get-PcaDriverFile $Name).IsMs }

# ======================================================================================
#  Dump files: DUMP_HEADER64 + TRIAGE_DUMP64 (driver list, context, stack), read with BitConverter
# ======================================================================================

function Get-PcaU32([byte[]]$b, [long]$o) { if ($o -lt 0 -or $o + 4 -gt $b.Length) { return [uint32]0 }; [BitConverter]::ToUInt32($b, [int]$o) }
function Get-PcaU64([byte[]]$b, [long]$o) { if ($o -lt 0 -or $o + 8 -gt $b.Length) { return [decimal]0 }; [decimal][BitConverter]::ToUInt64($b, [int]$o) }

function Get-PcaDumpString([byte[]]$b, [long]$o) {
    $n = [long](Get-PcaU32 $b $o)
    if ($o -le 0 -or $n -eq 0 -or $n -gt 260 -or $o + 4 + $n * 2 -gt $b.Length) { return $null }
    $s = [Text.Encoding]::Unicode.GetString($b, [int]($o + 4), [int]($n * 2)).TrimEnd([char]0)
    if (-not $s -or $s -match '[^\x20-\x7E]') { return $null }
    $s
}

function New-PcaDumpInfo {
    [pscustomobject]@{ Format = 'Unknown'; IsKernel = $false; Is64 = $false; DumpType = 0; Code = [uint32]0; Params = @([decimal]0, [decimal]0, [decimal]0, [decimal]0)
        Time = $null; Build = 0; Drivers = (New-Object System.Collections.Generic.List[object]); ContextIp = $null
        Stack = (New-Object System.Collections.Generic.List[decimal]); Notes = (New-Object System.Collections.Generic.List[string]); Error = $null }
}

function Read-PcaDumpHeader([byte[]]$d) {
    $i = New-PcaDumpInfo
    if ($d.Length -lt 8) { $i.Error = 'The file is too short to be a dump.'; return $i }
    $sig = [Text.Encoding]::ASCII.GetString($d, 0, 4); $valid = [Text.Encoding]::ASCII.GetString($d, 4, 4)
    if ($sig -eq 'MDMP') { $i.Format = 'User-mode dump'; $i.Error = "This is a dump of a program (user mode), not of Windows itself, so it isn't a blue screen."; return $i }
    if ($sig -ne 'PAGE' -or ($valid -ne 'DU64' -and $valid -ne 'DUMP')) { $i.Error = 'Not a Windows crash dump (unknown signature).'; return $i }
    $i.IsKernel = $true
    if ($valid -eq 'DU64') {
        if ($d.Length -lt 0x1000) { $i.Error = 'The dump header is cut short.'; return $i }
        $i.Is64 = $true
        $i.Build = Get-PcaU32 $d 0x0C
        $i.Code = Get-PcaU32 $d 0x38
        for ($k = 0; $k -lt 4; $k++) { $i.Params[$k] = Get-PcaU64 $d (0x40 + 8 * $k) }
        $i.DumpType = [int](Get-PcaU32 $d 0xF98)
        $ft = Get-PcaU64 $d 0xFA8
        if ($ft -gt 0 -and $ft -lt [decimal]2650467743999999999) { try { $i.Time = [DateTime]::FromFileTimeUtc([long]$ft).ToLocalTime() } catch { } }
    } else {
        $i.Build = Get-PcaU32 $d 0x0C
        $i.Code = Get-PcaU32 $d 0x28
        for ($k = 0; $k -lt 4; $k++) { $i.Params[$k] = [decimal](Get-PcaU32 $d (0x2C + 4 * $k)) }
        $i.Notes.Add('32-bit dump: only the stop code and parameters are read.')
    }
    $i.Format = switch ($i.DumpType) { 4 { 'Minidump' } { $_ -eq 1 -or $_ -eq 5 } { 'Complete memory dump' } { $_ -eq 2 -or $_ -eq 6 } { 'Kernel memory dump' } default { 'Kernel dump' } }
    if ($i.Format -is [array]) { $i.Format = $i.Format[0] }
    $i
}

function Read-PcaDumpBytes([byte[]]$d) {
    $i = Read-PcaDumpHeader $d
    if ($i.Error -or -not $i.Is64 -or $i.DumpType -ne 4) { return $i }
    $t = 0x2000
    if ($d.Length -lt $t + 0x60) { $i.Notes.Add("The minidump has no triage block, so its driver list can't be read."); return $i }
    $ctx = [long](Get-PcaU32 $d ($t + 0x0C)); $stackOff = [long](Get-PcaU32 $d ($t + 0x28)); $stackSize = [long](Get-PcaU32 $d ($t + 0x2C))
    $drvOff = [long](Get-PcaU32 $d ($t + 0x30)); $drvCount = [long](Get-PcaU32 $d ($t + 0x34))
    if ($drvCount -gt 0 -and $drvCount -lt 4096 -and $drvOff -gt 0) {
        $best = $null
        foreach ($stride in 0x90, 0x98, 0xA0, 0x88) {
            $list = New-Object System.Collections.Generic.List[object]
            for ($n = 0; $n -lt $drvCount; $n++) {
                $e = $drvOff + $n * $stride
                if ($e + 0x50 -gt $d.Length) { break }
                $name = Get-PcaDumpString $d ([long](Get-PcaU32 $d $e))
                $base = Get-PcaU64 $d ($e + 0x38); $size = [decimal](Get-PcaU32 $d ($e + 0x48))
                if (-not $name -or $base -lt $script:PcaKernelMin -or $size -eq 0 -or $size -gt 0x20000000) { break }
                $stamp = if ($stride -ge 0x90) { Get-PcaU32 $d ($e + 0x88) } else { [uint32]0 }
                $list.Add([pscustomobject]@{ Name = [IO.Path]::GetFileName($name); Base = $base; Size = $size; End = $base + $size; Stamp = $stamp })
            }
            if ($list.Count -eq $drvCount) { $best = $list; break }
            if (-not $best -or $list.Count -gt $best.Count) { $best = $list }
        }
        if ($best -and $best.Count -gt 0) {
            foreach ($x in $best) { $i.Drivers.Add($x) }
            if ($best.Count -lt $drvCount) { $i.Notes.Add("Only $($best.Count) of the $drvCount drivers in the minidump's list could be read.") }
        } else { $i.Notes.Add("The minidump's driver list couldn't be read (a layout this tool doesn't know).") }
    } else { $i.Notes.Add('The minidump has no driver list.') }
    if ($ctx -gt 0 -and $ctx + 0x100 -le $d.Length) { $rip = Get-PcaU64 $d ($ctx + 0xF8); if ($rip -ge $script:PcaKernelMin) { $i.ContextIp = $rip } }
    if ($stackOff -gt 0 -and $stackSize -gt 0 -and $stackOff + $stackSize -le $d.Length) {
        for ($o = $stackOff; $o + 8 -le $stackOff + $stackSize -and $i.Stack.Count -lt 8192; $o += 8) { $i.Stack.Add((Get-PcaU64 $d $o)) }
    } else { $i.Notes.Add("The minidump has no copy of the crashing thread's stack.") }
    $i
}

function Read-PcaDumpFile([string]$Path) {
    $fs = [IO.File]::Open($Path, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $len = $fs.Length
        $head = New-Object byte[] ([int][Math]::Min($len, 0x2100))
        [void]$fs.Read($head, 0, $head.Length)
        $i = Read-PcaDumpHeader $head
        if ($i.Is64 -and $i.DumpType -eq 4 -and $len -le 64MB) {
            $all = New-Object byte[] ([int]$len)
            $fs.Position = 0
            $got = 0; while ($got -lt $len) { $r = $fs.Read($all, $got, [int]($len - $got)); if ($r -le 0) { break }; $got += $r }
            return (Read-PcaDumpBytes $all)
        }
        if ($i.IsKernel -and $i.Is64 -and $i.DumpType -ne 4) { $i.Notes.Add('This is a full or kernel memory dump: only its header (stop code and parameters) is read, not its driver list.') }
        $i
    } finally { $fs.Dispose() }
}

function Find-PcaDriverAt($Info, [decimal]$Address) {
    if ($Address -lt 65536) { return $null }
    foreach ($d in $Info.Drivers) { if ($Address -ge $d.Base -and $Address -lt $d.End) { return $d } }
    $null
}

function Get-PcaStackHits($Info) {
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($v in $Info.Stack) { $d = Find-PcaDriverAt $Info $v; if ($d) { $hits.Add($d) } }
    , $hits
}

# ======================================================================================
#  Reading this PC
# ======================================================================================

function New-PcaInputs {
    [pscustomobject]@{ Dumps = (New-Object System.Collections.Generic.List[object]); Bugchecks = (New-Object System.Collections.Generic.List[object])
        Power = (New-Object System.Collections.Generic.List[object]); Wer = (New-Object System.Collections.Generic.List[object])
        Elevated = (Test-PcaAdmin); Notes = (New-Object System.Collections.Generic.List[string]); NeedsAdmin = (New-Object System.Collections.Generic.List[string]) }
}

function Add-PcaDumpFile($X, [string]$Path, [bool]$Live) {
    $fi = $null; try { $fi = New-Object IO.FileInfo $Path } catch { return }
    $r = [pscustomobject]@{ Path = $Path; Name = [IO.Path]::GetFileName($Path); Size = 0; FileTime = [DateTime]::MinValue; Info = $null; Error = $null; Denied = $false; Live = $Live }
    try { $r.Size = $fi.Length; $r.FileTime = $fi.LastWriteTime } catch { }
    try { $r.Info = Read-PcaDumpFile $Path; if ($r.Info.Error) { $r.Error = $r.Info.Error } }
    catch [UnauthorizedAccessException] { $r.Denied = $true; $r.Error = 'Needs administrator rights to read.' }
    catch { if ($_.Exception.InnerException -is [UnauthorizedAccessException]) { $r.Denied = $true; $r.Error = 'Needs administrator rights to read.' } else { $r.Error = $_.Exception.Message } }
    $X.Dumps.Add($r)
}

function Read-PcaDumps($X) {
    $win = $env:windir; if (-not $win) { $win = 'C:\Windows' }
    $mini = Join-Path $win 'Minidump'
    try {
        if ([IO.Directory]::Exists($mini)) {
            $files = @([IO.Directory]::GetFiles($mini, '*.dmp'))
            foreach ($f in $files) { Add-PcaDumpFile $X $f $false }
            if (-not $files.Count -and -not $X.Elevated) { $X.Notes.Add('C:\Windows\Minidump looks empty, but Windows only shows its files to administrators.') }
        } else { $X.Notes.Add("There is no C:\Windows\Minidump folder: Windows hasn't saved a minidump here (or small dumps are turned off).") }
    } catch [UnauthorizedAccessException] { $X.NeedsAdmin.Add('Minidumps in C:\Windows\Minidump') }
    catch { if ($_.Exception.InnerException -is [UnauthorizedAccessException]) { $X.NeedsAdmin.Add('Minidumps in C:\Windows\Minidump') } else { $X.Notes.Add("C:\Windows\Minidump couldn't be listed: $($_.Exception.Message)") } }
    $mem = Join-Path $win 'MEMORY.DMP'
    try { if ([IO.File]::Exists($mem)) { Add-PcaDumpFile $X $mem $false } } catch { }
    $live = Join-Path $win 'LiveKernelReports'
    try {
        if ([IO.Directory]::Exists($live)) {
            foreach ($f in [IO.Directory]::GetFiles($live, '*.dmp')) { Add-PcaDumpFile $X $f $true }
            foreach ($sub in [IO.Directory]::GetDirectories($live)) { foreach ($f in [IO.Directory]::GetFiles($sub, '*.dmp')) { Add-PcaDumpFile $X $f $true } }
        }
    } catch { $X.NeedsAdmin.Add('Live kernel reports in C:\Windows\LiveKernelReports') }
    $denied = @($X.Dumps | Where-Object { $_.Denied }).Count
    if ($denied) { $X.NeedsAdmin.Add("$denied dump file(s) found but not readable without administrator rights") }
}

function Get-PcaEvents([hashtable]$Filter, [int]$Max, $X, [string]$LogName) {
    try { return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound' -and $_.Exception.Message -notmatch 'No events were found') { $X.Notes.Add("The $LogName event log couldn't be read: $($_.Exception.Message)") }
        return @()
    }
}

# Event 1001: properties are "0x... (0x..., 0x..., 0x..., 0x...)", the dump path and the report id.
function ConvertFrom-PcaBugcheckEvent([datetime]$Time, [string[]]$Props, [string]$Message) {
    $text = ($Props -join "`n") + "`n" + $Message
    if ($text -notmatch '0x([0-9a-fA-F]{1,8})\s*\(\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*,\s*0x([0-9a-fA-F]+)\s*\)') { return $null }
    $m = $Matches
    $code = ConvertFrom-PcaHexCode $m[1]
    $p = @((ConvertFrom-PcaParam $m[2]), (ConvertFrom-PcaParam $m[3]), (ConvertFrom-PcaParam $m[4]), (ConvertFrom-PcaParam $m[5]))
    $dump = $null
    if ($Props.Count -gt 1 -and $Props[1] -match '(?i)\.dmp$') { $dump = $Props[1].Trim() } elseif ($text -match '(?i)([A-Za-z]:\\[^\r\n]*?\.dmp)') { $dump = $Matches[1] }
    $id = $null
    if ($Props.Count -gt 2 -and $Props[2] -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $id = $Props[2] }
    elseif ($Message -match '\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b') { $id = $Matches[1] }
    [pscustomobject]@{ Time = $Time; Code = $code; Params = $p; DumpPath = $dump; ReportId = $id }
}

# Event 41, by field name from its XML (the field order changed between Windows versions).
function ConvertFrom-PcaPowerEvent([datetime]$Time, [string]$Xml) {
    $data = @{}
    try { foreach ($n in ([xml]$Xml).Event.EventData.Data) { if ($n.Name) { $data[$n.Name] = [string]$n.'#text' } } } catch { }
    $num = { param($k) if ($data.ContainsKey($k)) { ConvertFrom-PcaNumber $data[$k] } else { [decimal]0 } }
    $code = [uint32]((& $num 'BugcheckCode') % 4294967296)
    $button = (& $num 'PowerButtonTimestamp') -ne 0 -or ($data['LongPowerButtonPressDetected'] -eq 'true')
    $sleep = $data.ContainsKey('SleepInProgress') -and $data['SleepInProgress'] -ne '0' -and $data['SleepInProgress'] -ne 'false'
    [pscustomobject]@{ Time = $Time; Code = $code; Params = @((& $num 'BugcheckParameter1'), (& $num 'BugcheckParameter2'), (& $num 'BugcheckParameter3'), (& $num 'BugcheckParameter4')); PowerButton = [bool]$button; Sleeping = [bool]$sleep }
}

function Read-PcaSystemLog($X) {
    foreach ($e in (Get-PcaEvents @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001 } 1000 $X 'System')) {
        $props = @($e.Properties | ForEach-Object { [string]$_.Value })
        $b = ConvertFrom-PcaBugcheckEvent $e.TimeCreated $props ([string]$e.Message)
        if ($b) { $X.Bugchecks.Add($b) }
    }
    foreach ($e in (Get-PcaEvents @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41 } 1000 $X 'System')) {
        $X.Power.Add((ConvertFrom-PcaPowerEvent $e.TimeCreated $e.ToXml()))
    }
}

function New-PcaWer([string]$Type, [datetime]$Time, [string]$Source) {
    [pscustomobject]@{ EventType = $Type; Time = $Time; Code = $null; Params = @($null, $null, $null, $null); Bucket = $null
        Modules = (New-Object System.Collections.Generic.List[string]); ReportId = $null; Folder = $null; Source = $Source }
}

# Driver names in a bucket ("LKD_0x141_Tdr:6_IMAGE_nvlddmkm.sys_...", "0xd1_e1d68x64!...") or report text.
function Add-PcaModules($W, [string]$Text) {
    if (-not $Text) { return }
    foreach ($m in [regex]::Matches($Text, '(?<![A-Za-z0-9\-])([A-Za-z0-9\-]{2,40}\.sys)(?![A-Za-z0-9])', 'IgnoreCase')) { $n = $m.Groups[1].Value.ToLowerInvariant(); if (-not $W.Modules.Contains($n)) { $W.Modules.Add($n) } }
    foreach ($m in [regex]::Matches($Text, '(?:^|_)([A-Za-z][A-Za-z0-9]{1,40})!')) {
        $n = $m.Groups[1].Value.ToLowerInvariant(); $n = if ($n -eq 'nt') { 'ntoskrnl.exe' } else { "$n.sys" }
        if (-not $W.Modules.Contains($n)) { $W.Modules.Add($n) }
    }
}

# The WER event: [0] bucket, [2] event name, [5..14] P1..P10, [16] report folder, [19] report id.
function ConvertFrom-PcaWerEvent([datetime]$Time, [string[]]$P) {
    $at = { param($i) if ($i -lt $P.Count) { [string]$P[$i] } else { '' } }
    $type = & $at 2
    if ($type -ne 'BlueScreen' -and $type -ne 'LiveKernelEvent') { return $null }
    $w = New-PcaWer $type $Time 'WER event'
    $w.Code = ConvertFrom-PcaHexCode (& $at 5)
    for ($k = 0; $k -lt 4; $k++) { $w.Params[$k] = ConvertFrom-PcaParam (& $at (6 + $k)) }
    if (& $at 0) { $w.Bucket = & $at 0 }
    $folder = & $at 16; if ($folder) { $w.Folder = $folder -replace '^\\\\\?\\', '' }
    if ((& $at 19) -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $w.ReportId = & $at 19 }
    Add-PcaModules $w $w.Bucket
    $w
}

# Report.wer: key=value lines (Sig[0].Name=Code, Sig[0].Value=116, ...).
function ConvertFrom-PcaReportWer([string]$Text) {
    $kv = @{}
    foreach ($line in ($Text -split "`n")) { $i = $line.IndexOf('='); if ($i -gt 0) { $kv[$line.Substring(0, $i).Trim()] = $line.Substring($i + 1).Trim() } }
    $type = $kv['EventType']
    if ($type -ne 'BlueScreen' -and $type -ne 'LiveKernelEvent') { return $null }
    $w = New-PcaWer $type ([DateTime]::MinValue) 'Report.wer'
    $ft = 0L; if ([long]::TryParse([string]$kv['EventTime'], [ref]$ft) -and $ft -gt 0) { $w.Time = [DateTime]::FromFileTimeUtc($ft).ToLocalTime() }
    for ($i = 0; $i -lt 12; $i++) {
        $n = $kv["Sig[$i].Name"]; $v = $kv["Sig[$i].Value"]
        if (-not $n) { continue }
        if ($n -eq 'Code' -or $n -eq 'BCCode') { $w.Code = ConvertFrom-PcaHexCode $v }
        if ($n -match '^(?i)(Parameter|BCP)\s*(\d)$') { $k = [int]$Matches[2]; if ($k -ge 1 -and $k -le 4) { $w.Params[$k - 1] = ConvertFrom-PcaParam $v } }
    }
    if ($kv['Response.BucketId']) { $w.Bucket = $kv['Response.BucketId'] } elseif ($kv['Bucket']) { $w.Bucket = $kv['Bucket'] }
    if ($kv['ReportIdentifier']) { $w.ReportId = $kv['ReportIdentifier'] }
    Add-PcaModules $w $Text
    $w
}

function Read-PcaWer($X) {
    # Application log: Windows logs the same report again on every upload try, so keep one per report id.
    $byId = [ordered]@{}
    foreach ($e in (Get-PcaEvents @{ LogName = 'Application'; ProviderName = 'Windows Error Reporting'; Id = 1001 } 5000 $X 'Application')) {
        $props = @($e.Properties | ForEach-Object { [string]$_.Value })
        $w = ConvertFrom-PcaWerEvent $e.TimeCreated $props
        if (-not $w) { continue }
        $key = if ($w.ReportId) { $w.ReportId } elseif ($w.Folder) { $w.Folder } else { [guid]::NewGuid().ToString() }
        if ($byId.Contains($key)) { if ($w.Time -lt $byId[$key].Time) { $byId[$key].Time = $w.Time }; continue }
        $byId[$key] = $w
    }
    # The report folders: the name carries the code, the creation time the real time; Report.wer is admin-only.
    $pd = $env:ProgramData; if (-not $pd) { $pd = 'C:\ProgramData' }
    $denied = 0
    foreach ($sub in 'ReportArchive', 'ReportQueue') {
        $root = Join-Path $pd "Microsoft\Windows\WER\$sub"
        $dirs = @(); try { $dirs = @([IO.Directory]::GetDirectories($root)) } catch { continue }
        foreach ($dir in $dirs) {
            $name = [IO.Path]::GetFileName($dir)
            if ($name -notmatch '^(?i)(?:Kernel|BlueScreen|LiveKernelEvent)_([0-9a-f]{1,8})_') { continue }
            $code = ConvertFrom-PcaHexCode $Matches[1]
            $id = $null; if ($name -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$') { $id = $Matches[1] }
            $fromFile = $null
            try { $wf = Join-Path $dir 'Report.wer'; if ([IO.File]::Exists($wf)) { $fromFile = ConvertFrom-PcaReportWer ([IO.File]::ReadAllText($wf)) } }
            catch { $denied++ }
            $existing = $null
            if ($id -and $byId.Contains($id)) { $existing = $byId[$id] }
            if (-not $existing) { foreach ($v in $byId.Values) { if ($v.Folder -and $v.Folder.EndsWith($name)) { $existing = $v; break } } }
            $r = $existing
            if (-not $r) { $r = $fromFile }
            if (-not $r) { $r = New-PcaWer $(if (Test-PcaLive $code) { 'LiveKernelEvent' } else { 'BlueScreen' }) ([DateTime]::MinValue) 'WER report folder'; $r.Code = $code }
            if (-not $r.Folder) { $r.Folder = $dir }
            if (-not $r.ReportId) { $r.ReportId = $id }
            if ($null -eq $r.Code) { $r.Code = $code }
            try { $ct = [IO.Directory]::GetCreationTime($dir); if ($ct.Year -gt 2000) { $r.Time = $ct } } catch { }
            if ($fromFile -and -not [object]::ReferenceEquals($r, $fromFile)) {
                for ($k = 0; $k -lt 4; $k++) { if ($null -eq $r.Params[$k]) { $r.Params[$k] = $fromFile.Params[$k] } }
                if (-not $r.Bucket) { $r.Bucket = $fromFile.Bucket }
                foreach ($m in $fromFile.Modules) { if (-not $r.Modules.Contains($m)) { $r.Modules.Add($m) } }
            }
            if (-not $existing) { $byId[$(if ($id) { $id } else { $dir })] = $r }
        }
    }
    if ($denied) { $X.NeedsAdmin.Add("$denied Windows Error Reporting file(s) (Report.wer) with the crash details") }
    foreach ($v in $byId.Values) { $X.Wer.Add($v) }
}

function Read-PcaAll {
    $x = New-PcaInputs
    if (-not $DumpsOnly) {
        Write-Host '  Reading minidumps...' -ForegroundColor DarkCyan
        Read-PcaDumps $x
        Write-Host '  Reading the System log...' -ForegroundColor DarkCyan
        Read-PcaSystemLog $x
        Write-Host '  Reading Windows Error Reporting...' -ForegroundColor DarkCyan
        Read-PcaWer $x
    }
    foreach ($f in $Dump) { if ($f) { Add-PcaDumpFile $x ([IO.Path]::GetFullPath($f)) $false } }
    $x
}

# ======================================================================================
#  Putting it together: crashes, culprits, verdicts (same rules as the app)
# ======================================================================================

function New-PcaCrash([string]$Kind, [datetime]$Time) {
    [pscustomobject]@{ Kind = $Kind; Time = $Time; Code = $null; Params = @($null, $null, $null, $null); Sources = (New-Object System.Collections.Generic.List[string])
        Dump = $null; DumpPath = $null; Wer = $null; ReportId = $null; PowerButton = $false; Sleeping = $false; Has1001 = $false; Has41 = $false
        Culprit = $null; Certainty = 'Unknown'; Why = ''; AlsoOnStack = (New-Object System.Collections.Generic.List[string]) }
}

function Get-PcaKindText($c) { switch ($c.Kind) { 'BlueScreen' { 'Blue screen' } 'LiveKernelEvent' { 'Live kernel event' } default { 'Unexpected shutdown' } } }

function Get-PcaCrashName($c) {
    if ($c.Kind -eq 'UnexpectedShutdown' -and (-not $c.Code)) { if ($c.PowerButton) { return 'Power button held' } else { return 'Power lost or reset' } }
    Get-PcaCodeName $c.Code
}

function Get-PcaMeaning($c) {
    $s = Get-PcaStop $c.Code
    if ($s) { return $s.Meaning }
    if ($c.Kind -eq 'UnexpectedShutdown') {
        if ($c.PowerButton) { return "The PC was turned off by holding the power button, so Windows didn't shut down. Usually because it had frozen." }
        return 'Windows started again without shutting down first and without a blue screen: the power was cut, the PC was reset, or it froze hard.'
    }
    if ($null -eq $c.Code) { return "The stop code wasn't recorded where this tool could read it." }
    'A stop code this tool has no description for. Search for its number to learn more.'
}

function Set-PcaCulprit($c, [string]$Name, [string]$How, [string]$Why) {
    if (@('ntkrnlmp.exe', 'ntkrnlpa.exe', 'ntkrpamp.exe') -contains $Name.ToLowerInvariant()) { $Name = 'ntoskrnl.exe' }
    $c.Culprit = $Name; $c.Certainty = $How; $c.Why = $Why
}

function Add-PcaStackExtras($c, $Info) {
    foreach ($h in (Get-PcaStackHits $Info)) {
        if ($h.Name -ne $c.Culprit -and -not (Test-PcaWindowsDriver $h.Name) -and -not $c.AlsoOnStack.Contains($h.Name)) { $c.AlsoOnStack.Add($h.Name) }
    }
}

function Find-PcaCulprit($c, [bool]$Elevated) {
    if ($c.Kind -eq 'UnexpectedShutdown') {
        $c.Why = if ($c.PowerButton) { 'The power button was held, so there is no crash record to read.' } else { 'No blue screen was recorded, so there is no driver to name.' }
        return
    }
    $stop = Get-PcaStop $c.Code
    if ($null -ne $c.Code -and $script:PcaHardwareCodes -contains [int]$c.Code) { $c.Culprit = 'Hardware'; $c.Certainty = 'Hardware'; $c.Why = 'This stop code is the hardware reporting its own error, not a driver.'; return }
    $info = if ($c.Dump) { $c.Dump.Info } else { $null }
    if ($info -and $info.Drivers.Count -gt 0) {
        $core = $null
        if ($stop -and $stop.AddressParam -gt 0) {
            $addr = $info.Params[$stop.AddressParam - 1]
            $hit = Find-PcaDriverAt $info $addr
            if ($hit) {
                if (-not (Test-PcaCore $hit.Name)) {
                    Set-PcaCulprit $c $hit.Name 'Certain' "Parameter $($stop.AddressParam) ($(Format-PcaHex $addr)) is an address inside $($hit.Name): that's the code that crashed."
                    Add-PcaStackExtras $c $info; return
                }
                $core = $hit
            }
        }
        if ($null -ne $info.ContextIp) {
            $at = Find-PcaDriverAt $info $info.ContextIp
            if ($at -and -not (Test-PcaWindowsDriver $at.Name)) { Set-PcaCulprit $c $at.Name 'Likely' "The crashing thread was running inside $($at.Name) ($(Format-PcaHex $info.ContextIp))."; Add-PcaStackExtras $c $info; return }
        }
        $hits = Get-PcaStackHits $info
        foreach ($h in $hits) {
            if (-not (Test-PcaWindowsDriver $h.Name)) {
                $n = @($hits | Where-Object { $_.Name -eq $h.Name }).Count
                Set-PcaCulprit $c $h.Name 'Likely' "$($h.Name) is on the crashing thread's stack ($n of $($hits.Count) code addresses there); it's the first driver there that isn't part of Windows."
                Add-PcaStackExtras $c $info; return
            }
        }
        if ($stop -and ($stop.Kind -eq 'Graphics' -or $stop.Kind -eq 'Live')) {
            foreach ($d in $info.Drivers) { if ($script:PcaGpuDrivers -contains $d.Name.ToLowerInvariant()) { Set-PcaCulprit $c $d.Name 'Likely' "Graphics stop code, and $($d.Name) was the graphics driver loaded."; return } }
        }
        foreach ($h in $hits) { if (-not (Test-PcaCore $h.Name)) { Set-PcaCulprit $c $h.Name 'Guess' "Only Windows' own drivers are on the stack; $($h.Name) is the first after the kernel."; return } }
        if ($core -or $hits.Count -gt 0 -or $null -ne $info.ContextIp) { Set-PcaCulprit $c 'ntoskrnl.exe' 'Guess' 'Only the Windows kernel shows up in this minidump, so no driver can be named from it.'; return }
        $c.Why = 'The minidump has a driver list but no address in it points into any of them.'
        return
    }
    if ($c.Wer -and $c.Wer.Modules.Count -gt 0) {
        $named = $null; foreach ($m in $c.Wer.Modules) { if (-not (Test-PcaCore $m)) { $named = $m; break } }
        if (-not $named) { $named = $c.Wer.Modules[0] }
        $how = if (Test-PcaCore $named) { 'Guess' } else { 'Likely' }
        Set-PcaCulprit $c $named $how "Windows Error Reporting named $named for this crash$(if ($c.Wer.Bucket) { " ($($c.Wer.Bucket))" })."
        return
    }
    if ($null -ne $c.Code -and $script:PcaGraphicsCodes -contains [int]$c.Code) {
        foreach ($g in $script:PcaGpuDrivers) {
            $f = Get-PcaDriverFile $g
            if ($f.Found) { Set-PcaCulprit $c $g 'Guess' "Graphics timeouts and resets come from the graphics driver; on this PC that is $g. No dump was readable to confirm it."; return }
        }
    }
    $c.Why = if (($c.Dump -and $c.Dump.Denied) -or (-not $Elevated -and $c.Kind -eq 'BlueScreen')) { 'Run as administrator so the minidump can be read; it holds the driver list.' }
    elseif ($c.Dump -and $c.Dump.Info -and $c.Dump.Info.DumpType -ne 4) { "Only a full or kernel memory dump was saved, and its driver list isn't read by this tool." }
    else { "Windows didn't save a minidump for this crash, so the driver can't be told." }
}

function Invoke-PcaAnalysis($X) {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($d in $X.Dumps) {
        if ($d.Info -and $d.Info.Error) { continue }
        $kind = if ($d.Live -or ($d.Info -and (Test-PcaLive $d.Info.Code))) { 'LiveKernelEvent' } else { 'BlueScreen' }
        $t = if ($d.Info -and $d.Info.Time) { $d.Info.Time } else { $d.FileTime }
        $c = New-PcaCrash $kind $t
        $c.Dump = $d; $c.DumpPath = $d.Path
        if ($d.Info) { $c.Code = $d.Info.Code; for ($k = 0; $k -lt 4; $k++) { $c.Params[$k] = $d.Info.Params[$k] } }
        $fmt = if ($d.Info) { $d.Info.Format } else { 'Dump' }
        $c.Sources.Add($(if ($d.Denied) { "$fmt $($d.Name) (needs administrator rights to read)" } else { "$fmt $($d.Name)" }))
        $list.Add($c)
    }
    foreach ($e in @($X.Bugchecks | Sort-Object Time)) {
        $c = $null
        if ($e.DumpPath) { $leaf = [IO.Path]::GetFileName($e.DumpPath); foreach ($y in $list) { if ($y.DumpPath -and [IO.Path]::GetFileName($y.DumpPath) -eq $leaf) { $c = $y; break } } }
        if (-not $c) { foreach ($y in $list) { if (-not $y.Has1001 -and $y.Kind -eq 'BlueScreen' -and ($null -eq $y.Code -or $y.Code -eq $e.Code) -and $y.Time -le $e.Time.AddMinutes(10) -and ($e.Time - $y.Time).TotalHours -lt 3) { $c = $y; break } } }
        if (-not $c) { $c = New-PcaCrash 'BlueScreen' $e.Time; $c.DumpPath = $e.DumpPath; $list.Add($c) }
        $c.Has1001 = $true
        if ($null -eq $c.Code) { $c.Code = $e.Code }
        for ($k = 0; $k -lt 4; $k++) { if ($null -eq $c.Params[$k]) { $c.Params[$k] = $e.Params[$k] } }
        if (-not $c.ReportId) { $c.ReportId = $e.ReportId }
        if (-not $c.DumpPath) { $c.DumpPath = $e.DumpPath }
        $c.Sources.Add("System log, event 1001 ($($e.Time.ToString('yyyy-MM-dd HH:mm')))")
    }
    foreach ($w in @($X.Wer | Sort-Object Time)) {
        $live = $w.EventType -eq 'LiveKernelEvent' -or (Test-PcaLive $w.Code)
        $kind = if ($live) { 'LiveKernelEvent' } else { 'BlueScreen' }
        $mins = if ($live) { 10 } else { 180 }
        $c = $null
        if ($w.ReportId) { foreach ($y in $list) { if ($y.ReportId -eq $w.ReportId) { $c = $y; break } } }
        if (-not $c) { foreach ($y in $list) { if (-not $y.Wer -and $y.Kind -eq $kind -and ($null -eq $y.Code -or $y.Code -eq $w.Code) -and [Math]::Abs(($y.Time - $w.Time).TotalMinutes) -lt $mins) { $c = $y; break } } }
        if (-not $c) { $c = New-PcaCrash $kind $w.Time; $list.Add($c) }
        $c.Wer = $w
        if ($null -eq $c.Code) { $c.Code = $w.Code }
        for ($k = 0; $k -lt 4; $k++) { if ($null -eq $c.Params[$k]) { $c.Params[$k] = $w.Params[$k] } }
        if (-not $c.ReportId) { $c.ReportId = $w.ReportId }
        $c.Sources.Add($(if ($w.Source -eq 'WER report folder') { 'Windows Error Reporting folder' } else { "Windows Error Reporting ($($w.Source))" }))
    }
    foreach ($p in @($X.Power | Sort-Object Time)) {
        if ($p.Code -ne 0) {
            $c = $null
            foreach ($y in $list) { if (-not $y.Has41 -and $y.Kind -eq 'BlueScreen' -and ($null -eq $y.Code -or $y.Code -eq $p.Code) -and $y.Time -le $p.Time.AddMinutes(10) -and ($p.Time - $y.Time).TotalHours -lt 12) { $c = $y; break } }
            if (-not $c) { $c = New-PcaCrash 'BlueScreen' $p.Time; $list.Add($c) }
            $c.Has41 = $true
            if ($null -eq $c.Code) { $c.Code = $p.Code }
            for ($k = 0; $k -lt 4; $k++) { if ($null -eq $c.Params[$k]) { $c.Params[$k] = $p.Params[$k] } }
            $c.Sources.Add("System log, Kernel-Power 41 ($($p.Time.ToString('yyyy-MM-dd HH:mm')))")
        } else {
            $c = New-PcaCrash 'UnexpectedShutdown' $p.Time
            $c.PowerButton = $p.PowerButton; $c.Sleeping = $p.Sleeping; $c.Has41 = $true
            $c.Sources.Add('System log, Kernel-Power 41')
            $list.Add($c)
        }
    }
    $crashes = @($list | Sort-Object Time -Descending)
    foreach ($c in $crashes) { Find-PcaCulprit $c $X.Elevated }

    $groups = New-Object System.Collections.Generic.List[object]
    foreach ($g in @($crashes | Where-Object { $_.Kind -ne 'UnexpectedShutdown' } | Group-Object { if ($_.Culprit) { $_.Culprit.ToLowerInvariant() } else { '?unknown' } })) {
        $first = $g.Group[0]
        $key = if ($first.Culprit) { $first.Culprit } else { 'Unknown driver' }
        $grp = [pscustomobject]@{ Key = $key; File = $null; Crashes = @($g.Group | Sort-Object Time -Descending); Headline = ''; Verdict = ''; Tone = 'Yellow'
            IsHardware = ($key -eq 'Hardware'); IsUnknown = (-not $first.Culprit); IsMs = $false; Bsod = @($g.Group | Where-Object { $_.Kind -eq 'BlueScreen' }).Count }
        if (-not $grp.IsHardware -and -not $grp.IsUnknown) { $grp.File = Get-PcaDriverFile $key; $grp.IsMs = $grp.File.IsMs -or (Test-PcaCore $key) }
        Set-PcaVerdict $grp $X.Elevated
        $groups.Add($grp)
    }
    $rank = { param($g) if ($g.IsUnknown) { 3 } elseif ($g.IsMs) { 2 } elseif ($g.Bsod -eq 0) { 1 } else { 0 } }
    $sorted = @($groups | Sort-Object @{ Expression = { & $rank $_ } }, @{ Expression = { $_.Bsod }; Descending = $true }, @{ Expression = { $_.Crashes.Count }; Descending = $true }, @{ Expression = { $_.Crashes[0].Time }; Descending = $true }, Key)
    [pscustomobject]@{ Inputs = $X; Crashes = $crashes; Groups = $sorted; At = Get-Date }
}

function Get-PcaCounted($g) {
    $b = @($g.Crashes | Where-Object { $_.Kind -eq 'BlueScreen' }).Count; $l = @($g.Crashes | Where-Object { $_.Kind -eq 'LiveKernelEvent' }).Count
    (@($(if ($b) { Get-PcaPlural $b 'blue screen' }), $(if ($l) { Get-PcaPlural $l 'live kernel event' })) | Where-Object { $_ }) -join ' and '
}

function Set-PcaVerdict($g, [bool]$Elevated) {
    $counted = Get-PcaCounted $g
    $order = @{ Certain = 0; Likely = 1; Guess = 2; Hardware = 3; Unknown = 4 }
    $sure = ($g.Crashes | ForEach-Object { $order[$_.Certainty] } | Measure-Object -Minimum).Minimum
    $hedge = if ($sure -eq 0) { '' } elseif ($sure -eq 1) { " It's a strong suspect (found on the stack or named by Windows), not a certainty." } else { ' This is a best guess: nothing in the records named a driver for certain.' }
    if ($g.IsHardware) {
        $g.Tone = 'Red'; $g.Headline = "Hardware error ($counted)"
        $g.Verdict = "The hardware itself reported a fatal error, so this isn't a driver problem. Undo any overclock, undervolt or XMP/EXPO memory profile, update the BIOS, check CPU and GPU temperatures and the power supply, and test the RAM (Windows Memory Diagnostic or MemTest86). If it keeps happening, the CPU, RAM or motherboard may be failing."
        return
    }
    if ($g.IsUnknown) {
        $g.Tone = 'DarkGray'; $g.Headline = "Driver not known ($counted)"
        $g.Verdict = if (-not $Elevated) { 'No driver could be named from what Windows lets a normal user read. Restart as administrator (A): the minidumps in C:\Windows\Minidump hold the list of loaded drivers and the crash address.' }
        else { "No driver could be named: Windows didn't keep a minidump for these. Turn small memory dumps on (System > About > Advanced system settings > Startup and Recovery > Write debugging information: Small memory dump) so the next crash can be traced." }
        return
    }
    $f = $g.File; $name = $g.Key; $lower = $name.ToLowerInvariant()
    $what = if ($f.Description) { $f.Description } else { $f.KnownAs }
    if ($g.IsMs) {
        $g.Tone = 'Cyan'; $g.Headline = "${name}: part of Windows ($counted)"
        $mem = @($g.Crashes | Where-Object { $s = Get-PcaStop $_.Code; $s -and $s.Kind -eq 'Memory' }).Count -gt 0
        $hint = if ($mem -or (Test-PcaCore $name)) { 'With these stop codes faulty RAM is common: run Windows Memory Diagnostic or MemTest86 and turn off XMP/EXPO, then update chipset, graphics, network and storage drivers and the BIOS.' }
        elseif (@('tcpip.sys', 'ndis.sys', 'netio.sys', 'afd.sys') -contains $lower) { 'Update the network adapter''s driver (and remove VPN or firewall software that adds its own network drivers).' }
        elseif (@('storport.sys', 'stornvme.sys', 'storahci.sys', 'ntfs.sys', 'fltmgr.sys', 'volmgr.sys') -contains $lower) { 'Update the SSD''s firmware and the chipset/storage drivers, check the drive''s health, and look at antivirus or backup software that filters the disk.' }
        elseif ($lower.StartsWith('dxg') -or $lower -eq 'watchdog.sys' -or $lower.StartsWith('win32k')) { 'Update the graphics driver (a clean install), and undo any GPU overclock.' }
        elseif ($lower.StartsWith('usb') -or $lower.StartsWith('ucx')) { 'Unplug USB hubs and devices one at a time, and update the chipset driver.' }
        else { 'Update chipset, graphics, network and storage drivers and the BIOS, and test the RAM.' }
        $whatText = if ($what) { $what } else { 'driver' }
        $g.Verdict = "$name ($whatText) is Microsoft's. Windows' own drivers are rarely the real cause: usually another driver or the hardware handed them bad data. $hint"
        return
    }
    $vendor = if ($f.Company) { $f.Company.TrimEnd('.') } elseif ($f.KnownVendor) { $f.KnownVendor } else { $null }
    $g.Tone = if ($g.Bsod -gt 0 -and ($g.Crashes.Count -gt 1 -or $sure -eq 0)) { 'Red' } else { 'Yellow' }
    $g.Headline = "$name$(if ($vendor) { " from $vendor" }) ($counted)"
    $graphics = ($null -ne $g.Crashes[0].Code -and $script:PcaGraphicsCodes -contains [int]$g.Crashes[0].Code) -or ($script:PcaGpuDrivers -contains $lower) -or ("$what" -match '(?i)graphics|display')
    $who = if ($vendor) { $vendor } else { 'its maker' }
    $advice = if ($graphics) { "Install the newest graphics driver from $(if ($vendor) { $vendor } else { 'the card maker' })'s website as a clean install (or go back one version if this started after an update), and undo any GPU overclock." }
    else { "Get the newest version from $who's website (Windows Update is often behind), or uninstall the program or device that installed it." }
    $missing = if ($f.Found) { '' } else { " The file isn't on this PC any more, so it may already have been removed or updated." }
    $repeat = if ($g.Crashes.Count -gt 1) { ", so it's a repeat offender" } else { '' }
    $g.Verdict = "Update or remove $name$(if ($what) { " ($what)" })$(if ($vendor) { " from $vendor" }). It is behind $counted$repeat. $advice$missing$hedge"
}

# ======================================================================================
#  Output (to the console in colour, or to a text report)
# ======================================================================================

function Out-Pca([string]$Text = '', [string]$Color = 'Gray', [switch]$NoNewline) {
    if ($null -ne $script:PcaSink) { [void]$script:PcaSink.Append($Text); if (-not $NoNewline) { [void]$script:PcaSink.AppendLine() }; return }
    if ($NoNewline) { Write-Host $Text -NoNewline -ForegroundColor $Color } else { Write-Host $Text -ForegroundColor $Color }
}

function Get-PcaWidth { $w = 100; try { $w = $Host.UI.RawUI.WindowSize.Width } catch { }; if ($w -lt 60) { $w = 100 }; if ($null -ne $script:PcaSink) { $w = 110 }; $w }

# Word-wraps $Text to the window, indented.
function Out-PcaWrap([string]$Text, [string]$Color = 'Gray', [int]$Indent = 4) {
    $max = [Math]::Max(40, (Get-PcaWidth) - $Indent - 2)
    $line = ''
    foreach ($word in ($Text -split ' ')) {
        if ($line.Length -gt 0 -and $line.Length + 1 + $word.Length -gt $max) { Out-Pca ((' ' * $Indent) + $line) $Color; $line = $word }
        elseif ($line.Length -gt 0) { $line += ' ' + $word } else { $line = $word }
    }
    if ($line) { Out-Pca ((' ' * $Indent) + $line) $Color }
}

function Out-PcaTitle([string]$Title) {
    Out-Pca ''
    Out-Pca "  $Title" 'Cyan'
    Out-Pca ('  ' + ('-' * [Math]::Min(76, $Title.Length + 2))) 'DarkGray'
}

function Get-PcaSummary($A) {
    $b = @($A.Crashes | Where-Object { $_.Kind -eq 'BlueScreen' }).Count; $l = @($A.Crashes | Where-Object { $_.Kind -eq 'LiveKernelEvent' }).Count; $s = @($A.Crashes | Where-Object { $_.Kind -eq 'UnexpectedShutdown' }).Count
    if ($b + $l + $s -eq 0) { return 'No blue screens, live kernel events or unexpected shutdowns are on record.' }
    $parts = @(); if ($b) { $parts += Get-PcaPlural $b 'blue screen' }; if ($l) { $parts += Get-PcaPlural $l 'live kernel event' }; if ($s) { $parts += Get-PcaPlural $s 'unexpected shutdown' }
    $since = ($A.Crashes | Measure-Object -Property Time -Minimum).Minimum
    $text = ($parts -join ', ') + ' since ' + $since.ToString('d MMM yyyy') + '.'
    $main = $null
    foreach ($g in $A.Groups) { if (-not $g.IsUnknown -and -not $g.IsMs -and $g.Bsod -gt 0) { $main = $g; break } }
    if (-not $main) { foreach ($g in $A.Groups) { if (-not $g.IsUnknown) { $main = $g; break } } }
    if ($main) { $text += $(if ($main.IsHardware) { ' Main suspect: hardware.' } else { " Main suspect: $($main.Key)." }) }
    $text
}

# "maker, what it is, version x, file date y" for a driver file (skips what isn't known).
function Get-PcaFileBits($f, [bool]$Full) {
    $l = New-Object System.Collections.Generic.List[string]
    if ($f.Company) { $l.Add($f.Company) } elseif ($Full -and $f.KnownVendor) { $l.Add($f.KnownVendor) }
    if ($Full) { if ($f.Description) { $l.Add($f.Description) } elseif ($f.KnownAs) { $l.Add($f.KnownAs) } }
    if ($f.Version) { $l.Add('version ' + $f.Version) }
    if ($f.Date) { $l.Add('file date ' + $f.Date.ToString('yyyy-MM-dd')) }
    if (-not $f.Found) { $l.Add($(if ($Full) { 'file not on this PC' } else { 'not on this PC' })) }
    $l -join ', '
}

function Out-PcaVerdicts($A) {
    Out-PcaTitle 'Verdicts'
    if (-not $A.Groups.Count) { Out-Pca '    Nothing to blame: no blue screens or live kernel events are on record.' 'Green' }
    foreach ($g in $A.Groups) {
        $tag = if ($g.IsHardware) { 'HARDWARE' } elseif ($g.IsUnknown) { 'NOT KNOWN' } elseif ($g.IsMs) { 'WINDOWS' } elseif ($g.Crashes.Count -gt 1) { 'REPEAT OFFENDER' } else { 'SUSPECT' }
        Out-Pca '  ' -NoNewline
        Out-Pca "[$tag] " $g.Tone -NoNewline
        Out-Pca $g.Headline 'White'
        if ($g.File) {
            $f = $g.File
            $bits = Get-PcaFileBits $f $false
            if ($bits) { Out-Pca ('    ' + $bits) 'DarkGray' }
        }
        Out-PcaWrap $g.Verdict 'Gray'
        $codes = @($g.Crashes | Where-Object { $null -ne $_.Code } | Group-Object Code | Sort-Object Count -Descending | ForEach-Object { Get-PcaCodeName $_.Group[0].Code })
        Out-Pca ('    Stop codes: ' + $(if ($codes) { $codes -join ', ' } else { '-' })) 'DarkGray'
        Out-Pca ''
    }
    $shut = @($A.Crashes | Where-Object { $_.Kind -eq 'UnexpectedShutdown' })
    if ($shut.Count) {
        $button = @($shut | Where-Object { $_.PowerButton }).Count
        Out-Pca '  ' -NoNewline; Out-Pca '[POWER] ' 'Cyan' -NoNewline; Out-Pca "Unexpected shutdowns ($($shut.Count))" 'White'
        Out-PcaWrap "$(Get-PcaPlural $shut.Count 'time') Windows started again without shutting down and without a blue screen$(if ($button) { " ($button with the power button held)" }). That's a power cut, a PC that froze and was reset, or the power button. Check the power supply, cables or UPS and temperatures; if the PC froze first, that points at hardware or the graphics driver." 'Gray'
        Out-Pca ('    Last: ' + ((@($shut | Select-Object -First 6) | ForEach-Object { $_.Time.ToString('yyyy-MM-dd HH:mm') }) -join ', ')) 'DarkGray'
    }
}

function Get-PcaRows($A) { @($A.Crashes | Where-Object { $_.Kind -ne 'UnexpectedShutdown' }) + @($A.Crashes | Where-Object { $_.Kind -eq 'UnexpectedShutdown' }) }

function Out-PcaList($A, [int]$Max = 0) {
    $rows = Get-PcaRows $A
    Out-PcaTitle "Every crash, newest first ($($rows.Count))"
    if (-not $rows.Count) { Out-Pca '    None.' 'DarkGray'; return }
    $w = Get-PcaWidth
    $n = 0
    foreach ($c in $rows) {
        $n++
        if ($Max -gt 0 -and $n -gt $Max) { Out-Pca "    ... and $($rows.Count - $Max) more" 'DarkGray'; break }
        $culprit = if ($c.Kind -eq 'UnexpectedShutdown') { 'no blue screen' } elseif (-not $c.Culprit) { 'driver not known' } elseif ($c.Culprit -eq 'Hardware') { 'hardware error' } else { $c.Culprit }
        $color = if ($c.Kind -eq 'UnexpectedShutdown') { 'DarkCyan' } elseif ($c.Certainty -eq 'Certain' -or $c.Certainty -eq 'Hardware') { 'Red' } elseif ($c.Certainty -eq 'Likely') { 'Yellow' } else { 'Gray' }
        $kind = switch ($c.Kind) { 'BlueScreen' { 'BSOD' } 'LiveKernelEvent' { 'LIVE' } default { 'OFF ' } }
        Out-Pca ('  {0,4}  ' -f $n) 'DarkGray' -NoNewline
        Out-Pca ($c.Time.ToString('yyyy-MM-dd HH:mm') + '  ') 'Gray' -NoNewline
        Out-Pca ($kind + '  ') 'DarkGray' -NoNewline
        $name = Get-PcaCrashName $c
        $nameW = [Math]::Max(20, [Math]::Min(42, $w - 60))
        if ($name.Length -gt $nameW) { $name = $name.Substring(0, $nameW - 1) + '~' }
        Out-Pca ($name.PadRight($nameW) + '  ') 'White' -NoNewline
        Out-Pca $culprit $color
    }
}

function Out-PcaCrash($c) {
    Out-PcaTitle "$(Get-PcaKindText $c): $(Get-PcaCrashName $c)"
    Out-Pca ('    ' + $(if ($null -ne $c.Code) { (Format-PcaCode $c.Code) + '  ' } else { '' }) + $c.Time.ToString('dddd d MMMM yyyy, HH:mm')) 'DarkGray'
    Out-PcaWrap (Get-PcaMeaning $c) 'Gray'
    if ($c.Kind -ne 'UnexpectedShutdown') {
        Out-Pca ''
        $name = if (-not $c.Culprit) { 'not known' } elseif ($c.Culprit -eq 'Hardware') { 'hardware' } else { $c.Culprit }
        Out-Pca '    Caused by: ' 'DarkGray' -NoNewline
        Out-Pca $name $(if ($c.Culprit) { 'Yellow' } else { 'DarkGray' }) -NoNewline
        Out-Pca "  ($($c.Certainty.ToLowerInvariant()))" 'DarkGray'
        Out-PcaWrap $c.Why 'Gray' 6
        if ($c.Culprit -and $c.Culprit -ne 'Hardware') {
            $f = Get-PcaDriverFile $c.Culprit
            $bits = Get-PcaFileBits $f $true
            if ($bits) { Out-PcaWrap $bits 'Gray' 6 }
            if ($f.Path) { Out-Pca "      $($f.Path)" 'DarkGray' }
            if ($f.IsMs -or (Test-PcaCore $c.Culprit)) { Out-PcaWrap 'This is a Microsoft driver. They are rarely the real cause: something else usually handed it bad data.' 'Cyan' 6 }
        }
        if ($c.AlsoOnStack.Count) { Out-Pca ('      Also on the stack: ' + ($c.AlsoOnStack -join ', ')) 'DarkGray' }
    }
    if (@($c.Params | Where-Object { $null -ne $_ }).Count) {
        Out-Pca ''
        Out-Pca '    Parameters' 'DarkGray'
        for ($k = 0; $k -lt 4; $k++) {
            $v = $c.Params[$k]
            $txt = if ($null -eq $v) { 'hidden by Windows' } else { Format-PcaHex $v 16 }
            if ($null -ne $v -and $c.Dump -and $c.Dump.Info) { $d = Find-PcaDriverAt $c.Dump.Info $v; if ($d) { $txt += "   $($d.Name)+$(Format-PcaHex ($v - $d.Base))" } }
            Out-Pca "      $($k + 1)  $txt" 'Gray'
        }
    }
    Out-Pca ''
    Out-Pca '    Recorded in' 'DarkGray'
    foreach ($s in $c.Sources) { Out-Pca "      $($script:PcaDot) $s" 'Gray' }
    if ($c.DumpPath) { Out-Pca "      $($c.DumpPath)" 'DarkGray' }
    if ($c.Dump -and $c.Dump.Info) {
        foreach ($n in $c.Dump.Info.Notes) { Out-PcaWrap $n 'DarkGray' 6 }
        if ($c.Dump.Info.Drivers.Count) {
            $others = @($c.Dump.Info.Drivers | Where-Object { -not (Test-PcaWindowsDriver $_.Name) } | ForEach-Object { $_.Name })
            Out-Pca "    Loaded drivers: $($c.Dump.Info.Drivers.Count), $($others.Count) not from Microsoft" 'DarkGray'
            if ($others.Count) { Out-PcaWrap ($others -join ', ') 'Gray' 6 }
        }
    }
}

function Out-PcaDrivers($A) {
    $seen = @{}
    foreach ($c in $A.Crashes) {
        if (-not $c.Dump -or -not $c.Dump.Info) { continue }
        foreach ($d in $c.Dump.Info.Drivers) {
            $k = $d.Name.ToLowerInvariant()
            if (-not $seen.ContainsKey($k)) { $seen[$k] = [pscustomobject]@{ Name = $d.Name; Crashes = 0; Blamed = 0 } }
            $seen[$k].Crashes++
            if ($c.Culprit -eq $d.Name) { $seen[$k].Blamed++ }
        }
    }
    $rows = @($seen.Values | Where-Object { -not (Test-PcaWindowsDriver $_.Name) } | Sort-Object @{ Expression = 'Blamed'; Descending = $true }, Name)
    Out-PcaTitle "Drivers in the minidumps that aren't Microsoft's ($($rows.Count))"
    if (-not $rows.Count) { Out-Pca $(if ($seen.Count) { '    All of them are Microsoft''s.' } else { '    No minidump with a driver list was read.' }) 'DarkGray'; return }
    foreach ($r in $rows) {
        $f = Get-PcaDriverFile $r.Name
        $who = if ($f.Company) { $f.Company } elseif ($f.KnownVendor) { $f.KnownVendor } else { '?' }
        Out-Pca ('    {0,-24} ' -f $r.Name) $(if ($r.Blamed) { 'Yellow' } else { 'White' }) -NoNewline
        Out-Pca ('{0,-28} {1,-18} {2}' -f $who, "$($f.Version)", $(if ($f.Date) { $f.Date.ToString('yyyy-MM-dd') } elseif (-not $f.Found) { 'not on this PC' } else { '' })) 'Gray' -NoNewline
        Out-Pca $(if ($r.Blamed) { "  blamed in $($r.Blamed) of $($r.Crashes)" } else { "  in $($r.Crashes) dump(s)" }) 'DarkGray'
    }
}

function Out-PcaNotes($A) {
    $x = $A.Inputs
    if (-not $x.Elevated) {
        Out-Pca ''
        Out-Pca '  Not running as administrator: ' 'Yellow' -NoNewline
        Out-Pca 'only the event logs and WER folder names were read.' 'Gray'
        $need = if ($x.NeedsAdmin.Count) { $x.NeedsAdmin -join '; ' } else { 'Minidumps in C:\Windows\Minidump and the WER report files' }
        Out-PcaWrap "Needs admin: $need." 'DarkGray'
    } elseif ($x.NeedsAdmin.Count) { Out-PcaWrap ('Could not read: ' + ($x.NeedsAdmin -join '; ')) 'DarkGray' }
    foreach ($n in $x.Notes) { Out-PcaWrap $n 'DarkGray' }
}

function Get-PcaReportText($A) {
    $script:PcaSink = New-Object System.Text.StringBuilder
    try {
        Out-Pca "pxd Crash Analyzer $($script:PcaVersion) (CLI)  -  report made $($A.At.ToString('yyyy-MM-dd HH:mm'))"
        Out-Pca $(if ($A.Inputs.Elevated) { 'Read as administrator: minidumps and WER files included.' } else { 'Read without administrator rights: event logs and WER folder names only (minidumps need admin).' })
        Out-Pca ''
        Out-Pca (Get-PcaSummary $A)
        Out-PcaVerdicts $A
        $rows = @($A.Crashes | Where-Object { $_.Kind -ne 'UnexpectedShutdown' })
        Out-PcaTitle 'Every blue screen and live kernel event, newest first'
        if (-not $rows.Count) { Out-Pca '    None.' 'DarkGray' }
        foreach ($c in $rows) { Out-PcaCrash $c }
        Out-PcaDrivers $A
        Out-PcaNotes $A
        $script:PcaSink.ToString()
    } finally { $script:PcaSink = $null }
}

# ======================================================================================
#  Console
# ======================================================================================

function Read-PcaKey([string]$Prompt) {
    $k = Read-Host $Prompt
    if ($null -eq $k) { $script:PcaEof = $true; return 'q' }   # piped input ran out
    $k.Trim()
}

function Restart-PcaElevated {
    $self = $PSCommandPath
    $exe = (Get-Process -Id $PID).Path
    $set = if ($script:PcaInMemory) { "`$env:PXD_INMEMORY='1'; " } else { '' }   # the elevated window doesn't inherit this environment
    $arg = if ($self) { "-NoExit -ExecutionPolicy Bypass -Command `"$set& '$self'`"" }
    else { "-NoExit -ExecutionPolicy Bypass -Command `"$set& ([scriptblock]::Create((irm $($script:PcaUrl))))`"" }
    try { Start-Process -FilePath $exe -ArgumentList $arg -Verb RunAs -ErrorAction Stop; $true } catch { Write-Host '  Not elevated (the prompt was cancelled).' -ForegroundColor Yellow; $false }
}

function Save-PcaReport($A) {
    $desk = [Environment]::GetFolderPath('Desktop'); if (-not $desk) { $desk = $env:TEMP }
    $def = Join-Path $desk ('crash-report-' + (Get-Date).ToString('yyyyMMdd-HHmm') + '.txt')
    $p = Read-PcaKey "  Save the report to [$def]"
    if ($script:PcaEof) { return }
    if (-not $p) { $p = $def }
    try { [IO.File]::WriteAllText($p, (Get-PcaReportText $A)); Write-Host "  Saved: $p" -ForegroundColor Green } catch { Write-Host "  Couldn't save: $($_.Exception.Message)" -ForegroundColor Yellow }
}

function Show-PcaMain($A) {
    Out-Pca ''
    Out-PcaWrap (Get-PcaSummary $A) 'White' 2
    Out-PcaVerdicts $A
    Out-PcaList $A 40
    Out-PcaNotes $A
}

function Start-PcaConsole {
    if ($script:PcaInMemory) { Write-Host '  In-memory: nothing is saved on this PC unless you save a report (S).' -ForegroundColor DarkGray }
    $a = Invoke-PcaAnalysis (Read-PcaAll)
    if ($List) { Show-PcaMain $a; return }
    Show-PcaMain $a
    while (-not $script:PcaEof) {
        $rows = Get-PcaRows $a
        Write-Host ''
        Write-Host "  Number to open a crash   D drivers   V verdicts   L list   S save report   F refresh" -ForegroundColor DarkGray
        Write-Host "  $(if (-not $a.Inputs.Elevated) { 'A restart as administrator (reads the minidumps)   ' })Q quit" -ForegroundColor DarkGray
        $k = Read-PcaKey '  Choose'
        $n = 0
        if ([int]::TryParse($k, [ref]$n)) {
            if ($n -ge 1 -and $n -le $rows.Count) { Out-PcaCrash $rows[$n - 1] } else { Write-Host "  There's no $n." -ForegroundColor Yellow }
            continue
        }
        switch -Regex ($k) {
            '^(?i)q$' { return }
            '^$' { return }
            '^(?i)d$' { Out-PcaDrivers $a; break }
            '^(?i)v$' { Out-PcaVerdicts $a; break }
            '^(?i)l$' { Out-PcaList $a; break }
            '^(?i)s$' { Save-PcaReport $a; break }
            '^(?i)f$' { $a = Invoke-PcaAnalysis (Read-PcaAll); Show-PcaMain $a; break }
            '^(?i)a$' { if (-not (Test-PcaAdmin) -and (Restart-PcaElevated)) { Write-Host '  Opened an elevated window; this one can be closed.' -ForegroundColor Green }; break }
            default { Write-Host "  Type a number or one of the letters." -ForegroundColor Yellow }
        }
    }
}

# ---- PD header ---------------------------------------------------------------------------------------------------
# The pxd logo beside the tool's name, shown when a pxdtek CLI tool starts. The master copy is cli/PdHeader.ps1 in the
# pxdtek repo; each tool carries a copy (they run through irm | iex, so they can't load it). tools/sync-header.ps1
# copies it into them.
# Ten drawings of the logo, from tools/pdlogos.mjs: solid blocks, braille dots, shades and plain ASCII, tilted like the
# logo or upright, the pxd in white and the ring in cyan. They're stored as gzip + base64 so this stays ASCII and
# irm | iex never trips on encoding. Each time, one is picked at random from those that fit the window (braille only
# in Windows Terminal or VS Code, whose fonts have the dots); a window too narrow for any gets a one-line header.
# Nothing is kept between runs: under irm | iex the script scope is the caller's own session.

# A random logo no wider than $Room (@{ Style; Width; Text = lines; Color = lines }), or $null if none fits.
function Get-PdLogo([int]$Room = [int]::MaxValue) {
    $logos = @(
        'H4sIAAAAAAACCqUa22ocN/RdXyFY9mWWNbETQlhYGNj5h3lu6R/0PUyaoR4TSrC3hAbTei4heS002C5pvf+iLym6novOrA0dhD2rc9HR0blIR/O9'
        'fn6mT18qHR7zoXWtc62ZaR5qMRVQBXyNHsqnC/gJW9MnYnf2FfBFXODS+R8WX+kZvmlCHRojUUEHl0U7ZnjKAFOYBqnNvmjEkoyoKWGm6i6NlcFz'
        '8gwUx+/YKsKcVMaZzRZJ0WBlKK61qA42W6bAsCItUQRq8lLFRW/zWYrIYC5c3bkRNNFiG6qnJkMm+JGEGL/UYDUT4Y49KvXiMes6whjAwWrXrezf'
        'TA8OaiFKS5Q1wDm4rnXtcSICJdQeEEfQgFDXiHPiAAgYAniAAHCNwQ5hByyTBABPs6SMMRwQMl0hDUu0aG0oFNZNWtDX6nv9/KU+faVyG2ofi6Qt'
        'jqTzsRQH0y6PvFoMpjSSzmNTv3lq9G1pZG2fFokxCfaoTpOY3OY+PBfx4FdLojIbj0isheDMorOmtEHWTAgeZ3mIF7E1kqjJQhwL86LILBlTc/EM'
        'GqpUOfZz9TY4ZuOgLSzdU6J3ky33EyP5bCg/Es21npsZi+bI+bpZG22IOws+K0X/hkX/ufifZwCfAlIEysN8ilACNMazY1mifkKmSJE8zxYkquss'
        'Y/BYn14QUkTIEgdNLek/i/FZesnyC8ogmbRiFuHznssk9SPZRMw2mq6nJAe2hizVoZwzk3XOXuDduxDOj8FQ1nkSrbiR5kzoLojHeMxV8nKMq8SU'
        '0eVBu8Uk+CcKfHwYEsqUzvak+XCtlkkaPUOAtoL8CMHTrWJE+DSBBmzEPbSiS8ZViPEEh5Z7pW4JO/qOkkMJ9NdsU6gAkXqzClGBh4la6ZqFBp26'
        'NYsYqqbOH4iTUEg8GFKFKb5WP+izl/r0BUzKjI2ZsjbE9GOhn0x/a/pr01+Y/sL1ujczfTPDrQV7bDP29nf/DrvMeDDTF236j2a8NYPbdk1fKY52'
        'Y/5mpoMZftYOd/qstJn+Mf1bzKq3pOOD6Q+2Wc53TpjfzPRFmfFPM5zjSbVmaLTjeu7QOngf783wszLjPWB/NdOD6X83/TeLNt6b6eBl+9MMB9Pf'
        'uB/DORBZ9Pf+zbK1f6fPZvrVo5v+jU4k/X2U4d4hN0GG6eDE6j9GbN/dnyttxm9maKMG78x0a9tw51gzrQw3Vq1W8BbG+CWsFSi5N/2NCgrr7yyy'
        'HcTpkCA9mP5tWH0r3LXtmT55w0jLhc3iDbImS3GRNYSRHxV9IrLHEmkLUNdi4q/DwZGme8hmOMmn4x6AiDPjk2YCcYSYfIPXIdcGKfKEHQXnORZm'
        'SvqRXuqkF5osUY78QZ8906enCnlR75bFNbtkrZm8a9p1ta6ZjMJM/5rhxnZOrfJW9AdYobWrv61p2PUc/7KO61DeY0MZvjpTP0S3siQWcXoAeb5a'
        'Max7HRxzb/TOAcx0p6I39s6ZroO5TfdmeO/Divt78OHCjPfKjIfgen7AwNjR3sS5meGgXFA4TwNa73kw/R8o8NhhrJ1bzPGLCxXW085JYBz+Cb7g'
        'fPTWhqTpHVG302pcAWvqH50wV65de42r3PJhg+ytHtt8sPgd21pmhhuLJ2pHE1OtoRNwkwWzfWcYHNcpoohpAwsGiKzvR/38Ba0L+Ox/yZqisD1q'
        'V1nD0EiJyK7oUHuX/RmB49MxXITeIRQV+/f5TvEyYnXmw2XCizuSvYC+n6vF7kPdYC/QhQHcGO5/B9KHIX23JNo+ahlt//a8+nmpPDrXA5L5Ek9U'
        'o4lfAZsrwobJeYlYJrk6oqnE5BKku0IYWBVRrqsgEZ4M0iNdoUwXdOnp0knbzT0eTeOlQ1aC1yjDR0MRQ+S6AGxkiJmHdIw/8pD/71VPcVj3VO6B'
        'zsr6v+90byp1V9mJ3wMrColJtPLg/CzutgL0mIqAj5z27bgOK2RPVe0o4x0/6VeAUtf1zrcw1I6jIJBraQ+QUIC/Hw5Gr6K0njEvxErn8p18Kg88'
        'dvKp3Ss8P7VXeLF2lHcFKzm/xswkXqvv9PNn7JR+sllvt+vNSexbF4titd1uNtvtqlgWa9d/Uiy2J0BTlIvtonAkxXJDhjopy43eLAulT5YrAtku'
        'lmW51FqvlidKU+CiXBXboizXDqy2y8htvSo2a0eli7K0/5ZbVRQOuFmURVGul45qXZaFlbAoAnhThv7l2qItvJhFEZgXpcNalutNsVrHuS23QTLL'
        'blusygWWcrWMs7IzWWw1BSZ9bMryhMCcPoIaF8s10lZUY6b5RdD8zCrBqoKri0Zg7aQijhwth/m/N/LKWmTFDHUHm/RKCfv6XZ38P3kmdt3o/VXc'
        'I3mGMWoANfa24LLJpxLzdAAg7pok2wWBsu17BVt+Nj3Qx47DquShu4rAKuyAx9wvrZKtkb041adnUj3jaGmsk+9yoIVejCEgyjxnKmldVuJpJeRm'
        'hpYMIlFB48UkAZ3UvJuZYVghTbPyeiOx1Tq/GejUPLNHIJ1Y7eryiyBEn9ZNYCGtTTvLRipGtrmmjq/YjPY7uew5s+hHbtYk22mES8VOKF1S9WSF'
        '06c8rEAIlwCa3AHXFLOu2XGtZo/i9Xv0t8YAqDXOXFWkCiNDm/mtNK9VhJEzNH4hEsQjQqh8DrUmc6E1y+zmnWAo/+7qHq/0q/kFcsd0W5NQqbrX'
        'hwLf5KoVva+nHVyFLVb/Dqb/EOChYvDJv6tQBrT4h1QHtdUG0/8deoHHjatHpCrYR1dVOCR5bNnBvt8EUYfWjBdAO76BMmAYPFQ5Yu0SC2wHfmvf'
        'hyZVZfwk7VhhKDKfT2b8CYj7d74E6CqMttry2SEhTU0HBeNDeeM61ja+hYpK/H2N2oWKk32vjjmQ4ndVzBGo/RAYMzjEkpsRMl1iaZgfs0DU7T+D'
        'eJZdSOF0qIRb1qNN/s6MZ+3sG4fZ5H7km4YsFbCvp0i2Jxkf3TU5KilZiMG+kb6IIp9b8e8LaE5t8rukjpGTGgseuBU+X0Azn0mEOPnlvWQw+PoL'
        'E8XdB75WF78f6GY+FhC+F5hdyvz7gMe/Cjh+w0/MVuVm2EgQfusvfg0m3gxLF/0zZ344nKPjQnL3WIx31QBa2McODfX7mmQ/el8gQOtYaRCyWbo2'
        '0K6GWmvIleR6QDjsZyf6Gdi8Bo99gQHQ/wA6C83pCCsAAA=='
    ) -join ''
    $all = @()
    try {
        $gz = New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(, [Convert]::FromBase64String($logos))), ([IO.Compression.CompressionMode]::Decompress))
        $body = (New-Object IO.StreamReader($gz, [Text.Encoding]::UTF8)).ReadToEnd()
        foreach ($chunk in ($body -split "`n~`n")) {
            $l = $chunk -split "`n"
            $head = $l[0] -split ' '
            $n = [int]$head[2]
            $all += @{ Style = $head[0]; Width = [int]$head[1]; Text = $l[1..$n]; Color = $l[($n + 1)..(2 * $n)] }
        }
    } catch { return $null }
    $dots = [bool]($env:WT_SESSION -or $env:TERM_PROGRAM -eq 'vscode')
    $fit = @($all | Where-Object { ($dots -or $_.Style -ne 'd') -and $_.Width -le $Room })
    if (-not $fit.Count) { return $null }
    $fit[(Get-Random -Maximum $fit.Count)]
}

# Line $Row of a logo in its colours (W the pxd, C the ring, D its faint edge), no newline; -Pad fills it to the
# logo's width. A row past the logo's end writes only the padding.
function Write-PdLogoLine($Logo, [int]$Row, [switch]$Pad) {
    $line = ''; $mask = ''
    if ($Row -ge 0 -and $Row -lt $Logo.Text.Count) { $line = [string]$Logo.Text[$Row]; $mask = [string]$Logo.Color[$Row] }
    $colors = @{ 'W' = 'White'; 'C' = 'Cyan'; 'D' = 'DarkCyan' }
    # one colour run at a time; spaces join whichever run they're in
    $run = ''; $col = 'Cyan'
    for ($k = 0; $k -lt $line.Length; $k++) {
        $c = $col
        if ($line[$k] -ne ' ' -and $k -lt $mask.Length -and $colors.ContainsKey([string]$mask[$k])) { $c = $colors[[string]$mask[$k]] }
        if ($c -ne $col -and $run) { Write-Host $run -NoNewline -ForegroundColor $col; $run = '' }
        $col = $c; $run += $line[$k]
    }
    if ($run) { Write-Host $run -NoNewline -ForegroundColor $col }
    if ($Pad -and $line.Length -lt $Logo.Width) { Write-Host (' ' * ($Logo.Width - $line.Length)) -NoNewline }
}

function Show-PdHeader {
    param([string]$Name, [string]$Version = '', [string[]]$About = @(), [string]$Command = '')
    $text = New-Object System.Collections.Generic.List[object]
    $text.Add(@($Name, 'White'))
    $text.Add(@(((@($Version, 'pxdtek.com') | Where-Object { $_ }) -join '  -  '), 'DarkGray'))
    if ($About) { $text.Add(@('', 'Gray')); foreach ($a in $About) { $text.Add(@($a, 'Gray')) } }
    if ($Command) { $text.Add(@('', 'Gray')); $text.Add(@($Command, 'DarkCyan')) }
    $textWidth = ($text | ForEach-Object { $_[0].Length } | Measure-Object -Maximum).Maximum

    $w = 0
    try { $w = $Host.UI.RawUI.WindowSize.Width } catch {}
    $logo = Get-PdLogo $(if ($w -gt 0) { $w - $textWidth - 7 } else { [int]::MaxValue })

    Write-Host ''
    if (-not $logo) {
        Write-Host '  (pd) ' -NoNewline -ForegroundColor Cyan
        Write-Host $Name -NoNewline -ForegroundColor White
        Write-Host $(if ($Version) { "  $Version" } else { '' }) -ForegroundColor DarkGray
        Write-Host ''
        return
    }
    $rows = $logo.Text.Count
    $top = [Math]::Max(0, [Math]::Floor(($rows - $text.Count) / 2))
    for ($i = 0; $i -lt [Math]::Max($rows, $top + $text.Count); $i++) {
        $j = $i - $top
        $say = $j -ge 0 -and $j -lt $text.Count -and $text[$j][0]
        Write-Host '  ' -NoNewline
        Write-PdLogoLine $logo $i -Pad:$say
        if ($say) { Write-Host ('    ' + $text[$j][0]) -NoNewline -ForegroundColor $text[$j][1] }
        Write-Host ''
    }
    Write-Host ''
}
# ---- end of PD header --------------------------------------------------------------------------------------------

# ======================================================================================
#  Entry
# ======================================================================================

if ($env:OS -ne 'Windows_NT') { Write-Host 'pxd Crash Analyzer reads Windows crash records, so it runs on Windows only.' -ForegroundColor Yellow; return }

Show-PdHeader -Name 'Crash Analyzer' -Version '1.0.0' -Command 'irm pxdtek.com/ca|iex'

if ($Report) {
    $a = Invoke-PcaAnalysis (Read-PcaAll)
    [IO.File]::WriteAllText($Report, (Get-PcaReportText $a))
    Write-Host "  Report written: $Report" -ForegroundColor Green
    return
}

Start-PcaConsole
