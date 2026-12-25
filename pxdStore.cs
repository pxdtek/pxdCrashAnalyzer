// pxd App Standard: the Microsoft Store edition and the donate link, for the free pxd apps (copied unchanged).
// - pxdStore.IsPackaged: this copy runs as an MSIX package (from the Store). Store rules differ: the Store updates the
//   app (never the app itself), the install folder is locked, and starting at sign-in goes through the package's
//   StartupTask instead of the Run key.
// - pxdStore.StartsAtSignIn / SetStartAtSignIn: that StartupTask. Only in builds made with -p:StoreBuild=true.
// - pxdStore.Donate: opens ko-fi.com/pxdtek in the browser. Nothing in any app is locked or unlocked by it.

using System.Diagnostics;
using System.Runtime.InteropServices;

namespace pxdStandard;

public static class pxdStore
{
    public const string DonateUrl = "https://ko-fi.com/pxdtek";
    public const string DonateLabel = "♥ Support pxd";
    public const string DonateNote = "This app is free, with every feature included. If you'd like to say thanks, this opens ko-fi.com/pxdtek in your browser.";

    private const int AppModelErrorNoPackage = 15700;
    private const int ErrorInsufficientBuffer = 122;
    private static readonly Lazy<bool> Packaged = new(Check);

    /// <summary>For self-tests: true shows the Store edition's windows in an ordinary build.</summary>
    public static bool? Pretend { get; set; }

    public static bool IsPackaged => Pretend ?? Packaged.Value;

    /// <summary>Opens the donation page. False when no browser could be started.</summary>
    public static bool Donate()
    {
        try
        {
            if (OperatingSystem.IsWindows()) Process.Start(new ProcessStartInfo(DonateUrl) { UseShellExecute = true })?.Dispose();
            else Process.Start(new ProcessStartInfo(OperatingSystem.IsMacOS() ? "open" : "xdg-open") { ArgumentList = { DonateUrl }, UseShellExecute = false })?.Dispose();
            return true;
        }
        catch
        {
            return false;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetCurrentPackageFullName(ref int length, char[]? name);

    private static bool Check()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 2)) return false;
        try
        {
            var length = 0;
            var rc = GetCurrentPackageFullName(ref length, null);
            return rc != AppModelErrorNoPackage && rc is ErrorInsufficientBuffer or 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Whether Windows starts the package at sign-in. The task's id in the manifest is the app's name + "Startup".</summary>
    public static bool StartsAtSignIn(string appId)
    {
#if STORE_BUILD
        try
        {
            var task = Task.Run(async () => await Windows.ApplicationModel.StartupTask.GetAsync(appId + "Startup")).GetAwaiter().GetResult();
            return task.State is Windows.ApplicationModel.StartupTaskState.Enabled or Windows.ApplicationModel.StartupTaskState.EnabledByPolicy;
        }
        catch
        {
            return false;
        }
#else
        return false;
#endif
    }

    /// <summary>
    /// Switches it. Throws, saying what to do, when Windows won't: someone who turned it off in Task Manager or Settings
    /// has to turn it on again there. Call it off the UI thread.
    /// </summary>
    public static void SetStartAtSignIn(string appId, bool enabled)
    {
#if STORE_BUILD
        var task = Task.Run(async () => await Windows.ApplicationModel.StartupTask.GetAsync(appId + "Startup")).GetAwaiter().GetResult();
        if (!enabled)
        {
            task.Disable();
            return;
        }
        var state = Task.Run(async () => await task.RequestEnableAsync()).GetAwaiter().GetResult();
        if (state is Windows.ApplicationModel.StartupTaskState.DisabledByUser)
            throw new InvalidOperationException("it was turned off in Windows. Turn it on in Windows Settings › Apps › Startup.");
        if (state is not (Windows.ApplicationModel.StartupTaskState.Enabled or Windows.ApplicationModel.StartupTaskState.EnabledByPolicy))
            throw new InvalidOperationException("Windows doesn't allow it on this PC.");
#else
        throw new InvalidOperationException("only the Microsoft Store edition starts this way.");
#endif
    }
}
