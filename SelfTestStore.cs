using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace pxdCrashAnalyzer;

/// <summary>Self-test of the donate button and of the Microsoft Store edition's window (nothing on screen).</summary>
internal static class SelfTestStore
{
    public static IEnumerable<(string Name, bool Ok, string? Detail)> Run(string dir, Func<Window> make, bool expectTip)
    {
        var plain = Open(make);
        yield return ("Support pxd button, to ko-fi.com/pxdtek", plain.GetVisualDescendants().OfType<Button>().Any(b => b.Name == "DonateButton" && b.IsEffectivelyVisible)
                                                                 && pxdStandard.pxdStore.DonateUrl == "https://ko-fi.com/pxdtek", null);
        plain.Close();

        pxdStandard.pxdStore.Pretend = true;
        try
        {
            var store = Open(make);
            var restart = store.GetVisualDescendants().OfType<Button>().Any(b => b.IsEffectivelyVisible && b.Content as string == "Restart as administrator");
            var tip = store.GetVisualDescendants().OfType<TextBlock>().Any(t => t.IsEffectivelyVisible && t.Text?.Contains("choose Run as administrator") == true);
            yield return ("Store edition: no restart button" + (expectTip ? ", says how to run as administrator" : ""), !restart && (tip || !expectTip), $"restart button {restart}, tip {tip}");
            using var shot = new RenderTargetBitmap(new PixelSize((int)store.ClientSize.Width, (int)store.ClientSize.Height));
            shot.Render(store);
            shot.Save(Path.Combine(dir, "store-window.png"), PngBitmapEncoderOptions.Default);
            store.Close();
        }
        finally
        {
            pxdStandard.pxdStore.Pretend = null;
        }
    }

    private static Window Open(Func<Window> make)
    {
        var w = make();
        w.Show();
        for (var i = 0; i < 3; i++)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }

        return w;
    }
}
