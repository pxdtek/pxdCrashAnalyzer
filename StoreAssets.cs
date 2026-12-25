using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;

namespace pxdCrashAnalyzer;

/// <summary>--store-assets DIR: the MSIX logos (Square44x44, Square150x150, Wide310x150, StoreLogo, target sizes).</summary>
public static class StoreAssets
{
    public static void WriteLogos(string dir)
    {
        Directory.CreateDirectory(dir);
        foreach (var scale in new[] { 100, 200 })
        {
            var k = scale / 100.0;
            Save(Icon((int)(44 * k), 0.92), dir, $"Square44x44Logo.scale-{scale}.png");
            Save(Icon((int)(150 * k), 0.62), dir, $"Square150x150Logo.scale-{scale}.png");
            Save(Wide((int)(310 * k), (int)(150 * k)), dir, $"Wide310x150Logo.scale-{scale}.png");
            Save(Icon((int)(50 * k), 1.0), dir, $"StoreLogo.scale-{scale}.png");
        }

        foreach (var t in new[] { 16, 24, 32, 48, 256 })
        {
            Save(Icon(t, 1.0), dir, $"Square44x44Logo.targetsize-{t}.png");
            Save(Icon(t, 1.0), dir, $"Square44x44Logo.targetsize-{t}_altform-unplated.png");
        }
    }

    private static Control Icon(int size, double fill)
    {
        var inner = Math.Max(8, (int)Math.Round(size * fill));
        return new Grid
        {
            Width = size, Height = size, Background = Brushes.Transparent,
            Children = { new Border { Width = inner, Height = inner, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Child = BrandIcon.Build(inner) } },
        };
    }

    private static Control Wide(int w, int h) => new Grid
    {
        Width = w, Height = h, Background = Brushes.Transparent,
        Children =
        {
            new StackPanel
            {
                Orientation = Orientation.Horizontal, Spacing = h * 0.08, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                Children =
                {
                    new Border { Width = h * 0.5, Height = h * 0.5, Child = BrandIcon.Build(h * 0.5) },
                    new TextBlock { Text = "pxd Crash Analyzer", FontSize = h * 0.13, FontWeight = FontWeight.Bold, Foreground = Brushes.White, VerticalAlignment = VerticalAlignment.Center },
                },
            },
        },
    };

    private static void Save(Control c, string dir, string name)
    {
        var size = new Size(c.Width, c.Height);
        c.Measure(size);
        c.Arrange(new Rect(size));
        using var bmp = new RenderTargetBitmap(new PixelSize((int)c.Width, (int)c.Height), new Vector(96, 96));
        bmp.Render(c);
        bmp.Save(Path.Combine(dir, name), new PngBitmapEncoderOptions());
    }
}
