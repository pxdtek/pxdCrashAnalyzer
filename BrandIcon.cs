using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using ShapePath = Avalonia.Controls.Shapes.Path;

namespace pxdCrashAnalyzer;

/// <summary>
/// pxd Crash Analyzer's icon: a screen with the blue-screen ":(" and a neon-yellow magnifier over it, on a
/// crimson-to-rose tile. Drawn from vector shapes so it stays crisp at every size; used for the window and the exe's .ico.
/// </summary>
public static class BrandIcon
{
    public const string TileFrom = "#B80F35";
    public const string TileTo = "#FF4D6D";
    public const string Lens = "#FFE14D";

    public static Control Build(double size)
    {
        var a = new Canvas { Width = 100, Height = 100 };
        IBrush B(string c) => new SolidColorBrush(Color.Parse(c));
        void Stroke(string data, string color, double width, string? fill = null) =>
            a.Children.Add(new ShapePath { Data = Geometry.Parse(data), Stroke = B(color), Fill = fill is null ? null : B(fill), StrokeThickness = width, StrokeLineCap = PenLineCap.Round, StrokeJoin = PenLineJoin.Round });
        void Fill(string data, string color) => a.Children.Add(new ShapePath { Data = Geometry.Parse(data), Fill = B(color) });

        // The screen, its stand and the ":(".
        Stroke("M15,16 H77 Q84,16 84,23 V61 Q84,68 77,68 H15 Q8,68 8,61 V23 Q8,16 15,16 Z", "#FFFFFF", 7, "#40000000");
        Stroke("M46,68 V80 M32,82 H60", "#FFFFFF", 7);
        Fill("M23,31 A4.5,4.5 0 1 1 32,31 A4.5,4.5 0 1 1 23,31 Z", "#FFFFFF");
        Fill("M23,51 A4.5,4.5 0 1 1 32,51 A4.5,4.5 0 1 1 23,51 Z", "#FFFFFF");
        Stroke("M51,26 Q38,41 51,56", "#FFFFFF", 6.5);
        // The magnifier: looking into what crashed.
        Stroke("M83,80 L93,90", Lens, 10);
        Stroke("M58,67 A14,14 0 1 1 86,67 A14,14 0 1 1 58,67 Z", Lens, 7, "#8C0B2A");
        Stroke("M65,63 Q66.5,58.5 71.5,57.5", "#E6FFFFFF", 3.5);
        return Tile(size, TileFrom, TileTo, a, 0.11);
    }
    public static RenderTargetBitmap Render(int size)
    {
        var c = Build(size);
        c.Measure(new Size(size, size));
        c.Arrange(new Rect(0, 0, size, size));
        var bitmap = new RenderTargetBitmap(new PixelSize(size, size), new Vector(96, 96));
        bitmap.Render(c);
        return bitmap;
    }

    public static WindowIcon Window(int size = 64) => new(Render(size));

    /// <summary>Writes a multi-size .ico (PNG entries) for the exe, or a 256 px PNG when the path ends in .png.</summary>
    public static void Write(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        if (path.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
        {
            using var png = File.Create(path);
            Render(256).Save(png, PngBitmapEncoderOptions.Default);
            return;
        }

        int[] sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256];
        var images = sizes.Select(s =>
        {
            using var ms = new MemoryStream();
            Render(s).Save(ms, PngBitmapEncoderOptions.Default);
            return ms.ToArray();
        }).ToList();
        using var w = new BinaryWriter(File.Create(path));
        w.Write((short)0);
        w.Write((short)1);
        w.Write((short)sizes.Length);
        var offset = 6 + 16 * sizes.Length;
        for (var i = 0; i < sizes.Length; i++)
        {
            var b = (byte)(sizes[i] >= 256 ? 0 : sizes[i]);
            w.Write(b);
            w.Write(b);
            w.Write((byte)0);
            w.Write((byte)0);
            w.Write((short)1);
            w.Write((short)32);
            w.Write(images[i].Length);
            w.Write(offset);
            offset += images[i].Length;
        }

        foreach (var img in images) w.Write(img);
    }

    private static Grid Tile(double size, string from, string to, Canvas art, double margin)
    {
        var g = new Grid { Width = size, Height = size };
        g.Children.Add(new Border
        {
            CornerRadius = new CornerRadius(size * 0.22),
            Background = new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops = { new GradientStop(Color.Parse(from), 0), new GradientStop(Color.Parse(to), 1) },
            },
        });
        g.Children.Add(new Viewbox { Margin = new Thickness(size * margin), Child = art });
        return g;
    }
}
