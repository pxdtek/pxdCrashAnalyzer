using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using pxdCrashAnalyzer.Core;

namespace pxdCrashAnalyzer.Views;

/// <summary>
/// The whole app: a sidebar (Verdicts, Blue screens, Live kernel events, Unexpected shutdowns, Drivers), a notice for
/// what needs administrator rights, and the page. Crash pages are a list with the selected crash's details beside it.
/// Built in code, pxd neon theme.
/// </summary>
public sealed class MainWindow : Window
{
    internal static IBrush Brush(string c) => new SolidColorBrush(Color.Parse(c));
    internal static readonly IBrush Muted = Brush("#8A92A6");
    internal static readonly IBrush Good = Brush("#19F58C");
    internal static readonly IBrush Warn = Brush("#F5B14C");
    internal static readonly IBrush Bad = Brush("#F2666A");
    internal static readonly IBrush Info = Brush("#00C8FF");
    internal static readonly IBrush TextB = Brush("#E8EAF0");
    internal static readonly FontFamily Glyphs = new("Segoe Fluent Icons, Segoe MDL2 Assets");
    internal static readonly FontFamily Mono = new("Cascadia Mono, Consolas, monospace");

    private sealed record Page(string Name, string Glyph, string Blurb);

    private static readonly Page[] Pages =
    [
        new("Verdicts", "\uE9D9", "What keeps crashing this PC, and what to do about it."),
        new("Blue screens", "\uE7BA", "Every stop error on record, newest first."),
        new("Live kernel events", "\uE7F4", "Windows saved a dump and carried on: graphics resets (TDR) and similar."),
        new("Unexpected shutdowns", "\uE7E8", "Restarts without a clean shutdown and without a blue screen."),
        new("Drivers", "\uE950", "Drivers loaded in the minidumps, with the file on this PC."),
    ];

    private Analysis? _analysis;
    private IDriverLookup _lookup;
    private readonly bool _elevated;
    private readonly Dictionary<int, Button> _nav = [];
    private readonly Dictionary<int, TextBlock> _navCounts = [];
    private readonly TextBlock _title = new() { FontSize = 22, FontWeight = FontWeight.Bold };
    private readonly TextBlock _subtitle = new() { Classes = { "muted" }, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 0) };
    private readonly Border _notice = new() { Classes = { "notice" }, IsVisible = false, Margin = new Thickness(0, 0, 0, 12) };
    private readonly TextBlock _noticeText = new() { TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
    private readonly Button _noticeAction = new() { Classes = { "primary" }, MinHeight = 28, Padding = new Thickness(12, 2), Margin = new Thickness(8, 0, 0, 0), IsVisible = false };
    private Action? _noticeDo;
    private readonly Border _stage = new();
    private readonly TextBlock _status = new() { Classes = { "muted" }, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
    private readonly ProgressBar _progress = new() { Width = 200, IsIndeterminate = true, IsVisible = false, VerticalAlignment = VerticalAlignment.Center };
    private ListBox _list = NewList();
    private ContentControl _details = new();
    private bool _busy;

    public int CurrentPage { get; private set; }
    public Analysis? Analysis => _analysis;
    public Crash? Selected { get; private set; }
    public int Shown => _list.ItemCount;
    public int Cards { get; private set; }

    public MainWindow() : this(null, null, null)
    {
    }

    /// <param name="analysis">A fixed analysis (self-test, screenshots); null reads this PC.</param>
    public MainWindow(Analysis? analysis, IDriverLookup? lookup, bool? elevated)
    {
        _lookup = lookup ?? new RealDriverLookup();
        _elevated = elevated ?? Elevation.IsElevated;
        Title = "pxd Crash Analyzer";
        Icon = BrandIcon.Window();
        Width = 1240;
        Height = 820;
        MinWidth = 980;
        MinHeight = 600;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var body = new Grid { ColumnDefinitions = new ColumnDefinitions("236,*") };
        body.Children.Add(BuildSidebar());
        var main = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*,Auto"), Margin = new Thickness(22, 16, 22, 10) };
        Grid.SetColumn(main, 1);
        body.Children.Add(main);

        var head = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        head.Children.Add(_title);
        head.Children.Add(_subtitle);
        main.Children.Add(head);

        var ng = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto,Auto") };
        ng.Children.Add(new TextBlock { Text = "\uE7BA", FontFamily = Glyphs, Foreground = Warn, FontSize = 15, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) });
        Grid.SetColumn(_noticeText, 1);
        ng.Children.Add(_noticeText);
        _noticeAction.Click += (_, _) => _noticeDo?.Invoke();
        Grid.SetColumn(_noticeAction, 2);
        ng.Children.Add(_noticeAction);
        var dismiss = new Button { Content = "Dismiss", Classes = { "ghost" }, MinHeight = 28, Padding = new Thickness(10, 2), Margin = new Thickness(8, 0, 0, 0) };
        dismiss.Click += (_, _) => _notice.IsVisible = false;
        Grid.SetColumn(dismiss, 3);
        ng.Children.Add(dismiss);
        _notice.Child = ng;
        Grid.SetRow(_notice, 1);
        main.Children.Add(_notice);

        Grid.SetRow(_stage, 2);
        main.Children.Add(_stage);

        var bar = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), Margin = new Thickness(0, 10, 0, 0) };
        bar.Children.Add(_status);
        Grid.SetColumn(_progress, 1);
        bar.Children.Add(_progress);
        Grid.SetRow(bar, 3);
        main.Children.Add(bar);

        Content = pxdStandard.pxdChrome.Wrap(this, body, Title, BrandIcon.Render(36));
        KeyDown += (_, e) =>
        {
            if (e.Key == Key.F5 && !_busy) _ = LoadAsync();
        };

        if (analysis is not null)
        {
            SetAnalysis(analysis);
        }
        else
        {
            _status.Text = "Reading crash records…";
            Opened += async (_, _) => await LoadAsync();
        }

        ShowPage(0);
    }

    // ---------- Loading ----------

    public async Task LoadAsync()
    {
        _busy = true;
        _progress.IsVisible = true;
        _status.Text = "Reading minidumps, the System log and Windows Error Reporting…";
        try
        {
            var lookup = new RealDriverLookup();
            var a = await Task.Run(() =>
            {
                var x = Sources.ReadAll();
                var r = Analyzer.Build(x, lookup);
                foreach (var g in r.Groups) _ = g.File;   // driver files looked up off the UI thread
                return r;
            });
            _lookup = lookup;
            SetAnalysis(a);
        }
        catch (Exception ex)
        {
            ShowNotice("Couldn't read the crash records: " + ex.Message);
        }
        finally
        {
            _busy = false;
            _progress.IsVisible = false;
        }
    }

    public void SetAnalysis(Analysis a)
    {
        _analysis = a;
        _navCounts[1].Text = a.BlueScreens.Count().ToString();
        _navCounts[2].Text = a.LiveEvents.Count().ToString();
        _navCounts[3].Text = a.Shutdowns.Count().ToString();
        _navCounts[4].Text = AllDrivers().Count.ToString();
        _status.Text = $"Read {a.At:HH:mm}: {Analysis.Plural(a.Inputs.Dumps.Count, "dump file")}, {Analysis.Plural(a.Inputs.Bugchecks.Count + a.Inputs.Power.Count, "System log event")}, {Analysis.Plural(a.Inputs.Wer.Count, "WER report")}.";
        if (!_elevated)
        {
            var what = a.Inputs.NeedsAdmin.Count > 0 ? string.Join("; ", a.Inputs.NeedsAdmin) : @"Minidumps in C:\Windows\Minidump and the WER report files";
            ShowNotice($"Running without administrator rights, so only the event logs and WER folder names were read. Needs admin: {what}.", "Restart as administrator", RestartElevated);
        }
        else
        {
            _notice.IsVisible = false;
        }

        ShowPage(CurrentPage);
    }

    private void RestartElevated()
    {
        SingleInstance.Release();
        var why = Elevation.RestartElevated(["--elevated"]);
        if (why is null)
        {
            Close();
            return;
        }

        SingleInstance.Claim(SingleInstance.Name(Program.AppId), []);
        ShowNotice(why == "cancelled" ? "The Windows prompt was cancelled: still running without administrator rights." : $"Couldn't get administrator rights ({why}).", "Try again", RestartElevated);
    }

    /// <summary>Windows won't let a Store app restart itself as administrator, but the person can start it that way.</summary>
    private const string StoreAdminTip = "To read the minidumps too, right-click pxd Crash Analyzer in Start and choose Run as administrator.";

    public void ShowNotice(string text, string? action = null, Action? act = null)
    {
        if (action == "Restart as administrator" && pxdStandard.pxdStore.IsPackaged)
            (text, action, act) = (text + " " + StoreAdminTip, null, null);
        _noticeText.Text = text;
        _noticeAction.IsVisible = action is not null;
        _noticeAction.Content = action;
        _noticeDo = act;
        _notice.IsVisible = true;
    }

    // ---------- Shell ----------

    private Control BuildSidebar()
    {
        var dock = new DockPanel { Background = Brush("#0B0E13") };
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, Margin = new Thickness(16, 16, 16, 18) };
        head.Children.Add(new Image { Source = BrandIcon.Render(72), Width = 36, Height = 36 });
        var names = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        names.Children.Add(new TextBlock { Text = "pxd", FontSize = 13, FontWeight = FontWeight.Bold, LetterSpacing = 1.4, Classes = { "neon" } });
        names.Children.Add(new TextBlock { Text = "CRASH ANALYZER", FontSize = 13, FontWeight = FontWeight.Bold, LetterSpacing = 1.4, Classes = { "neon" } });
        head.Children.Add(names);
        DockPanel.SetDock(head, Dock.Top);
        dock.Children.Add(head);

        var foot = new StackPanel { Spacing = 8, Margin = new Thickness(12, 8, 12, 14) };
        var refresh = new Button { Content = "Refresh", HorizontalAlignment = HorizontalAlignment.Stretch };
        ToolTip.SetTip(refresh, "Read the crash records again (F5).");
        refresh.Click += async (_, _) =>
        {
            if (!_busy) await LoadAsync();
        };
        foot.Children.Add(refresh);
        var copy = new Button { Content = "Copy report", HorizontalAlignment = HorizontalAlignment.Stretch };
        ToolTip.SetTip(copy, "The verdicts and every crash as plain text, for a ticket or a forum post.");
        copy.Click += async (_, _) => await CopyReportAsync();
        foot.Children.Add(copy);
        var save = new Button { Content = "Save report…", HorizontalAlignment = HorizontalAlignment.Stretch };
        save.Click += async (_, _) => await SaveReportAsync();
        foot.Children.Add(save);
        if (!_elevated && pxdStandard.pxdStore.IsPackaged)
            foot.Children.Add(new TextBlock { Text = StoreAdminTip, Classes = { "muted" }, FontSize = 11, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(4, 0, 4, 4) });
        else if (!_elevated)
        {
            var admin = new Button { Content = "Restart as administrator", Classes = { "primary" }, HorizontalAlignment = HorizontalAlignment.Stretch };
            ToolTip.SetTip(admin, @"Minidumps (C:\Windows\Minidump) and WER report files can only be read by administrators.");
            admin.Click += (_, _) => RestartElevated();
            foot.Children.Add(admin);
        }

        var feedback = new Button { Content = "Send feedback", Classes = { "ghost" }, HorizontalAlignment = HorizontalAlignment.Stretch };
        ToolTip.SetTip(feedback, "Report a problem, ask a question or suggest an idea. You get a ticket to follow.");
        feedback.Click += (_, _) => Feedback.Show(this);
        foot.Children.Add(feedback);
        var donate = new Button { Name = "DonateButton", Content = pxdStandard.pxdStore.DonateLabel, Classes = { "ghost" }, HorizontalAlignment = HorizontalAlignment.Stretch };
        ToolTip.SetTip(donate, pxdStandard.pxdStore.DonateNote);
        donate.Click += (_, _) =>
        {
            if (!pxdStandard.pxdStore.Donate()) ShowNotice("Couldn't open a browser. The page is " + pxdStandard.pxdStore.DonateUrl);
        };
        foot.Children.Add(donate);
        foot.Children.Add(new TextBlock { Text = $"Version {Program.Version}", Classes = { "muted" }, FontSize = 11, Margin = new Thickness(4, 2, 0, 0) });
        DockPanel.SetDock(foot, Dock.Bottom);
        dock.Children.Add(foot);

        var nav = new StackPanel { Spacing = 2, Margin = new Thickness(10, 0) };
        nav.Children.Add(new TextBlock { Text = "SHOW", Classes = { "label" }, Margin = new Thickness(12, 0, 0, 6) });
        for (var i = 0; i < Pages.Length; i++)
        {
            var index = i;
            var p = Pages[i];
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("26,*,Auto") };
            row.Children.Add(new TextBlock { Text = p.Glyph, FontFamily = Glyphs, FontSize = 15, VerticalAlignment = VerticalAlignment.Center });
            var label = new TextBlock { Text = p.Name, FontSize = 13.5, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
            Grid.SetColumn(label, 1);
            row.Children.Add(label);
            var count = new TextBlock { Classes = { "muted" }, FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0) };
            Grid.SetColumn(count, 2);
            row.Children.Add(count);
            _navCounts[i] = count;
            var b = new Button
            {
                Content = row, Classes = { "ghost" }, HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch, Padding = new Thickness(12, 8), MinHeight = 40,
            };
            b.Click += (_, _) => ShowPage(index);
            _nav[i] = b;
            nav.Children.Add(b);
        }

        dock.Children.Add(new ScrollViewer { Content = nav });
        return dock;
    }

    public void ShowPage(int index)
    {
        CurrentPage = index;
        foreach (var (i, b) in _nav)
        {
            b.Foreground = i == index ? Good : Muted;
            b.Background = i == index ? Brush("#12201A") : Brushes.Transparent;
        }

        _title.Text = Pages[index].Name;
        _subtitle.Text = index == 0 && _analysis is { } a ? a.Summary : Pages[index].Blurb;
        _list.SelectedItem = null;
        Selected = null;
        _stage.Child = index switch
        {
            0 => VerdictsPage(),
            1 => CrashPage(_analysis?.BlueScreens, "No blue screens on record. " + (_elevated ? "" : "(Minidumps need administrator rights; the event logs show none.)")),
            2 => CrashPage(_analysis?.LiveEvents, "No live kernel events on record."),
            3 => CrashPage(_analysis?.Shutdowns, "No unexpected shutdowns on record."),
            _ => DriversPage(),
        };
    }

    // ---------- Verdicts ----------

    private Control VerdictsPage()
    {
        var stack = new StackPanel { Spacing = 12 };
        Cards = 0;
        if (_analysis is not { } a)
        {
            stack.Children.Add(new TextBlock { Text = "Reading…", Classes = { "muted" } });
            return stack;
        }

        var tiles = new Grid { ColumnDefinitions = new ColumnDefinitions("*,12,*,12,*,12,*") };
        void Tile(int col, string label, string value, string cls, string sub)
        {
            var t = new StackPanel();
            t.Children.Add(new TextBlock { Text = label, Classes = { "label" } });
            var big = new TextBlock { Text = value, Classes = { "big" }, Margin = new Thickness(0, 4, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis };
            if (cls.Length > 0) big.Classes.Add(cls);
            if (value.Length > 8) big.FontSize = value.Length > 13 ? 18 : 24;
            t.Children.Add(big);
            t.Children.Add(new TextBlock { Text = sub, Classes = { "muted" }, FontSize = 12, TextWrapping = TextWrapping.Wrap });
            var card = new Border { Classes = { "card" }, Child = t, Padding = new Thickness(16, 14) };
            Grid.SetColumn(card, col);
            tiles.Children.Add(card);
        }

        var last = a.BlueScreens.FirstOrDefault();
        Tile(0, "BLUE SCREENS", a.BlueScreens.Count().ToString(), "", last is null ? "none on record" : $"last {last.Time:d MMM yyyy HH:mm}");
        Tile(2, "LIVE KERNEL EVENTS", a.LiveEvents.Count().ToString(), "blue", "graphics resets and similar");
        Tile(4, "UNEXPECTED SHUTDOWNS", a.Shutdowns.Count().ToString(), "blue", $"{a.Shutdowns.Count(s => s.PowerButton)} with the power button held");
        var main = a.MainSuspect;
        Tile(6, "MAIN SUSPECT", main is null ? "—" : main.IsHardware ? "Hardware" : main.Key, main is { IsMicrosoft: false } ? "" : "blue", main is null ? "nothing to blame" : main.IsHardware ? "the hardware reported errors" : main.File?.Company ?? main.File?.KnownVendor ?? "maker not known");
        stack.Children.Add(tiles);

        if (a.Groups.Count == 0 && !a.Shutdowns.Any())
        {
            stack.Children.Add(new Border
            {
                Classes = { "card" },
                Child = new TextBlock
                {
                    Text = "No crashes on record. " + (_elevated ? "Windows keeps minidumps in C:\\Windows\\Minidump and the System log keeps blue-screen events; both are empty." : pxdStandard.pxdStore.IsPackaged ? StoreAdminTip : "Restart as administrator to also read the minidumps."),
                    TextWrapping = TextWrapping.Wrap,
                },
            });
            return new ScrollViewer { Content = stack };
        }

        foreach (var g in a.Groups)
        {
            stack.Children.Add(GroupCard(g));
            Cards++;
        }

        var shut = a.Shutdowns.ToList();
        if (shut.Count > 0)
        {
            var s = new StackPanel { Spacing = 6 };
            var top = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            top.Children.Add(Pill("Power", "info"));
            top.Children.Add(new TextBlock { Text = $"Unexpected shutdowns ({shut.Count})", FontSize = 15, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center });
            s.Children.Add(top);
            var button = shut.Count(c => c.PowerButton);
            s.Children.Add(new TextBlock
            {
                Text = $"{Analysis.Plural(shut.Count, "time")} Windows started again without shutting down and without a blue screen{(button > 0 ? $" ({button} with the power button held)" : "")}. That's a power cut, a PC that froze and was reset, or the power button. " +
                       "Check the power supply, cables or UPS and temperatures; if the PC froze first, that points at hardware or the graphics driver.",
                TextWrapping = TextWrapping.Wrap,
            });
            s.Children.Add(new TextBlock { Text = "Last: " + string.Join(",  ", shut.Take(6).Select(c => c.Time.ToString("d MMM HH:mm"))), Classes = { "muted" }, FontSize = 12 });
            stack.Children.Add(new Border { Classes = { "card" }, Child = s });
            Cards++;
        }

        return new ScrollViewer { Content = stack };
    }

    private Control GroupCard(CulpritGroup g)
    {
        var s = new StackPanel { Spacing = 7 };
        var top = new WrapPanel { Orientation = Orientation.Horizontal };
        var (pill, kind) = g.IsHardware ? ("Hardware", "bad") : g.IsUnknown ? ("Not known", "warn") : g.IsMicrosoft ? ("Part of Windows", "info") : g.Repeat ? ("Repeat offender", "bad") : ("Suspect", "warn");
        top.Children.Add(Pill(pill, kind));
        var certainty = g.Crashes.Min(c => c.Certainty);
        if (!g.IsHardware && !g.IsUnknown)
            top.Children.Add(Pill(certainty switch { Certainty.Certain => "crash address", Certainty.Likely => "on the stack / named", _ => "best guess" }, certainty == Certainty.Certain ? "good" : "info"));
        foreach (var p in top.Children) p.Margin = new Thickness(0, 0, 8, 0);
        var head = new TextBlock { Text = g.Headline, FontSize = 15, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
        top.Children.Add(head);
        s.Children.Add(top);
        s.Children.Add(new TextBlock { Text = g.Verdict, TextWrapping = TextWrapping.Wrap, LineHeight = 19 });
        if (g.File is { } f)
        {
            var bits = new[] { f.Description, f.Version is null ? null : "version " + f.Version, f.Date is { } d ? "file date " + d.ToString("d MMM yyyy") : null }.Where(b => b is not null).ToList();
            if (bits.Count > 0) s.Children.Add(new TextBlock { Text = string.Join("  ·  ", bits), Classes = { "muted" }, FontSize = 12, TextWrapping = TextWrapping.Wrap });
            if (f.Path is { } p) s.Children.Add(new TextBlock { Text = p, Classes = { "mono", "muted" }, FontSize = 11.5, TextTrimming = TextTrimming.CharacterEllipsis });
        }

        var crashes = new WrapPanel();
        foreach (var c in g.Crashes.Take(12))
        {
            var b = new Button { Classes = { "ghost" }, Padding = new Thickness(8, 3), MinHeight = 26, Margin = new Thickness(0, 0, 6, 4) };
            b.Content = new TextBlock { Text = $"{c.Time:d MMM HH:mm}  {c.CodeName}", FontSize = 12 };
            ToolTip.SetTip(b, "Show this crash");
            var crash = c;
            b.Click += (_, _) => Open(crash);
            crashes.Children.Add(b);
        }

        s.Children.Add(crashes);
        var card = new Border { Classes = { "card" }, Child = s };
        card.BorderBrush = g.Tone switch { "bad" => Brush("#5A2427"), "info" => Brush("#1B4A5E"), "muted" => Brush("#272C39"), _ => Brush("#5A4A1E") };
        return card;
    }

    /// <summary>Jumps to the crash's page and selects it.</summary>
    public void Open(Crash c)
    {
        ShowPage(c.Kind switch { CrashKind.BlueScreen => 1, CrashKind.LiveKernelEvent => 2, _ => 3 });
        Select(c);
    }

    public void Select(Crash c)
    {
        _list.SelectedItem = c;
        ShowCrash(c);
    }

    // ---------- Crash lists ----------

    private Control CrashPage(IEnumerable<Crash>? crashes, string empty)
    {
        var items = crashes?.ToList() ?? [];
        _list = NewList();
        _list.SelectionChanged += (_, _) =>
        {
            if (_list.SelectedItem is Crash c) ShowCrash(c);
        };
        _details = new ContentControl();
        _list.ItemsSource = items;
        if (items.Count == 0)
            return new Border { Classes = { "card" }, VerticalAlignment = VerticalAlignment.Top, Child = new TextBlock { Text = _analysis is null ? "Reading…" : empty, TextWrapping = TextWrapping.Wrap, Classes = { "muted" } } };

        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("5*,6*") };
        g.Children.Add(_list);
        var card = new Border { Classes = { "card" }, Margin = new Thickness(14, 0, 0, 0), Padding = new Thickness(0) };
        card.Child = new ScrollViewer { Content = _details, Padding = new Thickness(18) };
        Grid.SetColumn(card, 1);
        g.Children.Add(card);
        _list.SelectedIndex = 0;
        if (items.Count > 0) ShowCrash(items[0]);
        return g;
    }

    private static ListBox NewList() => new() { Classes = { "log" }, ItemTemplate = new FuncDataTemplate<Crash>((c, _) => c is null ? new Panel() : Row(c), supportsRecycling: false) };

    private static Control Row(Crash c)
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), Margin = new Thickness(2, 6) };
        var dot = new Avalonia.Controls.Shapes.Ellipse
        {
            Width = 9, Height = 9, Margin = new Thickness(2, 6, 12, 0), VerticalAlignment = VerticalAlignment.Top,
            Fill = c.Kind == CrashKind.UnexpectedShutdown ? Info : c.Certainty switch { Certainty.Certain or Certainty.Hardware => Bad, Certainty.Likely => Warn, _ => Muted },
        };
        g.Children.Add(dot);
        var s = new StackPanel();
        s.Children.Add(new TextBlock { Text = c.CodeName, FontWeight = FontWeight.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
        var culprit = c.Kind == CrashKind.UnexpectedShutdown ? (c.Sleeping ? "while going to sleep" : "no blue screen recorded")
            : c.Culprit is null ? "driver not known" : c.Culprit == Analyzer.HardwareKey ? "hardware error" : c.Culprit;
        s.Children.Add(new TextBlock { Text = $"{c.CodeHex}{(c.CodeHex.Length > 0 ? "  ·  " : "")}{culprit}", Classes = { "muted" }, FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis });
        Grid.SetColumn(s, 1);
        g.Children.Add(s);
        var when = new StackPanel { Margin = new Thickness(10, 0, 4, 0), HorizontalAlignment = HorizontalAlignment.Right };
        when.Children.Add(new TextBlock { Text = c.Time.ToString("d MMM yyyy"), FontSize = 12.5, HorizontalAlignment = HorizontalAlignment.Right });
        when.Children.Add(new TextBlock { Text = c.Time.ToString("HH:mm"), Classes = { "muted" }, FontSize = 12, HorizontalAlignment = HorizontalAlignment.Right });
        Grid.SetColumn(when, 2);
        g.Children.Add(when);
        return g;
    }

    private void ShowCrash(Crash c)
    {
        Selected = c;
        var s = new StackPanel { Spacing = 10 };
        var top = new WrapPanel();
        top.Children.Add(Pill(c.KindText, c.Kind == CrashKind.BlueScreen ? "bad" : "info"));
        if (c.Stop is { } st) top.Children.Add(Pill(st.Kind switch { StopKind.Memory => "Memory", StopKind.Disk => "Disk", StopKind.Graphics or StopKind.Live => "Graphics / live", StopKind.Hardware => "Hardware", StopKind.Power => "Power", StopKind.Boot => "Startup", StopKind.System => "System", _ => "Driver" }, "info"));
        foreach (var p in top.Children) p.Margin = new Thickness(0, 0, 8, 0);
        s.Children.Add(top);
        s.Children.Add(new TextBlock { Text = c.CodeName, FontSize = 20, FontWeight = FontWeight.Bold, TextWrapping = TextWrapping.Wrap });
        s.Children.Add(new TextBlock { Text = $"{c.CodeHex}{(c.CodeHex.Length > 0 ? "  ·  " : "")}{c.Time:dddd d MMMM yyyy, HH:mm}", Classes = { "muted" } });
        s.Children.Add(new TextBlock { Text = c.Meaning, TextWrapping = TextWrapping.Wrap, LineHeight = 19 });

        if (c.Kind != CrashKind.UnexpectedShutdown)
        {
            s.Children.Add(Section("CAUSED BY"));
            var cause = new StackPanel { Spacing = 4 };
            var name = c.Culprit is null ? "Not known" : c.Culprit == Analyzer.HardwareKey ? "Hardware" : c.Culprit;
            var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            line.Children.Add(new TextBlock { Text = name, FontSize = 16, FontWeight = FontWeight.SemiBold, Foreground = c.Culprit is null ? Muted : c.Certainty == Certainty.Guess ? Info : Warn, VerticalAlignment = VerticalAlignment.Center });
            line.Children.Add(Pill(c.Certainty switch { Certainty.Certain => "crash address", Certainty.Likely => "likely", Certainty.Guess => "best guess", Certainty.Hardware => "hardware", _ => "not known" }, c.Certainty == Certainty.Certain ? "good" : c.Certainty == Certainty.Unknown ? "warn" : "info"));
            cause.Children.Add(line);
            cause.Children.Add(new TextBlock { Text = c.Why, TextWrapping = TextWrapping.Wrap, Classes = { "muted" } });
            if (c.Culprit is { } cu && cu != Analyzer.HardwareKey)
            {
                var f = _lookup.Lookup(cu);
                var bits = new[] { f.Company ?? f.KnownVendor, f.Description ?? f.KnownAs, f.Version is null ? null : "version " + f.Version, f.Date is { } d ? "file date " + d.ToString("d MMM yyyy") : null, f.Found ? null : "file not on this PC" }.Where(b => b is not null);
                cause.Children.Add(new TextBlock { Text = string.Join("  ·  ", bits), TextWrapping = TextWrapping.Wrap });
                if (f.IsMicrosoft || KnownDrivers.IsCore(cu))
                    cause.Children.Add(new TextBlock { Text = "This is a Microsoft driver. They are rarely the real cause: something else usually handed it bad data.", TextWrapping = TextWrapping.Wrap, Foreground = Info, FontSize = 12 });
            }

            if (c.AlsoOnStack.Count > 0)
                cause.Children.Add(new TextBlock { Text = "Also on the stack: " + string.Join(", ", c.AlsoOnStack), TextWrapping = TextWrapping.Wrap, Classes = { "muted" }, FontSize = 12 });
            s.Children.Add(cause);
        }

        if (c.Params.Any(p => p is not null))
        {
            s.Children.Add(Section("PARAMETERS"));
            var pg = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), RowDefinitions = new RowDefinitions("Auto,Auto,Auto,Auto") };
            for (var i = 0; i < 4; i++)
            {
                var label = new TextBlock { Text = c.Stop?.ParamNames?[i] ?? $"Parameter {i + 1}", Classes = { "muted" }, FontSize = 12, Margin = new Thickness(0, 2, 14, 2), VerticalAlignment = VerticalAlignment.Center };
                Grid.SetRow(label, i);
                pg.Children.Add(label);
                var drv = c.Params[i] is { } pv ? c.Dump?.Info?.DriverAt(pv) : null;
                var val = new TextBlock { Text = c.Params[i] is { } v ? "0x" + v.ToString("X16") + (drv is null ? "" : $"   {drv.Name}+0x{c.Params[i]!.Value - drv.Base:X}") : "hidden by Windows", Classes = { "mono" }, VerticalAlignment = VerticalAlignment.Center };
                if (drv is not null) val.Foreground = Warn;
                Grid.SetRow(val, i);
                Grid.SetColumn(val, 1);
                pg.Children.Add(val);
            }

            s.Children.Add(pg);
        }

        s.Children.Add(Section("RECORDED IN"));
        foreach (var src in c.Sources) s.Children.Add(new TextBlock { Text = "• " + src, TextWrapping = TextWrapping.Wrap, FontSize = 12.5 });
        if (c.DumpPath is { } dp) s.Children.Add(new TextBlock { Text = dp, Classes = { "mono", "muted" }, TextWrapping = TextWrapping.Wrap });
        if (c.Dump?.Info is { } info)
        {
            foreach (var n in info.Notes) s.Children.Add(new TextBlock { Text = n, Classes = { "muted" }, FontSize = 12, TextWrapping = TextWrapping.Wrap });
            if (info.Drivers.Count > 0)
            {
                var others = info.Drivers.Where(d => !KnownDrivers.IsCore(d.Name) && !_lookup.Lookup(d.Name).IsMicrosoft).Select(d => d.Name).ToList();
                s.Children.Add(Section($"LOADED DRIVERS ({info.Drivers.Count}, {others.Count} not from Microsoft)"));
                s.Children.Add(new TextBlock { Text = others.Count > 0 ? string.Join(",  ", others) : "All Microsoft.", TextWrapping = TextWrapping.Wrap, FontSize = 12.5 });
            }
        }

        _details.Content = s;
    }

    private static TextBlock Section(string text) => new() { Text = text, Classes = { "label" }, Margin = new Thickness(0, 8, 0, 0) };

    public static Border Pill(string text, string kind) => new() { Classes = { "pill", kind }, Child = new TextBlock { Text = text } };

    // ---------- Drivers ----------

    private List<(DumpDriver Driver, int Crashes, int Blamed)> AllDrivers()
    {
        if (_analysis is null) return [];
        return _analysis.Crashes.Where(c => c.Dump?.Info is not null).SelectMany(c => c.Dump!.Info!.Drivers.Select(d => (d, c)))
            .GroupBy(t => t.d.Name.ToLowerInvariant())
            .Select(g => (g.First().d, g.Select(t => t.c).Distinct().Count(), g.Select(t => t.c).Distinct().Count(c => string.Equals(c.Culprit, g.First().d.Name, StringComparison.OrdinalIgnoreCase))))
            .OrderByDescending(t => t.Item3).ThenBy(t => _lookup.Lookup(t.d.Name).IsMicrosoft).ThenBy(t => t.d.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private Control DriversPage()
    {
        var rows = AllDrivers();
        Cards = rows.Count;
        if (rows.Count == 0)
            return new Border
            {
                Classes = { "card" }, VerticalAlignment = VerticalAlignment.Top,
                Child = new TextBlock { Text = _elevated ? "No minidump with a driver list was found." : "The driver list comes from the minidumps, which need administrator rights.", Classes = { "muted" }, TextWrapping = TextWrapping.Wrap },
            };

        var list = new StackPanel { Spacing = 2 };
        const string cols = "200,90,*,140,110";
        var head = new Grid { ColumnDefinitions = new ColumnDefinitions(cols), Margin = new Thickness(12, 0, 12, 6) };
        string[] titles = ["DRIVER", "IN DUMPS", "MAKER / DESCRIPTION", "VERSION", "FILE DATE"];
        for (var i = 0; i < titles.Length; i++)
        {
            var t = new TextBlock { Text = titles[i], Classes = { "label" } };
            Grid.SetColumn(t, i);
            head.Children.Add(t);
        }

        list.Children.Add(head);
        foreach (var (d, crashes, blamed) in rows)
        {
            var f = _lookup.Lookup(d.Name);
            var g = new Grid { ColumnDefinitions = new ColumnDefinitions(cols) };
            var name = new TextBlock { Text = d.Name, FontWeight = FontWeight.SemiBold, Foreground = blamed > 0 ? Warn : f.IsMicrosoft ? Muted : TextB, TextTrimming = TextTrimming.CharacterEllipsis };
            g.Children.Add(name);
            var n = new TextBlock { Text = blamed > 0 ? $"{crashes} · blamed {blamed}" : crashes.ToString(), Foreground = blamed > 0 ? Warn : Muted, FontSize = 12.5 };
            Grid.SetColumn(n, 1);
            g.Children.Add(n);
            var who = new TextBlock { Text = string.Join("  ·  ", new[] { f.Company ?? f.KnownVendor, f.Description ?? f.KnownAs }.Where(x => x is not null).DefaultIfEmpty("not on this PC")), TextTrimming = TextTrimming.CharacterEllipsis, Foreground = f.IsMicrosoft ? Muted : TextB, FontSize = 12.5, Margin = new Thickness(0, 0, 14, 0) };
            Grid.SetColumn(who, 2);
            g.Children.Add(who);
            var v = new TextBlock { Text = f.Version ?? "", Classes = { "mono", "muted" } };
            Grid.SetColumn(v, 3);
            g.Children.Add(v);
            var dt = new TextBlock { Text = f.Date?.ToString("d MMM yyyy") ?? "", Classes = { "muted" }, FontSize = 12.5 };
            Grid.SetColumn(dt, 4);
            g.Children.Add(dt);
            list.Children.Add(new Border { Child = g, Padding = new Thickness(12, 8), CornerRadius = new CornerRadius(8), Background = blamed > 0 ? Brush("#1E1A10") : Brush("#121620") });
        }

        return new ScrollViewer { Content = list };
    }

    // ---------- Report ----------

    public string ReportText() => _analysis is null ? "" : Report.Text(_analysis, _lookup, Program.Version);

    private async Task CopyReportAsync()
    {
        try
        {
            if (Clipboard is { } cb) await Avalonia.Input.Platform.ClipboardExtensions.SetTextAsync(cb, ReportText());
            _status.Text = "Report copied to the clipboard.";
        }
        catch (Exception ex)
        {
            ShowNotice("Couldn't copy to the clipboard: " + ex.Message);
        }
    }

    private async Task SaveReportAsync()
    {
        if (_analysis is null) return;
        try
        {
            var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Save report",
                SuggestedFileName = $"crash-report-{DateTime.Now:yyyyMMdd-HHmm}.txt",
                FileTypeChoices = [new FilePickerFileType("Text") { Patterns = ["*.txt"] }],
            });
            if (file?.TryGetLocalPath() is not { } path) return;
            await File.WriteAllTextAsync(path, ReportText());
            _status.Text = "Report saved to " + path;
        }
        catch (Exception ex)
        {
            ShowNotice("Couldn't save the report: " + ex.Message);
        }
    }
}
