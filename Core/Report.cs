using System.Text;

namespace pxdCrashAnalyzer.Core;

/// <summary>The analysis as plain text (Copy report / Save report, and the self-test).</summary>
public static class Report
{
    public static string Text(Analysis a, IDriverLookup lookup, string version)
    {
        var s = new StringBuilder();
        s.AppendLine($"pxd Crash Analyzer {version}  -  report made {a.At:yyyy-MM-dd HH:mm}");
        s.AppendLine(a.Inputs.Elevated ? "Read as administrator: minidumps and WER files included." : "Read without administrator rights: event logs and WER folder names only (minidumps need admin).");
        s.AppendLine();
        s.AppendLine(a.Summary);
        s.AppendLine();

        if (a.Groups.Count > 0)
        {
            s.AppendLine("== Verdicts ==");
            foreach (var g in a.Groups)
            {
                s.AppendLine($"* {g.Headline}{(g.Repeat ? "  [repeat offender]" : "")}");
                if (g.File is { } f)
                {
                    var bits = new[] { f.Company, f.Version is null ? null : "version " + f.Version, f.Date is { } d ? "file date " + d.ToString("yyyy-MM-dd") : null, f.Found ? null : "not on this PC" }.Where(b => b is not null);
                    s.AppendLine($"  {string.Join(", ", bits)}");
                }

                s.AppendLine("  " + g.Verdict);
                s.AppendLine("  Stop codes: " + (g.Codes.Length > 0 ? g.Codes : "-"));
                s.AppendLine();
            }
        }

        var shut = a.Shutdowns.ToList();
        if (shut.Count > 0)
        {
            var button = shut.Count(c => c.PowerButton);
            s.AppendLine("== Unexpected shutdowns ==");
            s.AppendLine($"{Analysis.Plural(shut.Count, "time")} Windows restarted without shutting down and without a blue screen{(button > 0 ? $" ({button} with the power button held)" : "")}: power cuts, a PC that froze and was reset, or the power button. " +
                         "Check the power supply, cables or UPS and temperatures; if the PC froze first, that points at hardware or the graphics driver.");
            s.AppendLine("Last: " + string.Join(", ", shut.Take(8).Select(c => c.Time.ToString("yyyy-MM-dd HH:mm"))));
            s.AppendLine();
        }

        s.AppendLine("== Every crash, newest first ==");
        foreach (var c in a.Crashes.Where(c => c.Kind != CrashKind.UnexpectedShutdown))
        {
            s.AppendLine($"{c.Time:yyyy-MM-dd HH:mm}  {c.KindText}  {c.CodeName} {c.CodeHex}");
            s.AppendLine("  " + c.Meaning);
            if (c.Params.Any(p => p is not null))
                s.AppendLine("  Parameters: " + string.Join("  ", c.Params.Select(p => p is { } v ? "0x" + v.ToString("X") : "hidden")));
            s.AppendLine($"  Caused by: {(c.Culprit is null ? "not known" : c.Culprit == Analyzer.HardwareKey ? "hardware" : c.Culprit)} ({c.Certainty.ToString().ToLowerInvariant()}). {c.Why}");
            if (c.AlsoOnStack.Count > 0) s.AppendLine("  Also on the stack: " + string.Join(", ", c.AlsoOnStack));
            s.AppendLine("  From: " + string.Join("; ", c.Sources));
            s.AppendLine();
        }

        var thirdParty = a.Crashes.Select(c => c.Dump?.Info).Where(i => i is not null).SelectMany(i => i!.Drivers).DistinctBy(d => d.Name.ToLowerInvariant())
            .Select(d => (d, f: lookup.Lookup(d.Name))).Where(x => !x.f.IsMicrosoft && !KnownDrivers.IsCore(x.d.Name)).OrderBy(x => x.d.Name).ToList();
        if (thirdParty.Count > 0)
        {
            s.AppendLine("== Drivers in the minidumps that aren't Microsoft's ==");
            foreach (var (d, f) in thirdParty)
                s.AppendLine($"  {d.Name,-24} {f.Company ?? f.KnownVendor ?? "?",-26} {f.Version ?? "",-18} {(f.Date is { } dt ? dt.ToString("yyyy-MM-dd") : f.Found ? "" : "not on this PC")}");
            s.AppendLine();
        }

        var notes = a.Inputs.Notes.Concat(a.Inputs.DumpFolderNote is { } n ? [n] : []).ToList();
        if (a.Inputs.NeedsAdmin.Count > 0) notes.Add("Needs administrator rights: " + string.Join("; ", a.Inputs.NeedsAdmin));
        if (notes.Count > 0)
        {
            s.AppendLine("== Notes ==");
            foreach (var x in notes) s.AppendLine("  " + x);
        }

        return s.ToString();
    }
}
