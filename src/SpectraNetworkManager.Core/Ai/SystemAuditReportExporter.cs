using System.Net;
using System.Text;

namespace SpectraNetworkManager.Core.Ai;

public sealed record SystemAuditSnapshot
{
    public DateTimeOffset GeneratedAt { get; init; } = DateTimeOffset.Now;
    public string MachineName { get; init; } = Environment.MachineName;
    public string OperatingMode { get; init; } = "WatchOnly";
    public bool StrictModeEnabled { get; init; }
    public bool DnsSinkholeRunning { get; init; }
    public long DnsQueriesLogged { get; init; }
    public long DnsQueriesBlocked { get; init; }
    public int TotalProgramsTracked { get; init; }
    public int BlockedProgramsCount { get; init; }
    public int CustomFirewallRulesCount { get; init; }
    public int RecentWfpBlocksCount { get; init; }
    public IReadOnlyList<string> QuarantinedItems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> BlockedStartupItems { get; init; } = Array.Empty<string>();
    public IReadOnlyList<InvestigationReport> RecentAiReports { get; init; } = Array.Empty<InvestigationReport>();
}

public static class SystemAuditReportExporter
{
    public static string GenerateHtmlAuditReport(SystemAuditSnapshot snap)
    {
        ArgumentNullException.ThrowIfNull(snap);

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"UTF-8\">");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">");
        sb.AppendLine($"  <title>Spectra System Security Audit — {WebUtility.HtmlEncode(snap.MachineName)}</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine("    :root { --bg: #0A0E17; --panel: #131A29; --panel-2: #1A233A; --text: #E6EDF3; --muted: #8B949E; --cyan: #00E5FF; --green: #00E676; --magenta: #FF0055; --amber: #FFB800; --line: #22304A; }");
        sb.AppendLine("    * { box-sizing: border-box; margin: 0; padding: 0; }");
        sb.AppendLine("    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; background: var(--bg); color: var(--text); padding: 28px; line-height: 1.5; }");
        sb.AppendLine("    .container { max-width: 1024px; margin: 0 auto; display: grid; gap: 20px; }");
        sb.AppendLine("    .card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 20px; }");
        sb.AppendLine("    .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid var(--cyan); padding-bottom: 14px; }");
        sb.AppendLine("    .header h1 { font-size: 1.4rem; color: var(--cyan); text-transform: uppercase; letter-spacing: 1px; }");
        sb.AppendLine("    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }");
        sb.AppendLine("    .kpi { background: var(--panel-2); border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px; }");
        sb.AppendLine("    .kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }");
        sb.AppendLine("    .kpi-val { font-size: 1.5rem; font-weight: 800; font-family: monospace; margin-top: 4px; color: var(--cyan); }");
        sb.AppendLine("    h2 { font-size: 1.05rem; color: var(--cyan); margin-bottom: 10px; border-bottom: 1px solid var(--line); padding-bottom: 4px; text-transform: uppercase; }");
        sb.AppendLine("    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }");
        sb.AppendLine("    th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--line); }");
        sb.AppendLine("    th { color: var(--muted); font-size: 0.8rem; }");
        sb.AppendLine("    .pill { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 0.8rem; border: 1px solid var(--line); }");
        sb.AppendLine("    .btn { background: var(--cyan); color: #0A0E17; border: 0; padding: 8px 16px; border-radius: 4px; font-weight: 700; cursor: pointer; }");
        sb.AppendLine("    .list-item { padding: 6px 10px; margin-bottom: 6px; background: var(--panel-2); border-left: 3px solid var(--magenta); border-radius: 4px; font-family: monospace; font-size: 0.86rem; }");
        sb.AppendLine("    @media print { body { background: #FFF; color: #000; padding: 0; } .card, .kpi { border-color: #CCC; background: #FFF; } .btn { display: none; } }");
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("<div class=\"container\">");

        sb.AppendLine("  <div class=\"header\">");
        sb.AppendLine("    <div>");
        sb.AppendLine("      <h1>SpectraNetworkManager // Full System Security Audit</h1>");
        sb.AppendLine($"      <p style=\"color: var(--muted); font-size: 0.85rem;\">Host: {WebUtility.HtmlEncode(snap.MachineName)} &bull; Generated: {snap.GeneratedAt:yyyy-MM-dd HH:mm:ss zzz}</p>");
        sb.AppendLine("    </div>");
        sb.AppendLine("    <button class=\"btn\" onclick=\"window.print()\">🖨️ Print / Save PDF</button>");
        sb.AppendLine("  </div>");

        // KPI Row
        sb.AppendLine("  <div class=\"kpi-grid\">");
        sb.AppendLine($"    <div class=\"kpi\"><div class=\"kpi-label\">Firewall Mode</div><div class=\"kpi-val\" style=\"font-size:1.15rem; color:{(snap.StrictModeEnabled ? "var(--amber)" : "var(--cyan)")}\">{(snap.StrictModeEnabled ? "STRICT LOCKDOWN" : WebUtility.HtmlEncode(snap.OperatingMode.ToUpperInvariant()))}</div></div>");
        sb.AppendLine($"    <div class=\"kpi\"><div class=\"kpi-label\">Tracked / Blocked Apps</div><div class=\"kpi-val\">{snap.TotalProgramsTracked} <span style=\"color:var(--magenta);font-size:1rem;\">/ {snap.BlockedProgramsCount} blk</span></div></div>");
        sb.AppendLine($"    <div class=\"kpi\"><div class=\"kpi-label\">Custom Firewall Rules</div><div class=\"kpi-val\" style=\"color:var(--green);\">{snap.CustomFirewallRulesCount}</div></div>");
        sb.AppendLine($"    <div class=\"kpi\"><div class=\"kpi-label\">DNS Sinkhole</div><div class=\"kpi-val\" style=\"color:{(snap.DnsSinkholeRunning ? "var(--green)" : "var(--amber)")}\">{(snap.DnsSinkholeRunning ? "ACTIVE" : "OFF")} <span style=\"font-size:0.9rem;color:var(--muted);\">({snap.DnsQueriesBlocked}/{snap.DnsQueriesLogged})</span></div></div>");
        sb.AppendLine($"    <div class=\"kpi\"><div class=\"kpi-label\">5-Stage Quarantine</div><div class=\"kpi-val\" style=\"color:var(--magenta);\">{snap.QuarantinedItems.Count}</div></div>");
        sb.AppendLine("  </div>");

        // Quarantine Vault
        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine($"    <h2>🛡️ 5-Stage Quarantine Vault ({snap.QuarantinedItems.Count})</h2>");
        if (snap.QuarantinedItems.Count == 0)
        {
            sb.AppendLine("    <p style=\"color:var(--muted);\">No binaries currently held in active 5-stage quarantine.</p>");
        }
        else
        {
            foreach (var item in snap.QuarantinedItems)
            {
                sb.AppendLine($"    <div class=\"list-item\">{WebUtility.HtmlEncode(item)}</div>");
            }
        }
        sb.AppendLine("  </div>");

        // Blocked Startup Programs
        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine($"    <h2>🚀 Blocked / Neutralized Startup Entries ({snap.BlockedStartupItems.Count})</h2>");
        if (snap.BlockedStartupItems.Count == 0)
        {
            sb.AppendLine("    <p style=\"color:var(--muted);\">No blocked or quarantined startup entries detected.</p>");
        }
        else
        {
            foreach (var item in snap.BlockedStartupItems)
            {
                sb.AppendLine($"    <div class=\"list-item\" style=\"border-left-color:var(--amber);\">{WebUtility.HtmlEncode(item)}</div>");
            }
        }
        sb.AppendLine("  </div>");

        // Recent Spectra AI Assessments
        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine($"    <h2>🧠 Recent Spectra AI Threat Assessments ({snap.RecentAiReports.Count})</h2>");
        if (snap.RecentAiReports.Count == 0)
        {
            sb.AppendLine("    <p style=\"color:var(--muted);\">No AI threat investigation history logged yet.</p>");
        }
        else
        {
            sb.AppendLine("    <table>");
            sb.AppendLine("      <thead><tr><th>Timestamp</th><th>Target</th><th>Verdict</th><th>Risk</th><th>Engine</th><th>Summary</th></tr></thead>");
            sb.AppendLine("      <tbody>");
            foreach (var r in snap.RecentAiReports)
            {
                string color = r.RiskScore <= 20 ? "#00E676" : (r.RiskScore <= 40 ? "#00E5FF" : (r.RiskScore <= 70 ? "#FFB800" : "#FF0055"));
                sb.AppendLine("        <tr>");
                sb.AppendLine($"          <td>{r.Timestamp:yyyy-MM-dd HH:mm}</td>");
                sb.AppendLine($"          <td><strong>{WebUtility.HtmlEncode(r.ProcessName)}</strong></td>");
                sb.AppendLine($"          <td><span class=\"pill\" style=\"color:{color};border-color:{color};\">{WebUtility.HtmlEncode(r.Verdict.ToString())}</span></td>");
                sb.AppendLine($"          <td style=\"color:{color};font-weight:bold;\">{r.RiskScore}/100</td>");
                sb.AppendLine($"          <td>{WebUtility.HtmlEncode(r.ModelUsed)}</td>");
                sb.AppendLine($"          <td>{WebUtility.HtmlEncode(r.ExecutiveSummary)}</td>");
                sb.AppendLine("        </tr>");
            }
            sb.AppendLine("      </tbody>");
            sb.AppendLine("    </table>");
        }
        sb.AppendLine("  </div>");

        sb.AppendLine("</div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");
        return sb.ToString();
    }

    public static async Task ExportToFileAsync(SystemAuditSnapshot snapshot, string filePath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        string html = GenerateHtmlAuditReport(snapshot);
        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        await File.WriteAllTextAsync(filePath, html, Encoding.UTF8, ct).ConfigureAwait(false);
    }
}
