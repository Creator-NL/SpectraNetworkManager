using System.Net;
using System.Text;

namespace SpectraNetworkManager.Core.Ai;

public static class InvestigationReportExporter
{
    public static string GenerateHtmlReport(InvestigationReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var ev = report.Evidence;
        string safeProc = WebUtility.HtmlEncode(report.ProcessName);
        string safeTarget = WebUtility.HtmlEncode(report.TargetIdentifier);
        string safeSummary = WebUtility.HtmlEncode(report.ExecutiveSummary).Replace("\n", "<br/>");
        string safeModel = WebUtility.HtmlEncode(report.ModelUsed);
        string verdictBadge = WebUtility.HtmlEncode(report.FormatVerdictBadge());
        string actionBadge = WebUtility.HtmlEncode(report.FormatActionRecommendation());
        string verBadge = WebUtility.HtmlEncode(ev?.FormatVerificationBadge() ?? report.VerificationLevel.ToString());

        string scoreColor = report.RiskScore switch
        {
            <= 20 => "#00E676",
            <= 40 => "#00E5FF",
            <= 70 => "#FFB800",
            _ => "#FF0055"
        };

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"UTF-8\">");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">");
        sb.AppendLine($"  <title>Spectra AI Forensic Report — {safeProc}</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine("    :root {");
        sb.AppendLine("      --bg: #0A0E17; --panel: #131A29; --panel-2: #1A233A;");
        sb.AppendLine("      --text: #E6EDF3; --muted: #8B949E; --cyan: #00E5FF;");
        sb.AppendLine("      --green: #00E676; --magenta: #FF0055; --amber: #FFB800;");
        sb.AppendLine("      --line: #22304A;");
        sb.AppendLine("    }");
        sb.AppendLine("    * { box-sizing: border-box; margin: 0; padding: 0; }");
        sb.AppendLine("    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); padding: 28px; line-height: 1.5; }");
        sb.AppendLine("    .container { max-width: 960px; margin: 0 auto; display: grid; gap: 20px; }");
        sb.AppendLine("    .card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 20px; box-shadow: 0 4px 20px rgba(0,0,0,0.4); }");
        sb.AppendLine("    .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid var(--cyan); padding-bottom: 14px; }");
        sb.AppendLine("    .header h1 { font-size: 1.4rem; letter-spacing: 1px; color: var(--cyan); text-transform: uppercase; }");
        sb.AppendLine("    .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-weight: 600; font-size: 0.85rem; border: 1px solid var(--line); }");
        sb.AppendLine("    .score-banner { display: grid; grid-template-columns: auto 1fr auto; gap: 20px; align-items: center; background: var(--panel-2); border-radius: 6px; padding: 16px; border: 1px solid var(--line); }");
        sb.AppendLine($"    .score-circle {{ font-size: 2.2rem; font-weight: 800; color: {scoreColor}; font-family: monospace; border: 3px solid {scoreColor}; width: 80px; height: 80px; border-radius: 50%; display: grid; place-items: center; }}");
        sb.AppendLine("    h2 { font-size: 1.1rem; color: var(--cyan); margin-bottom: 10px; text-transform: uppercase; letter-spacing: 0.5px; border-bottom: 1px solid var(--line); padding-bottom: 4px; }");
        sb.AppendLine("    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }");
        sb.AppendLine("    th, td { padding: 8px 12px; text-align: left; border-bottom: 1px solid var(--line); }");
        sb.AppendLine("    th { width: 28%; color: var(--muted); font-weight: 600; }");
        sb.AppendLine("    td { font-family: monospace; color: var(--text); word-break: break-all; }");
        sb.AppendLine("    .list-item { padding: 6px 10px; margin-bottom: 6px; background: var(--panel-2); border-left: 3px solid var(--cyan); border-radius: 4px; font-size: 0.9rem; }");
        sb.AppendLine("    .chip { display: inline-block; padding: 3px 8px; margin: 3px; background: var(--panel-2); border: 1px solid var(--cyan); border-radius: 12px; font-size: 0.8rem; color: var(--cyan); font-family: monospace; }");
        sb.AppendLine("    .btn { background: var(--cyan); color: #0D1117; border: 0; padding: 8px 16px; border-radius: 4px; font-weight: bold; cursor: pointer; text-decoration: none; display: inline-block; }");
        sb.AppendLine("    @media print { body { background: #FFFFFF; color: #000000; padding: 0; } .card { border: 1px solid #CCC; box-shadow: none; background: #FFF; } .header { border-bottom-color: #000; } .btn { display: none; } }");
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("<div class=\"container\">");

        // Header
        sb.AppendLine("  <div class=\"header\">");
        sb.AppendLine("    <div>");
        sb.AppendLine("      <h1>SpectraNetworkManager // Threat Intelligence Audit</h1>");
        sb.AppendLine($"      <p style=\"color: var(--muted); font-size: 0.85rem;\">Audit Report ID: {report.Id} &bull; Generated: {report.Timestamp:yyyy-MM-dd HH:mm:ss} UTC</p>");
        sb.AppendLine("    </div>");
        sb.AppendLine("    <div>");
        sb.AppendLine("      <button class=\"btn\" onclick=\"window.print()\">🖨️ Print / Save PDF</button>");
        sb.AppendLine("    </div>");
        sb.AppendLine("  </div>");

        // Risk & Score Banner
        sb.AppendLine("  <div class=\"score-banner\">");
        sb.AppendLine($"    <div class=\"score-circle\">{report.RiskScore}</div>");
        sb.AppendLine("    <div>");
        sb.AppendLine($"      <h2 style=\"border:0; margin:0 0 6px 0; color:var(--text); font-size: 1.4rem;\">{safeProc}</h2>");
        sb.AppendLine($"      <div style=\"display:flex; gap:8px; flex-wrap:wrap;\">");
        sb.AppendLine($"        <span class=\"badge\" style=\"border-color: {scoreColor}; color: {scoreColor};\">{verdictBadge}</span>");
        sb.AppendLine($"        <span class=\"badge\" style=\"border-color: var(--cyan); color: var(--cyan);\">{verBadge}</span>");
        sb.AppendLine($"        <span class=\"badge\" style=\"border-color: var(--amber); color: var(--amber);\">{actionBadge}</span>");
        sb.AppendLine("      </div>");
        sb.AppendLine("    </div>");
        sb.AppendLine("    <div style=\"text-align: right; font-size: 0.85rem; color: var(--muted);\">");
        sb.AppendLine($"      <div><b>Engine:</b> {safeModel}</div>");
        sb.AppendLine($"      <div><b>PID:</b> {(report.Pid.HasValue && report.Pid > 0 ? report.Pid.Value.ToString() : "N/A")}</div>");
        sb.AppendLine("    </div>");
        sb.AppendLine("  </div>");

        // Executive Summary
        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine("    <h2>Executive Threat Summary</h2>");
        sb.AppendLine($"    <p style=\"font-size: 0.95rem; line-height: 1.6;\">{safeSummary}</p>");
        sb.AppendLine("  </div>");

        // Binary & Evidence Table
        sb.AppendLine("  <div class=\"card\">");
        sb.AppendLine("    <h2>Executable &amp; Identity Forensics</h2>");
        sb.AppendLine("    <table>");
        sb.AppendLine($"      <tr><th>File Path</th><td>{WebUtility.HtmlEncode(ev?.ExecutablePath ?? report.TargetIdentifier)}</td></tr>");
        sb.AppendLine($"      <tr><th>File Description</th><td>{WebUtility.HtmlEncode(ev?.FileDescription ?? "N/A")}</td></tr>");
        sb.AppendLine($"      <tr><th>Publisher / Company</th><td>{WebUtility.HtmlEncode(ev?.CompanyName ?? ev?.Publisher ?? "N/A")}</td></tr>");
        sb.AppendLine($"      <tr><th>File Version</th><td>{WebUtility.HtmlEncode(ev?.FileVersion ?? "N/A")}</td></tr>");
        sb.AppendLine($"      <tr><th>Digital Signature</th><td>{WebUtility.HtmlEncode(ev?.SignatureStatus.ToString() ?? "Unknown")} (Signer: {WebUtility.HtmlEncode(ev?.Publisher ?? "None")})</td></tr>");
        sb.AppendLine($"      <tr><th>SHA-256 Hash</th><td>{WebUtility.HtmlEncode(ev?.Sha256 ?? "N/A")}</td></tr>");
        if (!string.IsNullOrWhiteSpace(ev?.CommandLine))
            sb.AppendLine($"      <tr><th>Command Line</th><td>{WebUtility.HtmlEncode(ev.CommandLine)}</td></tr>");
        if (ev?.ParentPid is > 0)
            sb.AppendLine($"      <tr><th>Parent Process</th><td>{WebUtility.HtmlEncode(ev.ParentProcessName ?? ("PID " + ev.ParentPid.Value))}</td></tr>");
        sb.AppendLine("    </table>");
        sb.AppendLine("  </div>");

        // Key Findings
        if (report.KeyFindings.Count > 0)
        {
            sb.AppendLine("  <div class=\"card\">");
            sb.AppendLine("    <h2>Deterministic Telemetry Findings</h2>");
            foreach (var finding in report.KeyFindings)
            {
                sb.AppendLine($"    <div class=\"list-item\">{WebUtility.HtmlEncode(finding)}</div>");
            }
            sb.AppendLine("  </div>");
        }

        // Identified Capabilities
        if (report.IdentifiedCapabilities.Count > 0)
        {
            sb.AppendLine("  <div class=\"card\">");
            sb.AppendLine("    <h2>Identified Capabilities &amp; Behaviors</h2>");
            sb.AppendLine("    <div>");
            foreach (var cap in report.IdentifiedCapabilities)
            {
                sb.AppendLine($"      <span class=\"chip\">{WebUtility.HtmlEncode(cap)}</span>");
            }
            sb.AppendLine("    </div>");
            sb.AppendLine("  </div>");
        }

        // Live Network Sockets & DNS
        if ((ev?.ActiveConnections != null && ev.ActiveConnections.Count > 0) || (ev?.RecentDnsQueries != null && ev.RecentDnsQueries.Count > 0))
        {
            sb.AppendLine("  <div class=\"card\">");
            sb.AppendLine("    <h2>Live Network &amp; DNS Activity</h2>");
            if (ev.ActiveConnections.Count > 0)
            {
                sb.AppendLine("    <p style=\"color:var(--muted); font-size:0.85rem; margin-bottom:4px;\">Active Sockets:</p>");
                foreach (var conn in ev.ActiveConnections)
                {
                    sb.AppendLine($"    <div class=\"list-item\">{WebUtility.HtmlEncode(conn)}</div>");
                }
            }
            if (ev.RecentDnsQueries.Count > 0)
            {
                sb.AppendLine("    <p style=\"color:var(--muted); font-size:0.85rem; margin:10px 0 4px 0;\">Correlated DNS Queries:</p>");
                foreach (var dns in ev.RecentDnsQueries)
                {
                    sb.AppendLine($"    <div class=\"list-item\" style=\"border-left-color:var(--amber);\">{WebUtility.HtmlEncode(dns)}</div>");
                }
            }
            sb.AppendLine("  </div>");
        }

        sb.AppendLine("</div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        return sb.ToString();
    }

    public static async Task ExportToFileAsync(InvestigationReport report, string filePath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        string html = GenerateHtmlReport(report);
        string? dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        await File.WriteAllTextAsync(filePath, html, Encoding.UTF8, ct).ConfigureAwait(false);
    }
}
