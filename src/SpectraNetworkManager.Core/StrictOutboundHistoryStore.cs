using System.Globalization;
using System.Text;
using System.Text.Json;

namespace SpectraNetworkManager.Core;

public enum StrictAttemptSource
{
    StrictBlockEvent = 0,
    AskModePrompt = 1
}

public enum StrictAttemptOutcome
{
    BlockedUndecided = 0,
    BlockedByRule = 1,
    AutoAllowed = 2,
    Prompted = 3
}

/// <summary>
/// A single (or burst-coalesced) outbound connection attempt observed during Strict Mode or Ask Mode.
/// </summary>
public sealed record StrictOutboundAttempt(
    Guid Id,
    long EventRecordId,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    int HitCount,
    int ProcessId,
    string ProgramName,
    string ExecutablePath,
    string DestinationAddress,
    int DestinationPort,
    int ProtocolNumber,
    string ProtocolName,
    string ServiceName,
    StrictAttemptSource Source,
    StrictAttemptOutcome Outcome)
{
    public string DestinationDisplay => StrictOutboundHistoryStore.FormatEndpoint(DestinationAddress, DestinationPort);
}

/// <summary>
/// Aggregated destination hit statistics for a specific executable path.
/// </summary>
public sealed record StrictEndpointHit(
    string DestinationAddress,
    int DestinationPort,
    int ProtocolNumber,
    string ProtocolName,
    string ServiceName,
    int TotalHits,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc)
{
    public string EndpointDisplay => StrictOutboundHistoryStore.FormatEndpoint(DestinationAddress, DestinationPort);
}

/// <summary>
/// Grouped per-executable summary for the Strict Mode Outbound Attempt History panel.
/// </summary>
public sealed record StrictProgramHistorySummary(
    string ExecutablePath,
    string ProgramName,
    int LastProcessId,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    int TotalAttempts,
    int UniqueEndpointCount,
    string LastDestinationAddress,
    int LastDestinationPort,
    string LastProtocolName,
    string LastServiceName,
    StrictAttemptSource LastSource,
    StrictAttemptOutcome LastOutcome,
    IReadOnlyList<StrictEndpointHit> Endpoints)
{
    public string LastDestinationDisplay => StrictOutboundHistoryStore.FormatEndpoint(LastDestinationAddress, LastDestinationPort);
}

/// <summary>
/// Thread-safe, burst-coalescing, disk-persisted ring buffer capturing every program that attempted
/// an outbound connection in Strict Mode (Event 5157) or Ask Mode.
/// </summary>
public sealed class StrictOutboundHistoryStore
{
    public const int DefaultMaxEntries = 1000;
    public static readonly TimeSpan DefaultBurstWindow = TimeSpan.FromSeconds(2);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly string? _persistencePath;
    private readonly int _maxEntries;
    private readonly TimeSpan _burstWindow;
    private readonly object _lock = new();
    private readonly List<StrictOutboundAttempt> _entries = new();
    private readonly HashSet<long> _seenRecordIds = new();
    private bool _dirty;

    public StrictOutboundHistoryStore(
        string? persistencePath = null,
        int maxEntries = DefaultMaxEntries,
        TimeSpan? burstWindow = null)
    {
        _persistencePath = persistencePath;
        _maxEntries = Math.Max(50, maxEntries);
        _burstWindow = burstWindow ?? DefaultBurstWindow;

        LoadFromDisk();
    }

    public int Count
    {
        get
        {
            lock (_lock) return _entries.Count;
        }
    }

    public bool RecordBlockEvent(BlockEvent ev, StrictAttemptOutcome outcome, bool saveImmediately = true)
    {
        ArgumentNullException.ThrowIfNull(ev);

        if (ev.Inbound || ev.IsPacketDrop) return false;
        if (string.IsNullOrWhiteSpace(ev.Application) ||
            ev.Application.Equals("System", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string exePath = ev.Application.Trim();
        string progName = ExtractProgramName(exePath);
        string destAddr = ev.DestinationAddress?.Trim() ?? "";
        int destPort = Math.Max(0, ev.DestinationPort);
        string protoName = FormatProtocolName(ev.ProtocolNumber);
        string serviceName = FormatServiceName(destPort, ev.ProtocolNumber);
        var timeUtc = ev.Time.ToUniversalTime();

        bool changed;
        lock (_lock)
        {
            if (ev.RecordId > 0 && !_seenRecordIds.Add(ev.RecordId))
                return false;

            changed = AddOrCoalesceLocked(
                eventRecordId: ev.RecordId,
                timestampUtc: timeUtc,
                processId: ev.ProcessId,
                programName: progName,
                executablePath: exePath,
                destinationAddress: destAddr,
                destinationPort: destPort,
                protocolNumber: ev.ProtocolNumber,
                protocolName: protoName,
                serviceName: serviceName,
                source: StrictAttemptSource.StrictBlockEvent,
                outcome: outcome);
        }

        if (changed && saveImmediately)
        {
            FlushIfDirty();
        }

        return changed;
    }

    public bool RecordAskPrompt(
        string executablePath,
        string programName,
        string? destinationAddress,
        int destinationPort,
        int protocolNumber,
        int processId,
        DateTimeOffset? timestampUtc = null,
        bool saveImmediately = true)
    {
        if (string.IsNullOrWhiteSpace(executablePath)) return false;

        string exePath = executablePath.Trim();
        string progName = string.IsNullOrWhiteSpace(programName) ? ExtractProgramName(exePath) : programName.Trim();
        string destAddr = destinationAddress?.Trim() ?? "";
        int destPort = Math.Max(0, destinationPort);
        string protoName = FormatProtocolName(protocolNumber);
        string serviceName = FormatServiceName(destPort, protocolNumber);
        var timeUtc = (timestampUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();

        bool changed;
        lock (_lock)
        {
            changed = AddOrCoalesceLocked(
                eventRecordId: 0,
                timestampUtc: timeUtc,
                processId: processId,
                programName: progName,
                executablePath: exePath,
                destinationAddress: destAddr,
                destinationPort: destPort,
                protocolNumber: protocolNumber,
                protocolName: protoName,
                serviceName: serviceName,
                source: StrictAttemptSource.AskModePrompt,
                outcome: StrictAttemptOutcome.Prompted);
        }

        if (changed && saveImmediately)
        {
            FlushIfDirty();
        }

        return changed;
    }

    public int ImportBackfillEvents(IEnumerable<(BlockEvent Event, StrictAttemptOutcome Outcome)> items)
    {
        ArgumentNullException.ThrowIfNull(items);

        int imported = 0;
        // Sort oldest-first so burst coalescing and LastSeenUtc stay accurate chronologically.
        foreach (var (ev, outcome) in items.OrderBy(i => i.Event.Time).ThenBy(i => i.Event.RecordId))
        {
            if (RecordBlockEvent(ev, outcome, saveImmediately: false))
            {
                imported++;
            }
        }

        if (imported > 0)
        {
            FlushIfDirty();
        }

        return imported;
    }

    public IReadOnlyList<StrictOutboundAttempt> SnapshotEvents()
    {
        lock (_lock)
        {
            return _entries
                .OrderByDescending(e => e.LastSeenUtc)
                .ThenByDescending(e => e.EventRecordId)
                .ToList();
        }
    }

    public IReadOnlyList<StrictProgramHistorySummary> BuildProgramSummaries()
    {
        lock (_lock)
        {
            var groups = _entries
                .GroupBy(e => e.ExecutablePath, StringComparer.OrdinalIgnoreCase);

            var result = new List<StrictProgramHistorySummary>();
            foreach (var g in groups)
            {
                var ordered = g
                    .OrderByDescending(e => e.LastSeenUtc)
                    .ThenByDescending(e => e.EventRecordId)
                    .ToList();

                var newest = ordered[0];
                var firstSeen = ordered.Min(e => e.FirstSeenUtc);
                int totalAttempts = ordered.Sum(e => Math.Max(1, e.HitCount));
                int lastPid = ordered.FirstOrDefault(e => e.ProcessId > 0)?.ProcessId ?? 0;

                var endpoints = ordered
                    .Where(e => !string.IsNullOrWhiteSpace(e.DestinationAddress))
                    .GroupBy(e => (
                        Addr: e.DestinationAddress.ToLowerInvariant(),
                        Port: e.DestinationPort,
                        Proto: e.ProtocolNumber))
                    .Select(eg =>
                    {
                        var latestEp = eg.OrderByDescending(x => x.LastSeenUtc).First();
                        return new StrictEndpointHit(
                            DestinationAddress: latestEp.DestinationAddress,
                            DestinationPort: latestEp.DestinationPort,
                            ProtocolNumber: latestEp.ProtocolNumber,
                            ProtocolName: latestEp.ProtocolName,
                            ServiceName: latestEp.ServiceName,
                            TotalHits: eg.Sum(x => Math.Max(1, x.HitCount)),
                            FirstSeenUtc: eg.Min(x => x.FirstSeenUtc),
                            LastSeenUtc: latestEp.LastSeenUtc);
                    })
                    .OrderByDescending(ep => ep.LastSeenUtc)
                    .ThenByDescending(ep => ep.TotalHits)
                    .ToList();

                result.Add(new StrictProgramHistorySummary(
                    ExecutablePath: newest.ExecutablePath,
                    ProgramName: newest.ProgramName,
                    LastProcessId: lastPid,
                    FirstSeenUtc: firstSeen,
                    LastSeenUtc: newest.LastSeenUtc,
                    TotalAttempts: totalAttempts,
                    UniqueEndpointCount: endpoints.Count,
                    LastDestinationAddress: newest.DestinationAddress,
                    LastDestinationPort: newest.DestinationPort,
                    LastProtocolName: newest.ProtocolName,
                    LastServiceName: newest.ServiceName,
                    LastSource: newest.Source,
                    LastOutcome: newest.Outcome,
                    Endpoints: endpoints));
            }

            return result
                .OrderByDescending(s => s.LastSeenUtc)
                .ThenByDescending(s => s.TotalAttempts)
                .ToList();
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _entries.Clear();
            _seenRecordIds.Clear();
            _dirty = true;
        }
        FlushIfDirty();
    }

    public void FlushIfDirty()
    {
        if (string.IsNullOrWhiteSpace(_persistencePath)) return;

        List<StrictOutboundAttempt> snapshot;
        lock (_lock)
        {
            if (!_dirty) return;
            snapshot = new List<StrictOutboundAttempt>(_entries);
            _dirty = false;
        }

        try
        {
            string? dir = Path.GetDirectoryName(_persistencePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string tmp = _persistencePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(snapshot, JsonOptions), Encoding.UTF8);
            File.Move(tmp, _persistencePath, overwrite: true);
        }
        catch
        {
            // Non-fatal persistence safeguard
        }
    }

    public static string ExportTimelineCsv(IEnumerable<StrictOutboundAttempt> events)
    {
        ArgumentNullException.ThrowIfNull(events);

        var sb = new StringBuilder();
        sb.AppendLine("LastSeenLocal,FirstSeenLocal,Hits,Program,ExecutablePath,PID,Outcome,Source,Protocol,DestinationIP,Port,Service");
        foreach (var e in events)
        {
            sb.Append(CsvEscape(e.LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))).Append(',');
            sb.Append(CsvEscape(e.FirstSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))).Append(',');
            sb.Append(e.HitCount.ToString(CultureInfo.InvariantCulture)).Append(',');
            sb.Append(CsvEscape(e.ProgramName)).Append(',');
            sb.Append(CsvEscape(e.ExecutablePath)).Append(',');
            sb.Append(e.ProcessId.ToString(CultureInfo.InvariantCulture)).Append(',');
            sb.Append(CsvEscape(e.Outcome.ToString())).Append(',');
            sb.Append(CsvEscape(e.Source.ToString())).Append(',');
            sb.Append(CsvEscape(e.ProtocolName)).Append(',');
            sb.Append(CsvEscape(e.DestinationAddress)).Append(',');
            sb.Append(e.DestinationPort.ToString(CultureInfo.InvariantCulture)).Append(',');
            sb.AppendLine(CsvEscape(e.ServiceName));
        }
        return sb.ToString();
    }

    public static string ExportGroupedCsv(IEnumerable<StrictProgramHistorySummary> summaries)
    {
        ArgumentNullException.ThrowIfNull(summaries);

        var sb = new StringBuilder();
        sb.AppendLine("LastSeenLocal,FirstSeenLocal,Program,ExecutablePath,TotalAttempts,UniqueEndpoints,LastTarget,LastProtocol,LastService,LastOutcome");
        foreach (var s in summaries)
        {
            sb.Append(CsvEscape(s.LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))).Append(',');
            sb.Append(CsvEscape(s.FirstSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))).Append(',');
            sb.Append(CsvEscape(s.ProgramName)).Append(',');
            sb.Append(CsvEscape(s.ExecutablePath)).Append(',');
            sb.Append(s.TotalAttempts.ToString(CultureInfo.InvariantCulture)).Append(',');
            sb.Append(s.UniqueEndpointCount.ToString(CultureInfo.InvariantCulture)).Append(',');
            sb.Append(CsvEscape(s.LastDestinationDisplay)).Append(',');
            sb.Append(CsvEscape(s.LastProtocolName)).Append(',');
            sb.Append(CsvEscape(s.LastServiceName)).Append(',');
            sb.AppendLine(CsvEscape(s.LastOutcome.ToString()));
        }
        return sb.ToString();
    }

    public static string FormatEndpoint(string? address, int port)
    {
        if (string.IsNullOrWhiteSpace(address)) return "(unknown target)";
        if (port <= 0) return address;
        return address.Contains(':', StringComparison.Ordinal) && !address.StartsWith('[')
            ? $"[{address}]:{port}"
            : $"{address}:{port}";
    }

    private bool AddOrCoalesceLocked(
        long eventRecordId,
        DateTimeOffset timestampUtc,
        int processId,
        string programName,
        string executablePath,
        string destinationAddress,
        int destinationPort,
        int protocolNumber,
        string protocolName,
        string serviceName,
        StrictAttemptSource source,
        StrictAttemptOutcome outcome)
    {
        // Search backwards over recent items for a matching burst within _burstWindow
        for (int i = _entries.Count - 1; i >= 0; i--)
        {
            var existing = _entries[i];
            var delta = (timestampUtc - existing.LastSeenUtc).Duration();
            if (delta > _burstWindow)
            {
                // Keep checking only recent window when backfill is slightly out-of-order
                if ((existing.LastSeenUtc - timestampUtc).Duration() > _burstWindow && i < _entries.Count - 25)
                    break;
                continue;
            }

            bool sameTarget =
                string.Equals(existing.ExecutablePath, executablePath, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(existing.DestinationAddress, destinationAddress, StringComparison.OrdinalIgnoreCase) &&
                existing.DestinationPort == destinationPort &&
                existing.ProtocolNumber == protocolNumber;

            if (!sameTarget) continue;

            var firstSeen = timestampUtc < existing.FirstSeenUtc ? timestampUtc : existing.FirstSeenUtc;
            var lastSeen = timestampUtc > existing.LastSeenUtc ? timestampUtc : existing.LastSeenUtc;
            long bestRecordId = Math.Max(existing.EventRecordId, eventRecordId);
            int bestPid = processId > 0 ? processId : existing.ProcessId;

            _entries[i] = existing with
            {
                EventRecordId = bestRecordId,
                FirstSeenUtc = firstSeen,
                LastSeenUtc = lastSeen,
                HitCount = existing.HitCount + 1,
                ProcessId = bestPid,
                Outcome = outcome,
                Source = source == StrictAttemptSource.StrictBlockEvent ? source : existing.Source
            };
            _dirty = true;
            return true;
        }

        _entries.Add(new StrictOutboundAttempt(
            Id: Guid.NewGuid(),
            EventRecordId: eventRecordId,
            FirstSeenUtc: timestampUtc,
            LastSeenUtc: timestampUtc,
            HitCount: 1,
            ProcessId: processId,
            ProgramName: programName,
            ExecutablePath: executablePath,
            DestinationAddress: destinationAddress,
            DestinationPort: destinationPort,
            ProtocolNumber: protocolNumber,
            ProtocolName: protocolName,
            ServiceName: serviceName,
            Source: source,
            Outcome: outcome));

        if (_entries.Count > _maxEntries)
        {
            _entries.Sort((a, b) => a.LastSeenUtc.CompareTo(b.LastSeenUtc));
            int removeCount = _entries.Count - _maxEntries;
            _entries.RemoveRange(0, removeCount);
        }

        _dirty = true;
        return true;
    }

    private void LoadFromDisk()
    {
        if (string.IsNullOrWhiteSpace(_persistencePath) || !File.Exists(_persistencePath))
            return;

        try
        {
            var loaded = JsonSerializer.Deserialize<List<StrictOutboundAttempt>>(
                File.ReadAllText(_persistencePath, Encoding.UTF8),
                JsonOptions);
            if (loaded is null || loaded.Count == 0) return;

            lock (_lock)
            {
                foreach (var item in loaded.OrderBy(e => e.LastSeenUtc).TakeLast(_maxEntries))
                {
                    if (string.IsNullOrWhiteSpace(item.ExecutablePath)) continue;
                    _entries.Add(item);
                    if (item.EventRecordId > 0)
                    {
                        _seenRecordIds.Add(item.EventRecordId);
                    }
                }
            }
        }
        catch
        {
            // Ignore malformed history file gracefully
        }
    }

    private static string ExtractProgramName(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "";
        string trimmed = path.Trim().TrimEnd('\\', '/');
        int sep = trimmed.LastIndexOfAny(['\\', '/']);
        return sep >= 0 && sep + 1 < trimmed.Length ? trimmed[(sep + 1)..] : trimmed;
    }

    private static string FormatProtocolName(int protocolNumber) => protocolNumber switch
    {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        <= 0 => "TCP",
        _ => $"proto {protocolNumber}"
    };

    private static string FormatServiceName(int port, int protocolNumber)
    {
        if (port <= 0) return "-";
        var proto = protocolNumber == 17 ? Protocol.Udp : Protocol.Tcp;
        return WellKnownPorts.GetServiceName(port, proto);
    }

    private static string CsvEscape(string? value)
    {
        string s = value ?? "";
        if (s.Contains(',', StringComparison.Ordinal) ||
            s.Contains('"', StringComparison.Ordinal) ||
            s.Contains('\n', StringComparison.Ordinal) ||
            s.Contains('\r', StringComparison.Ordinal))
        {
            return "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        }
        return s;
    }
}
