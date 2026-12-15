using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace SpectraNetworkManager.Core.Hunting;

/// <summary>
/// Persistent SQLite behavioral baseline and Sentinel decision history store.
/// Learns per-executable identity (SHA-256 hashes, Authenticode publisher, normal parent processes,
/// normalized command templates, destinations, and typical private commit memory) so Spectra Sentinel
/// can detect behavioral drift, supply-chain binary swaps, LOLBin anomalies, and memory attacks.
/// </summary>
public sealed class BehaviorBaselineStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = false
    };

    private const int MaxListItems = 32;
    private string _dbPath;
    private readonly object _sync = new();

    public BehaviorBaselineStore(string? dbPath = null)
    {
        _dbPath = dbPath ?? EngineStoragePaths.BehaviorBaselinePath;
        var dir = Path.GetDirectoryName(_dbPath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            Directory.CreateDirectory(dir);
        }

        InitializeDatabase();
    }

    public static bool IsSyntheticProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return true;
        string trimmed = processName.Trim();
        return trimmed.StartsWith("(pid ", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("PID ", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("(none", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("unknown", StringComparison.OrdinalIgnoreCase);
    }

    public static string ExtractFileNameCrossPlatform(string? pathOrName)
    {
        if (string.IsNullOrWhiteSpace(pathOrName))
            return string.Empty;

        string trimmed = pathOrName.Trim();
        int lastSep = trimmed.LastIndexOfAny(['\\', '/']);
        return lastSep >= 0 && lastSep + 1 < trimmed.Length
            ? trimmed[(lastSep + 1)..]
            : trimmed;
    }

    public static string NormalizeProgramKey(string? executablePath, string? processName)
    {
        if (!string.IsNullOrWhiteSpace(executablePath))
            return executablePath.Trim().ToLowerInvariant();

        string name = string.IsNullOrWhiteSpace(processName) ? "unknown" : ExtractFileNameCrossPlatform(processName);
        return $"name:{name.ToLowerInvariant()}";
    }

    public static string NormalizeProcessBaseName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
            return string.Empty;

        string trimmed = ExtractFileNameCrossPlatform(processName);
        if (string.IsNullOrWhiteSpace(trimmed) || IsSyntheticProcessName(trimmed) || trimmed.Contains(' '))
            return trimmed;

        if (!trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !trimmed.Contains('.'))
            trimmed += ".exe";

        return trimmed;
    }

    public static string? NormalizeNetworkDestination(string? domainOrSni, string? remoteEndpoint)
    {
        string? raw = !string.IsNullOrWhiteSpace(domainOrSni)
            ? domainOrSni.Trim()
            : remoteEndpoint?.Trim();

        if (string.IsNullOrWhiteSpace(raw))
            return null;

        if (raw.StartsWith("0.0.0.0", StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith("[::]", StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith("127.", StringComparison.OrdinalIgnoreCase) ||
            raw.StartsWith("[::1]", StringComparison.OrdinalIgnoreCase) ||
            raw.Equals("::1", StringComparison.OrdinalIgnoreCase) ||
            raw.Equals("::", StringComparison.OrdinalIgnoreCase) ||
            raw.Equals("*", StringComparison.OrdinalIgnoreCase) ||
            raw.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return raw;
    }

    public bool IsKnownDestination(string? executablePath, string? processName, string? domainOrSni, string? remoteEndpoint)
    {
        var baseline = GetBaseline(executablePath, processName);
        if (baseline is null || baseline.KnownDestinations.Count == 0)
            return false;

        if (!string.IsNullOrWhiteSpace(domainOrSni) &&
            baseline.KnownDestinations.Contains(domainOrSni.Trim(), StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(remoteEndpoint))
        {
            string ep = remoteEndpoint.Trim();
            if (baseline.KnownDestinations.Contains(ep, StringComparer.OrdinalIgnoreCase))
                return true;

            int lastColon = ep.LastIndexOf(':');
            if (lastColon > 0)
            {
                string ipOnly = ep[..lastColon];
                if (baseline.KnownDestinations.Any(d =>
                        d.Equals(ipOnly, StringComparison.OrdinalIgnoreCase) ||
                        d.StartsWith(ipOnly + ":", StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private void InitializeDatabase()
    {
        lock (_sync)
        {
            _dbPath = SqliteDatabaseBootstrap.OpenAndInitializeWithRecovery(_dbPath, conn =>
            {
                using var cmd = conn.CreateCommand();
                cmd.CommandText = @"
                    PRAGMA journal_mode=WAL;
                    PRAGMA synchronous=NORMAL;

                    CREATE TABLE IF NOT EXISTS behavior_baselines (
                        program_key TEXT PRIMARY KEY,
                        process_name TEXT NOT NULL,
                        executable_path TEXT,
                        latest_sha256 TEXT,
                        known_hashes_json TEXT NOT NULL,
                        signature_status TEXT NOT NULL,
                        publisher TEXT,
                        is_os_binary INTEGER NOT NULL,
                        known_parents_json TEXT NOT NULL,
                        known_commands_json TEXT NOT NULL,
                        known_destinations_json TEXT NOT NULL,
                        avg_commit_mb REAL NOT NULL,
                        peak_commit_mb REAL NOT NULL,
                        saw_expected_rwx INTEGER NOT NULL,
                        observation_count INTEGER NOT NULL,
                        first_seen_utc INTEGER NOT NULL,
                        last_seen_utc INTEGER NOT NULL,
                        trust_state INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_bb_last_seen ON behavior_baselines(last_seen_utc DESC);

                    CREATE TABLE IF NOT EXISTS sentinel_decisions (
                        id TEXT PRIMARY KEY,
                        observed_at_utc INTEGER NOT NULL,
                        decided_at_utc INTEGER NOT NULL,
                        was_delayed INTEGER NOT NULL,
                        mode INTEGER NOT NULL,
                        trigger_kind INTEGER NOT NULL,
                        highest_tier INTEGER NOT NULL,
                        action_taken INTEGER NOT NULL,
                        pid INTEGER NOT NULL,
                        process_name TEXT NOT NULL,
                        executable_path TEXT,
                        final_risk_score INTEGER NOT NULL,
                        is_undone INTEGER NOT NULL,
                        containment_ref_id TEXT,
                        record_json TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_sd_decided ON sentinel_decisions(decided_at_utc DESC);

                    CREATE TABLE IF NOT EXISTS schema_meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                ";
                cmd.ExecuteNonQuery();

                PruneLegacyFalseReviewAlertsOnceInternal(conn, force: false);
            });
        }
    }

    public BehaviorBaselineRecord? GetBaseline(string? executablePath, string? processName)
    {
        string key = NormalizeProgramKey(executablePath, processName);
        return GetBaselineByKey(key);
    }

    public BehaviorBaselineRecord? GetBaselineByKey(string programKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(programKey);
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            return ReadBaselineInternal(conn, programKey);
        }
    }

    public BaselineDriftEvaluation EvaluateDrift(
        SentinelTriggerEvent trigger,
        string? sha256,
        SignatureInfo? signature,
        ProcessMemoryAnomalySnapshot? memory,
        string? normalizedCommandPattern)
    {
        ArgumentNullException.ThrowIfNull(trigger);
        string key = NormalizeProgramKey(trigger.ExecutablePath, trigger.ProcessName);
        var baseline = GetBaselineByKey(key);

        if (baseline is null || (baseline.ObservationCount == 0 && baseline.TrustState == BaselineTrustState.Neutral))
        {
            if (trigger.Pid == 0 && string.Equals(trigger.ProcessName?.Trim(), "DNS Client", StringComparison.OrdinalIgnoreCase))
            {
                return new BaselineDriftEvaluation
                {
                    HasPriorBaseline = false,
                    MatchesBaseline = false,
                    DriftRiskDelta = 0,
                    DriftReasons = Array.Empty<string>()
                };
            }

            return new BaselineDriftEvaluation
            {
                HasPriorBaseline = false,
                MatchesBaseline = false,
                DriftRiskDelta = 15,
                DriftReasons = new[] { baseline is null
                    ? "First-time execution: not yet present in behavioral baseline."
                    : "Program baseline was reset by user and awaits fresh observation." }
            };
        }

        if (baseline.TrustState == BaselineTrustState.UserFlagged)
        {
            return new BaselineDriftEvaluation
            {
                HasPriorBaseline = true,
                MatchesBaseline = false,
                IsUserFlagged = true,
                DriftRiskDelta = 45,
                DriftReasons = new[] { "Previously flagged by user as unwanted/suspicious." }
            };
        }

        var reasons = new List<string>();
        int delta = 0;
        bool isStandardInstall = SpectraNetworkManager.Core.Ai.GatekeeperSentinelEngine.IsStandardInstallDirectory(trigger.ExecutablePath);
        string procBase = NormalizeProcessBaseName(!string.IsNullOrWhiteSpace(trigger.ProcessName) ? trigger.ProcessName : trigger.ExecutablePath);
        string parentBase = NormalizeProcessBaseName(trigger.ParentName);

        bool isHashChanged = false;
        bool becameUntrusted = false;
        bool isUnsignedInstallUpdate = false;
        if (!string.IsNullOrWhiteSpace(sha256) &&
            baseline.KnownSha256Hashes.Count > 0 &&
            !baseline.KnownSha256Hashes.Contains(sha256, StringComparer.OrdinalIgnoreCase))
        {
            isHashChanged = true;
            bool wasPreviouslySigned = baseline.SignatureStatus == SignatureStatus.Valid || !string.IsNullOrWhiteSpace(baseline.Publisher);
            bool isSignedMatchingPublisher = signature is { Status: SignatureStatus.Valid } &&
                                             (!wasPreviouslySigned || string.Equals(signature.Publisher, baseline.Publisher, StringComparison.OrdinalIgnoreCase));

            if (isSignedMatchingPublisher)
            {
                delta += 15;
                reasons.Add($"Binary updated (new SHA-256 observed; signed by matching publisher '{signature?.Publisher}').");
            }
            else if (!wasPreviouslySigned &&
                     signature is { Status: SignatureStatus.NotSigned } &&
                     isStandardInstall)
            {
                isUnsignedInstallUpdate = true;
                delta += 12;
                reasons.Add("Unsigned binary updated in install directory (new SHA-256 observed; previously unsigned).");
            }
            else
            {
                becameUntrusted = true;
                delta += 45;
                reasons.Add($"Binary SHA-256 changed and signature/publisher no longer matches baseline (was '{baseline.Publisher ?? "Unsigned"}').");
            }
        }

        bool isSelfParent = !string.IsNullOrWhiteSpace(parentBase) &&
                            string.Equals(parentBase, procBase, StringComparison.OrdinalIgnoreCase);
        bool isSharedWebViewHost = string.Equals(procBase, "msedgewebview2.exe", StringComparison.OrdinalIgnoreCase) &&
                                   signature is { Status: SignatureStatus.Valid } &&
                                   isStandardInstall &&
                                   (!string.IsNullOrWhiteSpace(trigger.CommandLine) &&
                                    trigger.CommandLine.Contains("--embedded-browser-webview", StringComparison.OrdinalIgnoreCase) ||
                                    parentBase.StartsWith("spectra", StringComparison.OrdinalIgnoreCase));

        bool isNewParent = false;
        if (!string.IsNullOrWhiteSpace(parentBase) &&
            !isSelfParent &&
            !isSharedWebViewHost &&
            baseline.KnownParentNames.Count > 0 &&
            !baseline.KnownParentNames.Any(p => string.Equals(NormalizeProcessBaseName(p), parentBase, StringComparison.OrdinalIgnoreCase)))
        {
            isNewParent = true;
            delta += 20;
            reasons.Add($"Unusual parent process '{trigger.ParentName}' (normally launched by: {string.Join(", ", baseline.KnownParentNames.Take(4))}).");
        }

        bool isNewDest = false;
        string? destination = NormalizeNetworkDestination(trigger.DomainOrSni, trigger.RemoteEndpoint);
        if (!string.IsNullOrWhiteSpace(destination) &&
            baseline.KnownDestinations.Count >= 2 &&
            !IsKnownDestination(trigger.ExecutablePath, trigger.ProcessName, trigger.DomainOrSni, trigger.RemoteEndpoint))
        {
            isNewDest = true;
            delta += 12;
            reasons.Add($"Contacted previously unseen network destination '{destination}'.");
        }

        bool isNewCmd = false;
        if (!string.IsNullOrWhiteSpace(normalizedCommandPattern) &&
            !isSharedWebViewHost &&
            baseline.KnownCommandPatterns.Count >= 2 &&
            !baseline.KnownCommandPatterns.Contains(normalizedCommandPattern, StringComparer.Ordinal))
        {
            isNewCmd = true;
            delta += 15;
            reasons.Add("Command-line arguments differ from learned normal launch pattern.");
        }

        bool isCommitSpike = false;
        if (memory is { ScanSucceeded: true } &&
            baseline.ObservationCount >= 3 &&
            baseline.PeakPrivateCommitMb >= 10 &&
            memory.PrivateCommitMb > Math.Max(350.0, baseline.PeakPrivateCommitMb * 2.75))
        {
            isCommitSpike = true;
            delta += 18;
            reasons.Add($"Private commit spike: {memory.PrivateCommitMb:F0} MB vs learned peak {baseline.PeakPrivateCommitMb:F0} MB.");
        }

        // Keep normal application updates inside standard install directories below the 45 escalation gate
        // when no tampering, parent hijack, or memory spike occurred.
        if ((isUnsignedInstallUpdate || (isHashChanged && !becameUntrusted)) &&
            isStandardInstall &&
            !isNewParent &&
            !isCommitSpike)
        {
            delta = Math.Min(delta, 16);
        }

        bool trustOverride = baseline.TrustState == BaselineTrustState.UserTrusted && !isHashChanged && !isNewParent;
        if (trustOverride && reasons.Count > 0)
        {
            delta = Math.Max(0, delta - 15);
        }

        bool matches = reasons.Count == 0;
        return new BaselineDriftEvaluation
        {
            HasPriorBaseline = true,
            MatchesBaseline = matches,
            IsHashChanged = isHashChanged,
            IsNewParent = isNewParent,
            IsNewDestination = isNewDest,
            IsNewCommandPattern = isNewCmd,
            IsCommitSpike = isCommitSpike,
            IsTrustOverrideAllowed = trustOverride,
            DriftRiskDelta = delta,
            DriftReasons = reasons
        };
    }

    /// <summary>
    /// Evaluates drift against the current baseline and updates the learned baseline ONLY if
    /// <paramref name="allowLearnUpdate"/> is true (so high-risk threats never poison the baseline).
    /// </summary>
    public BaselineDriftEvaluation ObserveAndMaybeLearn(
        SentinelTriggerEvent trigger,
        string? sha256,
        SignatureInfo? signature,
        ProcessMemoryAnomalySnapshot? memory,
        string? normalizedCommandPattern,
        bool allowLearnUpdate)
    {
        var drift = EvaluateDrift(trigger, sha256, signature, memory, normalizedCommandPattern);
        if (!allowLearnUpdate)
            return drift;

        RecordBenignObservation(trigger, sha256, signature, memory, normalizedCommandPattern);
        return drift;
    }

    public void RecordBenignObservation(
        SentinelTriggerEvent trigger,
        string? sha256,
        SignatureInfo? signature,
        ProcessMemoryAnomalySnapshot? memory,
        string? normalizedCommandPattern,
        BaselineTrustState? forceTrustState = null)
    {
        ArgumentNullException.ThrowIfNull(trigger);
        string key = NormalizeProgramKey(trigger.ExecutablePath, trigger.ProcessName);
        var now = trigger.ObservedAtUtc == default ? DateTimeOffset.UtcNow : trigger.ObservedAtUtc;
        string procName = string.IsNullOrWhiteSpace(trigger.ProcessName)
            ? (string.IsNullOrWhiteSpace(trigger.ExecutablePath) ? "unknown" : ExtractFileNameCrossPlatform(trigger.ExecutablePath))
            : trigger.ProcessName.Trim();

        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();

            var existing = ReadBaselineInternal(conn, key);
            var hashes = existing is not null ? new List<string>(existing.KnownSha256Hashes) : new List<string>();
            var parents = existing is not null ? new List<string>(existing.KnownParentNames) : new List<string>();
            var cmds = existing is not null ? new List<string>(existing.KnownCommandPatterns) : new List<string>();
            var dests = existing is not null ? new List<string>(existing.KnownDestinations) : new List<string>();

            AddDistinctBounded(hashes, sha256, StringComparer.OrdinalIgnoreCase);
            string normalizedParent = NormalizeProcessBaseName(trigger.ParentName);
            AddDistinctBounded(parents, !string.IsNullOrWhiteSpace(normalizedParent) ? normalizedParent : trigger.ParentName, StringComparer.OrdinalIgnoreCase);
            AddDistinctBounded(cmds, normalizedCommandPattern, StringComparer.Ordinal);
            string? domainDest = NormalizeNetworkDestination(trigger.DomainOrSni, null);
            string? endpointDest = NormalizeNetworkDestination(null, trigger.RemoteEndpoint);
            AddDistinctBounded(dests, domainDest, StringComparer.OrdinalIgnoreCase);
            AddDistinctBounded(dests, endpointDest, StringComparer.OrdinalIgnoreCase);

            long count = (existing?.ObservationCount ?? 0) + 1;
            double commitMb = memory is { ScanSucceeded: true } ? memory.PrivateCommitMb : (existing?.AveragePrivateCommitMb ?? 0);
            double prevAvg = existing?.AveragePrivateCommitMb ?? commitMb;
            double avgCommit = count <= 1 ? commitMb : ((prevAvg * (count - 1)) + commitMb) / count;
            double peakCommit = Math.Max(existing?.PeakPrivateCommitMb ?? 0, commitMb);
            bool sawJit = (existing?.SawExpectedRwxJit ?? false) || (memory is { PrivateRwxRegionCount: > 0, IsKnownJitProcess: true });

            var trust = forceTrustState ?? existing?.TrustState ?? BaselineTrustState.Neutral;
            var firstSeen = existing?.FirstSeenUtc ?? now;

            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                INSERT OR REPLACE INTO behavior_baselines (
                    program_key, process_name, executable_path, latest_sha256, known_hashes_json,
                    signature_status, publisher, is_os_binary, known_parents_json, known_commands_json,
                    known_destinations_json, avg_commit_mb, peak_commit_mb, saw_expected_rwx,
                    observation_count, first_seen_utc, last_seen_utc, trust_state
                ) VALUES (
                    @key, @pn, @ep, @sha, @hj,
                    @ss, @pub, @os, @pj, @cj,
                    @dj, @avg, @peak, @rwx,
                    @cnt, @fs, @ls, @ts
                );
            ";
            cmd.Parameters.AddWithValue("@key", key);
            cmd.Parameters.AddWithValue("@pn", procName);
            cmd.Parameters.AddWithValue("@ep", (object?)trigger.ExecutablePath ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@sha", (object?)(sha256 ?? existing?.LatestSha256) ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@hj", JsonSerializer.Serialize(hashes, JsonOpts));
            cmd.Parameters.AddWithValue("@ss", (signature?.Status ?? existing?.SignatureStatus ?? SignatureStatus.Unknown).ToString());
            cmd.Parameters.AddWithValue("@pub", (object?)(signature?.Publisher ?? existing?.Publisher) ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@os", (signature?.IsOsBinary ?? existing?.IsOsBinary ?? false) ? 1 : 0);
            cmd.Parameters.AddWithValue("@pj", JsonSerializer.Serialize(parents, JsonOpts));
            cmd.Parameters.AddWithValue("@cj", JsonSerializer.Serialize(cmds, JsonOpts));
            cmd.Parameters.AddWithValue("@dj", JsonSerializer.Serialize(dests, JsonOpts));
            cmd.Parameters.AddWithValue("@avg", avgCommit);
            cmd.Parameters.AddWithValue("@peak", peakCommit);
            cmd.Parameters.AddWithValue("@rwx", sawJit ? 1 : 0);
            cmd.Parameters.AddWithValue("@cnt", count);
            cmd.Parameters.AddWithValue("@fs", firstSeen.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("@ls", now.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("@ts", (int)trust);
            cmd.ExecuteNonQuery();
        }
    }

    public void SetTrustState(string? executablePath, string? processName, BaselineTrustState state)
    {
        string key = NormalizeProgramKey(executablePath, processName);
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE behavior_baselines SET trust_state = @ts WHERE program_key = @key;";
            cmd.Parameters.AddWithValue("@ts", (int)state);
            cmd.Parameters.AddWithValue("@key", key);
            int rows = cmd.ExecuteNonQuery();
            if (rows == 0)
            {
                var synthetic = new SentinelTriggerEvent
                {
                    TriggerKind = SentinelTriggerKind.ManualAudit,
                    ProcessName = !string.IsNullOrWhiteSpace(processName)
                        ? processName
                        : (!string.IsNullOrWhiteSpace(executablePath) ? ExtractFileNameCrossPlatform(executablePath) : "unknown"),
                    ExecutablePath = executablePath,
                    ObservedAtUtc = DateTimeOffset.UtcNow
                };
                // Exit lock cleanly isn't needed because Monitor is reentrant, but write directly via RecordBenignObservation
                RecordBenignObservation(synthetic, null, null, null, null, state);
            }
        }
    }

    public BaselineReadinessStatus GetReadiness(int recommendedPrograms = 60, double recommendedHours = 168.0)
    {
        recommendedPrograms = Math.Max(1, recommendedPrograms);
        recommendedHours = Math.Max(0.0, recommendedHours);

        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN observation_count >= 3 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN trust_state = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN trust_state = 2 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(observation_count), 0),
                    MIN(first_seen_utc),
                    MAX(last_seen_utc)
                FROM behavior_baselines;
            ";

            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
            {
                return new BaselineReadinessStatus
                {
                    SummaryMessage = "Fresh install: 0 learned programs yet (programs only, 0% user tracking)."
                };
            }

            int learnedCount = reader.GetInt32(0);
            int seasonedCount = reader.GetInt32(1);
            int trustedCount = reader.GetInt32(2);
            int flaggedCount = reader.GetInt32(3);
            long totalObs = reader.GetInt64(4);
            double obsHours = 0;

            if (!reader.IsDBNull(5) && !reader.IsDBNull(6))
            {
                long minSec = reader.GetInt64(5);
                long maxSec = reader.GetInt64(6);
                obsHours = Math.Max(0, (maxSec - minSec) / 3600.0);
            }

            int requiredSeasoned = Math.Max(1, Math.Min(recommendedPrograms, (int)Math.Ceiling(recommendedPrograms * 0.5)));
            double progRatio = Math.Min(1.0, learnedCount / (double)recommendedPrograms);
            double seasonedRatio = Math.Min(1.0, seasonedCount / (double)requiredSeasoned);
            double timeRatio = recommendedHours > 0
                ? Math.Min(1.0, obsHours / recommendedHours)
                : Math.Min(1.0, totalObs / (double)(recommendedPrograms * 4));

            // Reaching 100% maturity requires multi-day/week real software observation, not a quick burst of starts.
            double readinessPct = learnedCount == 0
                ? 0
                : Math.Round(((progRatio * 0.35) + (seasonedRatio * 0.20) + (timeRatio * 0.45)) * 100.0, 0);

            bool mature = learnedCount >= recommendedPrograms &&
                          seasonedCount >= requiredSeasoned &&
                          (recommendedHours <= 0 ? totalObs >= recommendedPrograms * 4L : obsHours >= recommendedHours);

            string spanDisplay = recommendedHours >= 48.0
                ? $"{obsHours / 24.0:F1}/{recommendedHours / 24.0:F0} days"
                : $"{obsHours:F1}/{recommendedHours:F1}h";

            string msg = mature
                ? $"Baseline mature ({learnedCount} programs, {seasonedCount} seasoned, {totalObs} obs over {obsHours / 24.0:F1} days — click to inspect)."
                : $"Learning software: {learnedCount}/{recommendedPrograms} apps • {seasonedCount}/{requiredSeasoned} seasoned (3+ runs) • {spanDisplay} ({readinessPct:F0}% — click to inspect)";

            return new BaselineReadinessStatus
            {
                LearnedProgramCount = learnedCount,
                SeasonedProgramCount = seasonedCount,
                UserTrustedCount = trustedCount,
                UserFlaggedCount = flaggedCount,
                TotalObservations = totalObs,
                ObservationHours = obsHours,
                ReadinessPercent = readinessPct,
                IsBaselineMature = mature,
                SummaryMessage = msg
            };
        }
    }

    public IReadOnlyList<BehaviorBaselineRecord> GetAllBaselines(int limit = 250)
    {
        var list = new List<BehaviorBaselineRecord>();
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT * FROM behavior_baselines ORDER BY last_seen_utc DESC LIMIT @lim;";
            cmd.Parameters.AddWithValue("@lim", Math.Clamp(limit, 1, 2000));

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(MapBaseline(reader));
            }
        }
        return list;
    }

    public void SaveDecision(SentinelDecisionRecord decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                INSERT OR REPLACE INTO sentinel_decisions (
                    id, observed_at_utc, decided_at_utc, was_delayed, mode, trigger_kind,
                    highest_tier, action_taken, pid, process_name, executable_path,
                    final_risk_score, is_undone, containment_ref_id, record_json
                ) VALUES (
                    @id, @obs, @dec, @del, @mode, @trig,
                    @tier, @act, @pid, @pn, @ep,
                    @risk, @undone, @cref, @json
                );
            ";
            cmd.Parameters.AddWithValue("@id", decision.Id);
            cmd.Parameters.AddWithValue("@obs", decision.ObservedAtUtc.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("@dec", decision.DecidedAtUtc.ToUnixTimeSeconds());
            cmd.Parameters.AddWithValue("@del", decision.WasDelayedEvaluation ? 1 : 0);
            cmd.Parameters.AddWithValue("@mode", (int)decision.ModeAtDecision);
            cmd.Parameters.AddWithValue("@trig", (int)decision.TriggerKind);
            cmd.Parameters.AddWithValue("@tier", (int)decision.HighestTierUsed);
            cmd.Parameters.AddWithValue("@act", (int)decision.ActionTaken);
            cmd.Parameters.AddWithValue("@pid", decision.Pid);
            cmd.Parameters.AddWithValue("@pn", decision.ProcessName);
            cmd.Parameters.AddWithValue("@ep", (object?)decision.ExecutablePath ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@risk", decision.FinalRiskScore);
            cmd.Parameters.AddWithValue("@undone", decision.IsUndone ? 1 : 0);
            cmd.Parameters.AddWithValue("@cref", (object?)decision.ContainmentRefId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("@json", JsonSerializer.Serialize(decision, JsonOpts));
            cmd.ExecuteNonQuery();
        }
    }

    public void MarkDecisionUndone(string decisionId) =>
        UpdateDecisionRecord(decisionId, rec => rec with { IsUndone = true, IsReviewed = true }, setUndoneColumn: true);

    public bool MarkDecisionReviewed(string decisionId) =>
        UpdateDecisionRecord(decisionId, rec => rec with { IsReviewed = true }, setUndoneColumn: false);

    public int MarkProgramDecisionsReviewed(string? executablePath, string? processName)
    {
        string targetKey = NormalizeProgramKey(executablePath, processName);
        var matches = GetDecisionsByNormalizedProgramKey(targetKey, executablePath, processName, 500);
        int count = 0;
        foreach (var m in matches)
        {
            if (!m.IsReviewed && MarkDecisionReviewed(m.Id))
                count++;
        }
        return count;
    }

    public int DeleteDecisionsForProgram(string? executablePath, string? processName, bool onlyUnreviewed = false)
    {
        string targetKey = NormalizeProgramKey(executablePath, processName);
        var matches = GetDecisionsByNormalizedProgramKey(targetKey, executablePath, processName, 500);
        int deleted = 0;
        foreach (var m in matches)
        {
            if (onlyUnreviewed && m.IsReviewed) continue;
            if (DeleteDecision(m.Id))
                deleted++;
        }
        return deleted;
    }

    private List<SentinelDecisionRecord> GetDecisionsByNormalizedProgramKey(
        string targetKey,
        string? executablePath,
        string? processName,
        int limit)
    {
        var direct = GetDecisionsForProgram(executablePath, processName, limit);
        var byId = new Dictionary<string, SentinelDecisionRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in direct)
        {
            if (string.Equals(NormalizeProgramKey(d.ExecutablePath, d.ProcessName), targetKey, StringComparison.OrdinalIgnoreCase))
                byId[d.Id] = d;
        }

        // Fallback scan across recent decisions for special keys like "DNS Client" where ExecutablePath == "DNS Client" or empty
        foreach (var d in GetRecentDecisions(Math.Max(limit, 500)))
        {
            if (string.Equals(NormalizeProgramKey(d.ExecutablePath, d.ProcessName), targetKey, StringComparison.OrdinalIgnoreCase))
                byId[d.Id] = d;
        }

        return byId.Values.ToList();
    }

    public bool DeleteDecision(string decisionId)
    {
        if (string.IsNullOrWhiteSpace(decisionId)) return false;
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM sentinel_decisions WHERE id = @id;";
            cmd.Parameters.AddWithValue("@id", decisionId);
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    private bool UpdateDecisionRecord(string decisionId, Func<SentinelDecisionRecord, SentinelDecisionRecord> transform, bool setUndoneColumn)
    {
        if (string.IsNullOrWhiteSpace(decisionId)) return false;
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();

            using var select = conn.CreateCommand();
            select.CommandText = "SELECT record_json FROM sentinel_decisions WHERE id = @id LIMIT 1;";
            select.Parameters.AddWithValue("@id", decisionId);
            string? json = select.ExecuteScalar() as string;
            if (string.IsNullOrWhiteSpace(json)) return false;

            var record = JsonSerializer.Deserialize<SentinelDecisionRecord>(json, JsonOpts);
            if (record is null) return false;

            var updated = transform(record);
            using var update = conn.CreateCommand();
            update.CommandText = setUndoneColumn
                ? "UPDATE sentinel_decisions SET is_undone = 1, record_json = @json WHERE id = @id;"
                : "UPDATE sentinel_decisions SET record_json = @json WHERE id = @id;";
            update.Parameters.AddWithValue("@json", JsonSerializer.Serialize(updated, JsonOpts));
            update.Parameters.AddWithValue("@id", decisionId);
            return update.ExecuteNonQuery() > 0;
        }
    }

    public IReadOnlyList<SentinelDecisionRecord> GetRecentDecisions(int limit = 200)
    {
        var list = new List<SentinelDecisionRecord>();
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT record_json FROM sentinel_decisions ORDER BY decided_at_utc DESC LIMIT @lim;";
            cmd.Parameters.AddWithValue("@lim", Math.Clamp(limit, 1, 1000));

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string json = reader.GetString(0);
                var rec = JsonSerializer.Deserialize<SentinelDecisionRecord>(json, JsonOpts);
                if (rec is not null)
                    list.Add(rec);
            }
        }
        return list;
    }

    public void ClearDecisions()
    {
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM sentinel_decisions;";
            cmd.ExecuteNonQuery();
        }
    }

    /// <summary>
    /// Removes stale pathless synthetic "(pid XXXXX)" noise rows left behind when short-lived processes exited
    /// before image resolution in earlier versions, keeping any real program paths or high-severity alerts intact.
    /// </summary>
    public int PruneSyntheticPidNoise()
    {
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                DELETE FROM sentinel_decisions
                WHERE (executable_path IS NULL OR TRIM(executable_path) = '')
                  AND (process_name LIKE '(pid %' OR process_name LIKE 'PID %' OR process_name LIKE '(none%')
                  AND is_undone = 0
                  AND action_taken <= 2;

                DELETE FROM behavior_baselines
                WHERE (executable_path IS NULL OR TRIM(executable_path) = '')
                  AND (program_key LIKE 'name:(pid %' OR program_key LIKE 'name:pid %' OR program_key LIKE 'name:(none%');
            ";
            return cmd.ExecuteNonQuery();
        }
    }

    private const string FalseReviewCleanupMigrationKey = "v26_5_uninstaller_and_dns_cleanup";

    private static readonly HashSet<string> LegacyNonThreatFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "BackgroundNoWindow",
        "RunsAsService",
        "AutoStartPersistence",
        "SilentBackgroundStartup",
        "CommitManagerLeakAlert"
    };

    private static readonly HashSet<string> KnownJitBasenamesForCleanup = new(StringComparer.OrdinalIgnoreCase)
    {
        "spectragravity.app.exe",
        "spectranetworkmanager.exe",
        "spectranetworkmanager.browserhost.exe",
        "spectracommitmanager.app.exe",
        "spectracommitmanager.probe.exe",
        "msedgewebview2.exe",
        "discord.exe",
        "antigravity.exe",
        "language_server.exe",
        "language_server_windows_x64.exe",
        "code.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "powershell.exe",
        "pwsh.exe",
        "ngentask.exe",
        "ngen.exe",
        "mscorsvw.exe",
        "taskhostw.exe",
        "testhost.exe",
        "vstest.console.exe"
    };

    /// <summary>
    /// One-time idempotent cleanup removing stale pre-v2.6.1 false-positive ObserveOnly review rows
    /// while preserving genuine threats (Temp/Downloads, LOLBins, C2/DGA/GeoFence, unbacked RWX on non-JIT apps, user-reviewed/undone items).
    /// </summary>
    public int PruneLegacyFalseReviewAlertsOnce(bool force = false)
    {
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            return PruneLegacyFalseReviewAlertsOnceInternal(conn, force);
        }
    }

    private static int PruneLegacyFalseReviewAlertsOnceInternal(SqliteConnection conn, bool force)
    {
        if (!force)
        {
            using var check = conn.CreateCommand();
            check.CommandText = "SELECT value FROM schema_meta WHERE key = @k LIMIT 1;";
            check.Parameters.AddWithValue("@k", FalseReviewCleanupMigrationKey);
            if (check.ExecuteScalar() is not null)
                return 0;
        }

        var toDelete = new List<string>();
        var staleUnsignedUpdateKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var sel = conn.CreateCommand())
        {
            sel.CommandText = "SELECT id, record_json FROM sentinel_decisions WHERE action_taken = @obs AND is_undone = 0;";
            sel.Parameters.AddWithValue("@obs", (int)SentinelActionKind.ObserveOnly);
            using var r = sel.ExecuteReader();
            while (r.Read())
            {
                string id = r.GetString(0);
                var rec = JsonSerializer.Deserialize<SentinelDecisionRecord>(r.GetString(1), JsonOpts);
                if (rec is null)
                {
                    toDelete.Add(id);
                    continue;
                }

                if (rec.IsReviewed || rec.IsUndone)
                    continue;

                if (!HasRealThreatEvidenceForMigration(rec))
                {
                    toDelete.Add(id);
                    if (!string.IsNullOrWhiteSpace(rec.ExecutablePath) &&
                        SpectraNetworkManager.Core.Ai.GatekeeperSentinelEngine.IsStandardInstallDirectory(rec.ExecutablePath) &&
                        rec.BaselineDriftReasons.Any(d => d.Contains("Binary SHA-256 changed", StringComparison.OrdinalIgnoreCase)))
                    {
                        staleUnsignedUpdateKeys.Add(NormalizeProgramKey(rec.ExecutablePath, rec.ProcessName));
                    }
                }
            }
        }

        using var tx = conn.BeginTransaction();
        int deleted = 0;
        if (toDelete.Count > 0)
        {
            using var del = conn.CreateCommand();
            del.Transaction = tx;
            del.CommandText = "DELETE FROM sentinel_decisions WHERE id = @id;";
            var idParam = del.CreateParameter();
            idParam.ParameterName = "@id";
            del.Parameters.Add(idParam);

            foreach (var id in toDelete)
            {
                idParam.Value = id;
                deleted += del.ExecuteNonQuery();
            }
        }

        if (staleUnsignedUpdateKeys.Count > 0)
        {
            using var resetHash = conn.CreateCommand();
            resetHash.Transaction = tx;
            resetHash.CommandText = "UPDATE behavior_baselines SET latest_sha256 = NULL, known_hashes_json = '[]' WHERE program_key = @pk AND signature_status != 'Valid';";
            var pkParam = resetHash.CreateParameter();
            pkParam.ParameterName = "@pk";
            resetHash.Parameters.Add(pkParam);
            foreach (var pk in staleUnsignedUpdateKeys)
            {
                pkParam.Value = pk;
                resetHash.ExecuteNonQuery();
            }
        }

        using (var mark = conn.CreateCommand())
        {
            mark.Transaction = tx;
            mark.CommandText = "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (@k, '1');";
            mark.Parameters.AddWithValue("@k", FalseReviewCleanupMigrationKey);
            mark.ExecuteNonQuery();
        }

        tx.Commit();
        return deleted;
    }

    private static bool HasRealThreatEvidenceForMigration(SentinelDecisionRecord rec)
    {
        if (!string.IsNullOrWhiteSpace(rec.ExecutablePath) &&
            (rec.ExecutablePath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
             rec.ExecutablePath.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase) ||
             rec.ExecutablePath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        string exeBase = ExtractFileNameCrossPlatform(!string.IsNullOrWhiteSpace(rec.ExecutablePath) ? rec.ExecutablePath : rec.ProcessName);
        if (!exeBase.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            exeBase += ".exe";
        bool isKnownJit = KnownJitBasenamesForCleanup.Contains(exeBase);
        bool isStandardInstall = SpectraNetworkManager.Core.Ai.GatekeeperSentinelEngine.IsStandardInstallDirectory(rec.ExecutablePath);
        bool isWindowsPath = !string.IsNullOrWhiteSpace(rec.ExecutablePath) &&
                             rec.ExecutablePath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase);
        bool isStandardInstallRxOnly = (isStandardInstall || isWindowsPath) &&
                                       rec.MemorySnapshot is { PrivateRwxRegionCount: 0 };

        foreach (var flag in rec.EvidenceFlags)
        {
            if (LegacyNonThreatFlags.Contains(flag))
                continue;

            if ((isKnownJit || isStandardInstallRxOnly) && flag.Equals("UnbackedPrivateRwxMemory", StringComparison.OrdinalIgnoreCase))
                continue;

            if ((isStandardInstall || isKnownJit) && flag.Equals("UnsignedNetworkListener", StringComparison.OrdinalIgnoreCase))
                continue;

            if (flag.Equals("EncodedPowerShell", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(NormalizeProcessBaseName(rec.ParentName), "spectranetworkmanager.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (string.Equals(rec.ProcessName?.Trim(), "DNS Client", StringComparison.OrdinalIgnoreCase) &&
                flag.Equals("DgaDnsQuery", StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrWhiteSpace(rec.DeepAiModelUsed) ||
                 string.IsNullOrWhiteSpace(rec.DomainOrSni) ||
                 rec.Summary.Contains("no suspicious activit", StringComparison.OrdinalIgnoreCase) ||
                 rec.Summary.Contains("false positive", StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (isStandardInstall &&
                flag.Equals("PeriodicC2Beaconing", StringComparison.OrdinalIgnoreCase) &&
                (rec.FinalRiskScore < 45 ||
                 rec.Summary.Contains("verified and safe", StringComparison.OrdinalIgnoreCase) ||
                 (!string.IsNullOrWhiteSpace(rec.DeepAiModelUsed) &&
                  (!rec.Summary.Contains("Malicious", StringComparison.OrdinalIgnoreCase) ||
                   rec.Summary.Contains("not confirm malicious", StringComparison.OrdinalIgnoreCase) ||
                   rec.Summary.Contains("no malicious", StringComparison.OrdinalIgnoreCase)))))
            {
                continue;
            }

            return true;
        }

        return false;
    }

    public bool SetTrustStateByKey(string programKey, BaselineTrustState state)
    {
        if (string.IsNullOrWhiteSpace(programKey)) return false;
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE behavior_baselines SET trust_state = @ts WHERE program_key = @key;";
            cmd.Parameters.AddWithValue("@ts", (int)state);
            cmd.Parameters.AddWithValue("@key", programKey);
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public bool DeleteBaselineByKey(string programKey)
    {
        if (string.IsNullOrWhiteSpace(programKey)) return false;
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM behavior_baselines WHERE program_key = @key;";
            cmd.Parameters.AddWithValue("@key", programKey);
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public bool DeleteBaseline(string? executablePath, string? processName) =>
        DeleteBaselineByKey(NormalizeProgramKey(executablePath, processName));

    public bool ResetBaselineByKey(string programKey)
    {
        if (string.IsNullOrWhiteSpace(programKey)) return false;
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                UPDATE behavior_baselines
                SET latest_sha256 = NULL,
                    known_hashes_json = '[]',
                    known_parents_json = '[]',
                    known_commands_json = '[]',
                    known_destinations_json = '[]',
                    avg_commit_mb = 0,
                    peak_commit_mb = 0,
                    saw_expected_rwx = 0,
                    observation_count = 0,
                    first_seen_utc = @now,
                    last_seen_utc = @now,
                    trust_state = 0
                WHERE program_key = @key;";
            cmd.Parameters.AddWithValue("@now", now);
            cmd.Parameters.AddWithValue("@key", programKey);
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public int ClearAllBaselines()
    {
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM behavior_baselines;";
            return cmd.ExecuteNonQuery();
        }
    }

    public IReadOnlyList<SentinelDecisionRecord> GetDecisionsForProgram(string? executablePath, string? processName, int limit = 60)
    {
        var list = new List<SentinelDecisionRecord>();
        lock (_sync)
        {
            using var conn = new SqliteConnection($"Data Source={_dbPath}");
            conn.Open();
            using var cmd = conn.CreateCommand();

            if (!string.IsNullOrWhiteSpace(executablePath))
            {
                cmd.CommandText = @"
                    SELECT record_json FROM sentinel_decisions
                    WHERE LOWER(executable_path) = LOWER(@ep) OR LOWER(process_name) = LOWER(@pn)
                    ORDER BY decided_at_utc DESC LIMIT @lim;";
                cmd.Parameters.AddWithValue("@ep", executablePath.Trim());
                cmd.Parameters.AddWithValue("@pn", processName?.Trim() ?? string.Empty);
            }
            else
            {
                cmd.CommandText = @"
                    SELECT record_json FROM sentinel_decisions
                    WHERE LOWER(process_name) = LOWER(@pn)
                    ORDER BY decided_at_utc DESC LIMIT @lim;";
                cmd.Parameters.AddWithValue("@pn", processName?.Trim() ?? string.Empty);
            }

            cmd.Parameters.AddWithValue("@lim", Math.Clamp(limit, 1, 500));
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string json = reader.GetString(0);
                var rec = JsonSerializer.Deserialize<SentinelDecisionRecord>(json, JsonOpts);
                if (rec is not null)
                    list.Add(rec);
            }
        }
        return list;
    }

    private static BehaviorBaselineRecord? ReadBaselineInternal(SqliteConnection conn, string key)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM behavior_baselines WHERE program_key = @key LIMIT 1;";
        cmd.Parameters.AddWithValue("@key", key);
        using var reader = cmd.ExecuteReader();
        return reader.Read() ? MapBaseline(reader) : null;
    }

    private static BehaviorBaselineRecord MapBaseline(SqliteDataReader r)
    {
        _ = Enum.TryParse<SignatureStatus>(r.GetString(5), ignoreCase: true, out var sigStatus);
        return new BehaviorBaselineRecord
        {
            ProgramKey = r.GetString(0),
            ProcessName = r.GetString(1),
            ExecutablePath = r.IsDBNull(2) ? null : r.GetString(2),
            LatestSha256 = r.IsDBNull(3) ? null : r.GetString(3),
            KnownSha256Hashes = DeserializeStringList(r.GetString(4)),
            SignatureStatus = sigStatus,
            Publisher = r.IsDBNull(6) ? null : r.GetString(6),
            IsOsBinary = r.GetInt32(7) == 1,
            KnownParentNames = DeserializeStringList(r.GetString(8)),
            KnownCommandPatterns = DeserializeStringList(r.GetString(9)),
            KnownDestinations = DeserializeStringList(r.GetString(10)),
            AveragePrivateCommitMb = r.GetDouble(11),
            PeakPrivateCommitMb = r.GetDouble(12),
            SawExpectedRwxJit = r.GetInt32(13) == 1,
            ObservationCount = r.GetInt64(14),
            FirstSeenUtc = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(15)),
            LastSeenUtc = DateTimeOffset.FromUnixTimeSeconds(r.GetInt64(16)),
            TrustState = (BaselineTrustState)r.GetInt32(17)
        };
    }

    private static IReadOnlyList<string> DeserializeStringList(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json, JsonOpts) ?? (IReadOnlyList<string>)Array.Empty<string>();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private static void AddDistinctBounded(List<string> list, string? item, StringComparer comparer)
    {
        if (string.IsNullOrWhiteSpace(item)) return;
        string trimmed = item.Trim();
        if (list.Contains(trimmed, comparer)) return;
        if (list.Count >= MaxListItems)
            list.RemoveAt(0);
        list.Add(trimmed);
    }
}
