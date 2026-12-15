using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Settings;

namespace SpectraCommitManager.Core.Services;

/// <summary>
/// Persists per-app baseline commit observations collected over time (especially while profiles
/// run in Observe mode) and computes outlier-resistant MIN COMMIT MB recommendations.
/// </summary>
public sealed class ProfileObservationStore
{
    public const int MinTicksForRecommendation = 18;
    public const int StrongBaselineTicks = 180;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string _path;
    private readonly object _sync = new();
    private readonly Dictionary<string, ProfileObservation> _observations = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _lastSaveUtc = DateTime.MinValue;
    private bool _dirty;

    public ProfileObservationStore(string? path = null)
    {
        _path = path ?? CommitStoragePaths.ObservationsPath;
        Load();
    }

    public ProfileObservation? GetObservation(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return null;
        lock (_sync)
        {
            return _observations.TryGetValue(profileId, out ProfileObservation? obs) ? obs : null;
        }
    }

    public IReadOnlyDictionary<string, ProfileObservation> SnapshotAll()
    {
        lock (_sync)
        {
            return new Dictionary<string, ProfileObservation>(_observations, StringComparer.OrdinalIgnoreCase);
        }
    }

    public void Ingest(
        IReadOnlyList<ProcessWorkerNode> nodes,
        IReadOnlyList<CommitLeakAlert> alerts,
        ProfileCatalog catalog,
        DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(alerts);
        ArgumentNullException.ThrowIfNull(catalog);

        var alertPidSet = new HashSet<int>(alerts.Select(a => a.ProcessId));

        var grouped = nodes
            .Where(n => n.ProcessId > 4)
            .GroupBy(n =>
            {
                string id = string.IsNullOrEmpty(n.ProfileId) ? catalog.ResolveProfile(n.ProcessName).Id : n.ProfileId;
                return id;
            }, StringComparer.OrdinalIgnoreCase);

        lock (_sync)
        {
            foreach (var g in grouped)
            {
                string profileId = g.Key;
                if (string.IsNullOrWhiteSpace(profileId) ||
                    string.Equals(profileId, "generic-default", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                AppProfile? prof = catalog.Profiles.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
                if (prof is { IsIgnored: true }) continue;

                _observations.TryGetValue(profileId, out ProfileObservation? cur);
                cur ??= new ProfileObservation
                {
                    ProfileId = profileId,
                    FirstObservedUtc = nowUtc,
                    LastObservedUtc = nowUtc,
                };

                var roleSet = new HashSet<string>(cur.ObservedRoles, StringComparer.OrdinalIgnoreCase);
                double familyTotalMb = 0;
                double rootMaxMb = cur.RootPeakMb;
                bool anyAlertInGroup = false;

                int helperCountThisTick = 0;
                int helperSamples = cur.HelperSampleCount;
                double helperMean = cur.HelperCommitMeanMb;
                double helperM2 = cur.HelperCommitM2;
                double helperPeak = cur.HelperPeakMb;
                double helperColdMean = cur.HelperColdMeanMb;
                int extremeSpikes = cur.ExtremeSpikeCount;

                foreach (ProcessWorkerNode n in g)
                {
                    familyTotalMb += n.PrivateCommitMb;
                    roleSet.Add(n.Role.ToString());
                    if (alertPidSet.Contains(n.ProcessId)) anyAlertInGroup = true;

                    if (n.Role == WorkerRole.RootHost && n.PrivateCommitMb > rootMaxMb)
                    {
                        rootMaxMb = n.PrivateCommitMb;
                    }

                    if (!n.IsProtectedFromRecycle && n.PrivateCommitMb > 0)
                    {
                        helperCountThisTick++;
                        if (n.PrivateCommitMb > helperPeak)
                        {
                            helperPeak = n.PrivateCommitMb;
                        }

                        // Skip tiny background utility workers (< 25 MB) when modeling steady-state helper averages
                        // so lightweight audio/network/crash utilities do not pull browser/Electron thresholds down.
                        if (n.PrivateCommitMb >= 25.0)
                        {
                            UpdateWelford(n.PrivateCommitMb, ref helperSamples, ref helperMean, ref helperM2, ref extremeSpikes, spikeFloorMb: 500.0);
                            helperColdMean += (n.NotResidentApproxMb - helperColdMean) / helperSamples;
                        }
                    }
                }

                int nextTicks = cur.TickSampleCount + 1;
                int familySamples = cur.FamilySampleCount;
                // Legacy upgraded observations have TickSampleCount > 0 but FamilySampleCount == 0;
                // reset any partial/zero mean so the independent Welford series starts unbiased.
                bool seedFreshFamily = familySamples == 0;
                double familyMean = seedFreshFamily ? 0.0 : cur.FamilyCommitMeanMb;
                double familyM2 = seedFreshFamily ? 0.0 : cur.FamilyCommitM2;
                int ignoredFamilySpikes = 0;
                if (familyTotalMb > 0.0)
                {
                    UpdateWelford(familyTotalMb, ref familySamples, ref familyMean, ref familyM2, ref ignoredFamilySpikes, spikeFloorMb: 600.0);
                }

                _observations[profileId] = cur with
                {
                    LastObservedUtc = nowUtc,
                    TickSampleCount = nextTicks,
                    HelperSampleCount = helperSamples,
                    MaxRecyclableHelpers = Math.Max(cur.MaxRecyclableHelpers, helperCountThisTick),
                    HelperCommitMeanMb = Math.Round(helperMean, 2),
                    HelperCommitM2 = Math.Round(helperM2, 2),
                    HelperPeakMb = Math.Round(helperPeak, 1),
                    HelperColdMeanMb = Math.Round(helperColdMean, 2),
                    RootPeakMb = Math.Round(rootMaxMb, 1),
                    FamilyPeakMb = Math.Round(Math.Max(cur.FamilyPeakMb, familyTotalMb), 1),
                    FamilySampleCount = familySamples,
                    FamilyCommitMeanMb = Math.Round(familyMean, 2),
                    FamilyCommitM2 = Math.Round(familyM2, 2),
                    ExtremeSpikeCount = extremeSpikes,
                    LeakAlertCount = cur.LeakAlertCount + (anyAlertInGroup ? 1 : 0),
                    ObservedRoles = roleSet.OrderBy(r => r, StringComparer.OrdinalIgnoreCase).ToList(),
                };
                _dirty = true;
            }
        }
    }

    public static ProfileRecommendation EvaluateRecommendation(AppProfile profile, ProfileObservation? obs)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (string.Equals(profile.Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            return new ProfileRecommendation(
                false,
                "Catch-All",
                "Catch-all bucket (no single-app baseline)",
                null,
                profile.Mode,
                "All Other Apps (Generic) groups miscellaneous single-instance/OS processes and does not use a single baseline.");
        }

        if (obs is null || obs.TickSampleCount == 0)
        {
            return new ProfileRecommendation(
                false,
                "Pending",
                "No observations yet",
                null,
                profile.Mode,
                "Run the application while SpectraCommitManager is polling to gather baseline commit telemetry.");
        }

        if (obs.TickSampleCount < MinTicksForRecommendation)
        {
            return new ProfileRecommendation(
                false,
                $"Learning ({obs.TickSampleCount}/{MinTicksForRecommendation})",
                string.Format(CultureInfo.InvariantCulture, "⏳ Learning ({0}/{1} ticks)", obs.TickSampleCount, MinTicksForRecommendation),
                null,
                profile.Mode,
                string.Format(
                    CultureInfo.InvariantCulture,
                    "Collecting initial baseline ({0}/{1} polling ticks). Keep using the app normally; a threshold recommendation unlocks after {1} ticks.",
                    obs.TickSampleCount,
                    MinTicksForRecommendation));
        }

        string confidence = obs.TickSampleCount >= StrongBaselineTicks ? "Strong" : "Early";
        if (obs.MaxRecyclableHelpers == 0 || obs.HelperSampleCount == 0)
        {
            return EvaluateNativeRecommendation(profile, obs, confidence);
        }

        double stdDev = obs.HelperStdDevMb;
        double steadyUpper = Math.Max(obs.HelperCommitMeanMb + (2.0 * stdDev), obs.HelperCommitMeanMb * 1.8);
        double appFloor = (obs.MaxRecyclableHelpers >= 4 || profile.IsChromiumBased) && obs.HelperPeakMb >= 250.0
            ? 400.0
            : 150.0;
        double baseTarget = Math.Max(steadyUpper, appFloor);

        // Blend steady-state headroom with peak behavior smoothly without overshooting above peak
        // or dropping sharply below multi-helper browser defaults on a single runaway spike.
        double bufferedPeak = obs.HelperPeakMb <= baseTarget * 1.35
            ? Math.Min(obs.HelperPeakMb * 1.10, baseTarget * 1.25)
            : baseTarget;

        double candidate = obs.ExtremeSpikeCount > 0 || obs.HelperPeakMb > baseTarget * 1.5
            ? Math.Max(baseTarget, Math.Min(obs.HelperPeakMb * 0.65, baseTarget * 1.5))
            : Math.Max(baseTarget, bufferedPeak);

        double rounded = Math.Clamp(Math.Ceiling(candidate / 25.0) * 25.0, 150.0, 4096.0);
        bool sawPressure = obs.HelperPeakMb >= rounded || obs.LeakAlertCount > 0;
        PolicyMode suggestedMode = profile.Mode == PolicyMode.Observe && sawPressure
            ? PolicyMode.ProposeNotify
            : profile.Mode;

        string summary = string.Format(
            CultureInfo.InvariantCulture,
            "📊 Avg {0:F0} / Peak {1:F0} MB → Rec {2:F0} MB ({3})",
            obs.HelperCommitMeanMb,
            obs.HelperPeakMb,
            rounded,
            confidence);

        string reasoning = string.Format(
            CultureInfo.InvariantCulture,
            "{0} baseline from {1} ticks ({2} helper samples, up to {3} helpers): steady mean {4:F1} MB (σ={5:F1} MB), cold avg {6:F1} MB, raw helper peak {7:F1} MB, leak alerts {8}. " +
            "Recommended MIN COMMIT MB = {9:F0} MB; suggested mode = {10}.",
            confidence,
            obs.TickSampleCount,
            obs.HelperSampleCount,
            obs.MaxRecyclableHelpers,
            obs.HelperCommitMeanMb,
            stdDev,
            obs.HelperColdMeanMb,
            obs.HelperPeakMb,
            obs.LeakAlertCount,
            rounded,
            suggestedMode);

        return new ProfileRecommendation(true, confidence, summary, rounded, suggestedMode, reasoning);
    }

    private static ProfileRecommendation EvaluateNativeRecommendation(AppProfile profile, ProfileObservation obs, string confidence)
    {
        double peakMb = Math.Max(obs.FamilyPeakMb, obs.RootPeakMb);
        bool hasFamilyMean = obs.FamilyCommitMeanMb > 0.1 && obs.FamilySampleCount > 0;
        double steadyUpper = hasFamilyMean
            ? Math.Max(obs.FamilyCommitMeanMb + (2.0 * obs.FamilyStdDevMb), obs.FamilyCommitMeanMb * 1.45)
            : peakMb * 1.25;

        double rawMonitor = obs.LeakAlertCount > 0 && hasFamilyMean
            ? Math.Max(steadyUpper, Math.Min(peakMb * 0.85, steadyUpper * 1.35))
            : Math.Max(steadyUpper, peakMb * 1.15);

        double roundedMonitor = Math.Clamp(Math.Ceiling(rawMonitor / 50.0) * 50.0, 200.0, 16384.0);
        PolicyMode suggested = obs.LeakAlertCount >= 3 && profile.Mode == PolicyMode.Observe
            ? PolicyMode.ProposeNotify
            : (profile.Mode == PolicyMode.Auto ? PolicyMode.ProposeNotify : profile.Mode);

        string summary = hasFamilyMean
            ? string.Format(CultureInfo.InvariantCulture, "📊 Native {0:F0} / Peak {1:F0} MB → Mon {2:F0} MB", obs.FamilyCommitMeanMb, peakMb, roundedMonitor)
            : string.Format(CultureInfo.InvariantCulture, "📊 Native Peak {0:F0} MB → Mon {1:F0} MB", peakMb, roundedMonitor);

        string reasoning = string.Format(
            CultureInfo.InvariantCulture,
            "{0} native baseline ({1} ticks, 0 recyclable helpers): {2}peak family {3:F1} MB, root peak {4:F1} MB, leak alerts {5}. " +
            "Monitor threshold >= {6:F0} MB (Advisory only: triggers Commit X-Ray / Graceful Close proposal when exceeded; never auto-recycles).",
            confidence,
            obs.TickSampleCount,
            hasFamilyMean ? string.Format(CultureInfo.InvariantCulture, "family avg {0:F1} MB (σ={1:F1} MB), ", obs.FamilyCommitMeanMb, obs.FamilyStdDevMb) : string.Empty,
            obs.FamilyPeakMb,
            obs.RootPeakMb,
            obs.LeakAlertCount,
            roundedMonitor);

        return new ProfileRecommendation(true, confidence, summary, roundedMonitor, suggested, reasoning);
    }

    private static void UpdateWelford(double rawMb, ref int count, ref double mean, ref double m2, ref int spikeCount, double spikeFloorMb)
    {
        double sampleMb = rawMb;
        if (count >= 20 && sampleMb > Math.Max(spikeFloorMb, mean * 3.0))
        {
            spikeCount++;
            sampleMb = mean * 2.5;
        }

        count++;
        double delta = sampleMb - mean;
        mean += delta / count;
        double delta2 = sampleMb - mean;
        m2 += delta * delta2;
    }

    public bool ResetObservation(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return false;
        lock (_sync)
        {
            if (!_observations.Remove(profileId)) return false;
            _dirty = true;
        }
        FlushIfDirty(force: true);
        return true;
    }

    public void FlushIfDirty(bool force = false)
    {
        List<ProfileObservation>? snapshot = null;
        lock (_sync)
        {
            if (!_dirty) return;
            if (!force && (DateTime.UtcNow - _lastSaveUtc).TotalSeconds < 60.0) return;

            snapshot = _observations.Values.OrderBy(o => o.ProfileId, StringComparer.OrdinalIgnoreCase).ToList();
            _dirty = false;
            _lastSaveUtc = DateTime.UtcNow;
        }

        WriteAtomic(snapshot);
    }

    private void WriteAtomic(List<ProfileObservation> items)
    {
        try
        {
            string? dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string temp = _path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(items, JsonOpts));
            File.Move(temp, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Keep running cleanly in memory if disk write fails transiently.
        }
    }

    private void Load()
    {
        if (!File.Exists(_path)) return;
        try
        {
            var loaded = JsonSerializer.Deserialize<List<ProfileObservation>>(File.ReadAllText(_path), JsonOpts);
            if (loaded is null) return;
            foreach (ProfileObservation item in loaded)
            {
                if (!string.IsNullOrWhiteSpace(item.ProfileId))
                {
                    _observations[item.ProfileId] = item;
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            try { File.Move(_path, _path + ".bad", overwrite: true); } catch { }
        }
    }
}
