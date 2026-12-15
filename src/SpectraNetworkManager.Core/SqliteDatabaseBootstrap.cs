using Microsoft.Data.Sqlite;

namespace SpectraNetworkManager.Core;

/// <summary>
/// Opens and initializes a SQLite database with automatic recovery when database files or
/// WAL/SHM sidecars in shared storage (e.g., %ProgramData%) are read-only to the current user.
/// </summary>
internal static class SqliteDatabaseBootstrap
{
    public static string OpenAndInitializeWithRecovery(
        string requestedDbPath,
        Action<SqliteConnection> initializeSchema,
        string? fallbackDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(requestedDbPath);
        ArgumentNullException.ThrowIfNull(initializeSchema);

        EnsureParentDirectory(requestedDbPath);

        // If the DB or its -wal/-shm sidecars exist with ReadOnly attributes or read-only ACLs,
        // repair them BEFORE opening SqliteConnection; otherwise SQLite can silently open read-only
        // when schema tables already exist and only fail later on a background write.
        bool canOpenPrimary = AreDbFilesWritable(requestedDbPath) || TryRepairWritableSidecars(requestedDbPath);

        if (canOpenPrimary)
        {
            try
            {
                OpenAndRun(requestedDbPath, initializeSchema);
                return requestedDbPath;
            }
            catch (Exception ex) when (IsReadOnlyOrAccessError(ex))
            {
                RotatingFileLogger.LogWarn(
                    $"SQLite database '{requestedDbPath}' could not be opened/initialized for write ({ex.Message}); attempting automatic recovery.");

                if (TryRepairWritableSidecars(requestedDbPath))
                {
                    try
                    {
                        OpenAndRun(requestedDbPath, initializeSchema);
                        RotatingFileLogger.LogInfo($"Recovered write access in place for SQLite database '{requestedDbPath}'.");
                        return requestedDbPath;
                    }
                    catch (Exception retryEx) when (IsReadOnlyOrAccessError(retryEx))
                    {
                        // Fall through to per-user writable fallback path below.
                    }
                }
            }
        }
        else
        {
            RotatingFileLogger.LogWarn(
                $"SQLite database '{requestedDbPath}' or its WAL/SHM sidecars are read-only for the current account; attempting per-user fallback.");
        }

        string fallbackDir = !string.IsNullOrWhiteSpace(fallbackDirectory)
            ? fallbackDirectory
            : EngineStoragePaths.UserBaseDirectory;
        string fallbackPath = Path.Combine(fallbackDir, Path.GetFileName(requestedDbPath));

        if (PathsEqual(requestedDbPath, fallbackPath))
            throw new UnauthorizedAccessException($"SQLite database '{requestedDbPath}' is read-only and has no distinct fallback path.");

        EnsureParentDirectory(fallbackPath);
        SeedFallbackDatabaseIfMissing(requestedDbPath, fallbackPath);
        TryRepairWritableSidecars(fallbackPath);
        OpenAndRun(fallbackPath, initializeSchema);

        RotatingFileLogger.LogWarn(
            $"Switched to writable per-user SQLite database '{fallbackPath}' because '{requestedDbPath}' is read-only under current user permissions.");
        return fallbackPath;
    }

    internal static bool IsReadOnlyOrAccessError(Exception ex)
    {
        if (ex is UnauthorizedAccessException)
            return true;

        if (ex is IOException && ex.HResult == unchecked((int)0x80070005))
            return true;

        if (ex is SqliteException sx)
        {
            return sx.SqliteErrorCode is 8 or 14
                || sx.SqliteExtendedErrorCode is 8 or 264 or 1032 or 1544
                || sx.Message.Contains("readonly", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static void OpenAndRun(string dbPath, Action<SqliteConnection> initializeSchema)
    {
        string cs = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate
        }.ToString();

        using var conn = new SqliteConnection(cs);
        conn.Open();
        initializeSchema(conn);
    }

    private static bool AreDbFilesWritable(string dbPath) =>
        EnsureFileWritable(dbPath, clearReadOnlyAttribute: false)
        && EnsureFileWritable(dbPath + "-wal", clearReadOnlyAttribute: false)
        && EnsureFileWritable(dbPath + "-shm", clearReadOnlyAttribute: false);

    private static bool TryRepairWritableSidecars(string dbPath)
    {
        SqliteConnection.ClearAllPools();

        string walPath = dbPath + "-wal";
        string shmPath = dbPath + "-shm";

        bool dbWritable = EnsureFileWritable(dbPath, clearReadOnlyAttribute: true);

        // Remove orphaned 0-byte WAL + SHM sidecars (commonly left behind by taskkill/crash under Admin/SYSTEM).
        TryDeleteEmptyWalAndShm(walPath, shmPath);

        bool walWritable = EnsureFileWritable(walPath, clearReadOnlyAttribute: true);
        bool shmWritable = EnsureFileWritable(shmPath, clearReadOnlyAttribute: true);

        return dbWritable && walWritable && shmWritable;
    }

    private static void TryDeleteEmptyWalAndShm(string walPath, string shmPath)
    {
        try
        {
            if (!File.Exists(walPath))
                return;

            var info = new FileInfo(walPath);
            if (info.Length != 0)
                return;

            foreach (string sidecar in new[] { walPath, shmPath })
            {
                if (!File.Exists(sidecar))
                    continue;

                var attrs = File.GetAttributes(sidecar);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(sidecar, attrs & ~FileAttributes.ReadOnly);
                File.Delete(sidecar);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // Ignored: caller verifies writability and falls back to LocalAppData if needed.
        }
    }

    private static bool EnsureFileWritable(string path, bool clearReadOnlyAttribute)
    {
        if (!File.Exists(path))
            return true;

        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                if (!clearReadOnlyAttribute)
                    return false;

                File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
            }

            using var fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    private static void SeedFallbackDatabaseIfMissing(string sourceDbPath, string destDbPath)
    {
        if (!File.Exists(sourceDbPath))
            return;

        if (File.Exists(destDbPath))
        {
            try
            {
                if (new FileInfo(destDbPath).Length > 0)
                    return;
            }
            catch (IOException)
            {
                return;
            }
        }

        string tempDest = destDbPath + ".seed.tmp";
        try
        {
            // First try an immutable-safe read-only SQLite online backup so uncheckpointed WAL pages are captured if possible.
            string srcCs = new SqliteConnectionStringBuilder
            {
                DataSource = sourceDbPath,
                Mode = SqliteOpenMode.ReadOnly
            }.ToString();
            string tmpCs = new SqliteConnectionStringBuilder
            {
                DataSource = tempDest,
                Mode = SqliteOpenMode.ReadWriteCreate
            }.ToString();

            using (var src = new SqliteConnection(srcCs))
            using (var dst = new SqliteConnection(tmpCs))
            {
                src.Open();
                dst.Open();
                src.BackupDatabase(dst);
            }

            SqliteConnection.ClearAllPools();
            File.Move(tempDest, destDbPath, overwrite: true);
            return;
        }
        catch
        {
            try { if (File.Exists(tempDest)) File.Delete(tempDest); } catch { }
        }

        try
        {
            using var srcStream = new FileStream(sourceDbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var dstStream = new FileStream(tempDest, FileMode.Create, FileAccess.Write, FileShare.None);
            srcStream.CopyTo(dstStream);
            dstStream.Flush();
            dstStream.Dispose();
            File.Move(tempDest, destDbPath, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tempDest)) File.Delete(tempDest); } catch { }
        }
    }

    private static void EnsureParentDirectory(string dbPath)
    {
        string? dir = Path.GetDirectoryName(dbPath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            try { Directory.CreateDirectory(dir); } catch { }
        }
    }

    private static bool PathsEqual(string a, string b)
    {
        try
        {
            return string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }
    }
}
