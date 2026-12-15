using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Text;

namespace SpectraCommitManager.Core.Services;

public enum CommitFocusAction
{
    Show = 0,
    InspectPid = 1,
    FilterProcess = 2,
}

public readonly record struct CommitFocusCommand(CommitFocusAction Action, int Pid = 0, string? ProcessName = null)
{
    public string Serialize() => Action switch
    {
        CommitFocusAction.InspectPid when Pid > 0 => string.Create(CultureInfo.InvariantCulture, $"PID:{Pid}"),
        CommitFocusAction.FilterProcess when !string.IsNullOrWhiteSpace(ProcessName) => $"PROCESS:{ProcessName.Trim()}",
        _ => "SHOW",
    };

    public static CommitFocusCommand Parse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return new CommitFocusCommand(CommitFocusAction.Show);
        string text = raw.Trim();
        if (text.StartsWith("PID:", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(text[4..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid) &&
            pid > 0)
        {
            return new CommitFocusCommand(CommitFocusAction.InspectPid, Pid: pid);
        }

        if (text.StartsWith("PROCESS:", StringComparison.OrdinalIgnoreCase))
        {
            string name = text[8..].Trim();
            if (!string.IsNullOrWhiteSpace(name))
            {
                return new CommitFocusCommand(CommitFocusAction.FilterProcess, ProcessName: name);
            }
        }

        return new CommitFocusCommand(CommitFocusAction.Show);
    }
}

/// <summary>
/// Same-session named-pipe bridge so SpectraNetworkManager (or another launcher) can wake an
/// already-running tray/minimized SpectraCommitManager window and focus a specific PID or process.
/// </summary>
public static class CommitFocusPipeBridge
{
    public static string GetPipeName()
    {
        using Process current = Process.GetCurrentProcess();
        return string.Create(CultureInfo.InvariantCulture, $"SpectraCommitManager_Focus_S{current.SessionId}");
    }

    public static bool TrySendCommand(CommitFocusCommand command, int timeoutMs = 250)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", GetPipeName(), PipeDirection.Out, PipeOptions.None);
            client.Connect(timeoutMs);
            byte[] payload = Encoding.UTF8.GetBytes(command.Serialize() + "\n");
            client.Write(payload, 0, payload.Length);
            client.Flush();
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static async Task RunServerLoopAsync(Func<CommitFocusCommand, Task> onCommand, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(onCommand);
        string pipeName = GetPipeName();

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await using var server = new NamedPipeServerStream(
                    pipeName,
                    PipeDirection.In,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                using var reader = new StreamReader(server, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 256, leaveOpen: true);
                string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                CommitFocusCommand cmd = CommitFocusCommand.Parse(line);
                await onCommand(cmd).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (IOException)
            {
                // Transient client disconnect; keep server alive.
            }
            catch (UnauthorizedAccessException)
            {
                await Task.Delay(1000, ct).ConfigureAwait(false);
            }
        }
    }
}
