using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using AIShield.Core;
using AIShield.Core.Models;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using Microsoft.Extensions.Logging;

namespace AIShield.Security;

/// <summary>
/// Manages a persistent local clamd.exe daemon bound STRICTLY to loopback 127.0.0.1
/// so real-time file scans take milliseconds instead of reloading ~112 MB of CVDs per file.
/// Never exposed on non-loopback interfaces. Falls back gracefully to clamscan.exe if unavailable.
/// </summary>
public sealed class ClamAvDaemonClient : IDisposable
{
    public const int DefaultLoopbackPort = 33110;
    private readonly AIShieldStorageOptions _storage;
    private readonly ILogger<ClamAvDaemonClient> _logger;
    private readonly SemaphoreSlim _startLock = new(1, 1);
    private Process? _daemonProc;
    private string? _activeDbDir;
    private DateTime _lastDbStamp = DateTime.MinValue;
    private int _port = DefaultLoopbackPort;

    public ClamAvDaemonClient(AIShieldStorageOptions storage, ILogger<ClamAvDaemonClient> logger)
    {
        _storage = storage;
        _logger = logger;
    }

    public bool IsRunning => _daemonProc is { HasExited: false };
    public int Port => _port;

    public static string? FindClamdPath(AIShieldStorageOptions storage)
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string candidate = AIShieldPaths.GetExecutableCandidate(
            Path.Combine(AIShieldPaths.BundledClamAvDirectory, "clamd.exe"),
            Path.Combine(pf, "ClamAV", "clamd.exe"),
            Path.Combine(storage.DataRoot, "engines", "clamav", "clamd.exe"));
        return string.IsNullOrEmpty(candidate) ? null : candidate;
    }

    public async Task<bool> EnsureStartedAsync(CancellationToken ct = default)
    {
        string dbDir = _storage.EffectiveDefinitionsReadDirectory;
        if (!Directory.Exists(dbDir) || (!Directory.EnumerateFiles(dbDir, "*.cvd").Any() && !Directory.EnumerateFiles(dbDir, "*.cld").Any()))
            return false;

        DateTime dbStamp = GetLatestDbTimestamp(dbDir);
        if (IsRunning && string.Equals(_activeDbDir, dbDir, StringComparison.OrdinalIgnoreCase) && dbStamp <= _lastDbStamp)
            return await PingAsync(ct);

        await _startLock.WaitAsync(ct);
        try
        {
            if (IsRunning && string.Equals(_activeDbDir, dbDir, StringComparison.OrdinalIgnoreCase) && dbStamp <= _lastDbStamp && await PingAsync(ct))
                return true;

            StopInternal();
            string? exe = FindClamdPath(_storage);
            if (exe is null) return false;

            _port = PickFreeLoopbackPort(DefaultLoopbackPort);
            Directory.CreateDirectory(_storage.VaultDirectory);
            string confPath = Path.Combine(_storage.VaultDirectory, "clamd.aishield.conf");
            string conf = string.Join('\n', [
                $"DatabaseDirectory \"{dbDir.Replace('\\', '/')}\"",
                "TCPAddr 127.0.0.1",
                $"TCPSocket {_port}",
                "MaxConnectionQueueLength 32",
                "MaxThreads 4",
                "StreamMaxLength 50M",
                "MaxFileSize 100M",
                "MaxScanSize 150M",
                "MaxRecursion 8",
                "ScanArchive yes",
                "ScanPE yes",
                "ScanELF yes",
                "ScanOLE2 yes",
                "ScanPDF yes",
                "Foreground yes",
                "LogClean no",
                "AlertExceedsMax no"
            ]) + "\n";
            await File.WriteAllTextAsync(confPath, conf, Encoding.ASCII, ct);

            ProcessStartInfo psi = new()
            {
                FileName = exe,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(exe)!
            };
            psi.ArgumentList.Add($"--config-file={confPath}");

            _daemonProc = Process.Start(psi);
            if (_daemonProc is null) return false;
            _activeDbDir = dbDir;
            _lastDbStamp = dbStamp;

            // Wait up to 75s for clamd to finish initial CVD load
            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(75);
            while (DateTimeOffset.UtcNow < deadline && !_daemonProc.HasExited)
            {
                ct.ThrowIfCancellationRequested();
                if (await PingAsync(ct))
                {
                    _logger.LogInformation("Persistent clamd daemon ready on 127.0.0.1:{Port} (DB: {DbDir}).", _port, dbDir);
                    return true;
                }
                await Task.Delay(500, ct);
            }
            _logger.LogWarning("clamd daemon did not become ready on 127.0.0.1:{Port}.", _port);
            StopInternal();
            return false;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not start persistent clamd daemon; falling back to clamscan.exe.");
            StopInternal();
            return false;
        }
        finally { _startLock.Release(); }
    }

    public async Task<bool> PingAsync(CancellationToken ct = default)
    {
        try
        {
            using TcpClient tcp = new();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            await tcp.ConnectAsync(IPAddress.Loopback, _port, cts.Token);
            using NetworkStream ns = tcp.GetStream();
            await ns.WriteAsync("zPING\0"u8.ToArray(), cts.Token);
            byte[] buf = new byte[64];
            int n = await ns.ReadAsync(buf, cts.Token);
            return n > 0 && Encoding.ASCII.GetString(buf, 0, n).Contains("PONG", StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    public async Task<(bool Handled, ScanFinding? Finding, string? Error)> ScanFileViaInstreamAsync(string filePath, CancellationToken ct = default)
    {
        if (!IsRunning && !await EnsureStartedAsync(ct))
            return (false, null, "clamd daemon unavailable.");

        try
        {
            FileInfo fi = new(filePath);
            if (!fi.Exists) return (false, null, "File does not exist.");
            if (fi.Length > 50L * 1024 * 1024) return (false, null, null); // use clamscan for huge files

            byte[] data = await File.ReadAllBytesAsync(filePath, ct);
            var (handled, sig, err) = await ScanBytesViaInstreamAsync(filePath, data, ct);
            if (!handled) return (false, null, err);
            if (sig is null) return (true, null, err);
            return (true, new ScanFinding
            {
                FilePath = filePath,
                FileName = Path.GetFileName(filePath),
                Verdict = ThreatVerdict.ConfirmedThreat,
                PrimaryEngine = DetectionEngine.ClamAV,
                ReportingEngines = [DetectionEngine.ClamAV],
                ThreatName = sig,
                Confidence = 0.98,
                RecommendedAction = "Quarantine this file or verify with Microsoft Defender.",
                Reasons = [$"ClamAV persistent daemon (clamd INSTREAM) match: {sig}"]
            }, null);
        }
        catch (IOException ex) when ((ex.HResult & 0xFFFF) == 225)
        {
            return (true, null, "Skipped (blocked by Windows / Microsoft Defender — ERROR_VIRUS_INFECTED)");
        }
        catch (Exception ex)
        {
            return (false, null, $"clamd INSTREAM error: {ex.Message}");
        }
    }

    public async Task<(bool Handled, string? Signature, string? Error)> ScanBytesViaInstreamAsync(string label, ReadOnlyMemory<byte> payload, CancellationToken ct = default)
    {
        try
        {
            using TcpClient tcp = new();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            await tcp.ConnectAsync(IPAddress.Loopback, _port, cts.Token);
            using NetworkStream ns = tcp.GetStream();
            await ns.WriteAsync("zINSTREAM\0"u8.ToArray(), cts.Token);

            byte[] lenBuf = new byte[4];
            int offset = 0;
            const int chunkSize = 8192;
            while (offset < payload.Length)
            {
                int take = Math.Min(chunkSize, payload.Length - offset);
                BinaryPrimitives.WriteInt32BigEndian(lenBuf, take);
                await ns.WriteAsync(lenBuf, cts.Token);
                await ns.WriteAsync(payload.Slice(offset, take), cts.Token);
                offset += take;
            }
            BinaryPrimitives.WriteInt32BigEndian(lenBuf, 0);
            await ns.WriteAsync(lenBuf, cts.Token);
            await ns.FlushAsync(cts.Token);

            byte[] respBuf = new byte[512];
            int read = await ns.ReadAsync(respBuf, cts.Token);
            string resp = Encoding.UTF8.GetString(respBuf, 0, read).Trim('\0', '\r', '\n', ' ');
            var (status, sig, err) = ParseInstreamResponse(resp);
            return status switch
            {
                0 => (true, null, null),
                1 => (true, sig, null),
                _ => (true, null, err ?? $"clamd error: {resp}")
            };
        }
        catch (Exception ex) { return (false, null, ex.Message); }
    }

    /// <summary>Parses clamd INSTREAM response into exit-equivalent status (0=clean, 1=FOUND, 2=error).</summary>
    public static (int Status, string? Signature, string? Error) ParseInstreamResponse(string response)
    {
        if (string.IsNullOrWhiteSpace(response)) return (2, null, "Empty clamd response.");
        if (response.EndsWith(" OK", StringComparison.OrdinalIgnoreCase)) return (0, null, null);
        int foundIdx = response.LastIndexOf(" FOUND", StringComparison.OrdinalIgnoreCase);
        if (foundIdx > 0)
        {
            int colon = response.IndexOf(':');
            string sig = colon >= 0 && colon + 1 < foundIdx ? response[(colon + 1)..foundIdx].Trim() : response[..foundIdx].Trim();
            return (1, sig, null);
        }
        return (2, null, response);
    }

    private static DateTime GetLatestDbTimestamp(string dir)
    {
        try
        {
            return Directory.EnumerateFiles(dir, "*.cvd")
                .Concat(Directory.EnumerateFiles(dir, "*.cld"))
                .Select(File.GetLastWriteTimeUtc)
                .DefaultIfEmpty(DateTime.MinValue)
                .Max();
        }
        catch { return DateTime.MinValue; }
    }

    private static int PickFreeLoopbackPort(int preferred)
    {
        try
        {
            using TcpListener l = new(IPAddress.Loopback, preferred);
            l.Start();
            int p = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return p;
        }
        catch
        {
            using TcpListener l = new(IPAddress.Loopback, 0);
            l.Start();
            int p = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return p;
        }
    }

    private void StopInternal()
    {
        try
        {
            if (_daemonProc is { HasExited: false }) { _daemonProc.Kill(entireProcessTree: true); _daemonProc.WaitForExit(3000); }
        }
        catch { }
        finally { _daemonProc?.Dispose(); _daemonProc = null; }
    }

    public void Dispose() => StopInternal();
}
