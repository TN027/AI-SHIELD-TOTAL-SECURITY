using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Forms;
using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using AIShield.Core.Security;
using MediaColor = System.Windows.Media.Color;
using MediaBrush = System.Windows.Media.SolidColorBrush;

namespace AIShield.UI.Services;

public static class ThemeManager
{
    public static void ApplyTheme(ThemePreference preference)
    {
        bool light = preference switch
        {
            ThemePreference.Light => true,
            ThemePreference.System => IsSystemLight(),
            _ => false
        };

        var res = System.Windows.Application.Current.Resources;
        if (light)
        {
            res["AppBg"] = Brush("#EEF3F8");
            res["SidebarBg"] = Brush("#FFFFFF");
            res["CardBg"] = Brush("#FFFFFF");
            res["CardBgHover"] = Brush("#E6EFF7");
            res["CardBorder"] = Brush("#CBD8E6");
            res["TextPrimary"] = Brush("#0D2137");
            res["TextSecondary"] = Brush("#47607A");
            res["InputBg"] = Brush("#F4F8FB");
        }
        else
        {
            res["AppBg"] = Brush("#061426");
            res["SidebarBg"] = Brush("#071B33");
            res["CardBg"] = Brush("#0C2543");
            res["CardBgHover"] = Brush("#113158");
            res["CardBorder"] = Brush("#23496C");
            res["TextPrimary"] = Brush("#F3F7FC");
            res["TextSecondary"] = Brush("#A7BDD3");
            res["InputBg"] = Brush("#081C34");
        }
    }

    private static MediaBrush Brush(string hex) => new((MediaColor)System.Windows.Media.ColorConverter.ConvertFromString(hex));

    private static bool IsSystemLight()
    {
        try
        {
            using var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return k?.GetValue("AppsUseLightTheme") is int i && i == 1;
        }
        catch { return false; }
    }
}

public sealed class NamedPipeIpcClient : IIpcClient
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public async Task<ServiceStatusSnapshot?> GetServiceStatusAsync(CancellationToken cancellationToken = default)
    {
        IpcResponse resp = await SendAsync(new() { Command = IpcCommandType.GetStatus }, cancellationToken);
        if (!resp.Success || string.IsNullOrWhiteSpace(resp.JsonPayload)) return null;
        try { return JsonSerializer.Deserialize<ServiceStatusSnapshot>(resp.JsonPayload, JsonOpts); } catch { return null; }
    }

    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        try
        {
            using NamedPipeClientStream pipe = new(".", AIShieldPaths.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(500, cancellationToken);
            using CancellationTokenSource readCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            TimeSpan timeout = request.Command switch
            {
                IpcCommandType.TriggerDefinitionUpdate => TimeSpan.FromMinutes(6),
                IpcCommandType.UpdateAdBlockFilters => TimeSpan.FromMinutes(3),
                IpcCommandType.SetAdBlockerEnabled => TimeSpan.FromSeconds(30),
                IpcCommandType.RestoreAdBlockNetwork => TimeSpan.FromSeconds(30),
                IpcCommandType.TestAdBlocker => TimeSpan.FromSeconds(15),
                IpcCommandType.RunSelfTest => TimeSpan.FromSeconds(150),
                _ => TimeSpan.FromSeconds(5)
            };
            readCts.CancelAfter(timeout);
            await using StreamWriter w = new(pipe, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
            using StreamReader r = new(pipe, Encoding.UTF8, leaveOpen: true);
            await w.WriteLineAsync(JsonSerializer.Serialize(request, JsonOpts));
            string? line = await r.ReadLineAsync(readCts.Token);
            return string.IsNullOrWhiteSpace(line)
                ? new() { RequestId = request.RequestId, Success = false, Message = "Empty service response." }
                : JsonSerializer.Deserialize<IpcResponse>(line, JsonOpts) ?? new() { RequestId = request.RequestId, Success = false, Message = "Invalid IPC response." };
        }
        catch (TimeoutException) { return new() { RequestId = request.RequestId, Success = false, Message = "AIShieldService is not running (standalone UI mode)." }; }
        catch (UnauthorizedAccessException) { return new() { RequestId = request.RequestId, Success = false, Unauthorized = true, Message = "Permission denied connecting to AIShieldService." }; }
        catch (Exception ex) { return new() { RequestId = request.RequestId, Success = false, Message = ex.Message }; }
    }
}

public sealed class TrayIconService : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _statusItem;
    private readonly ToolStripMenuItem _adBlockItem;
    private readonly ToolStripMenuItem _waterItem;
    private readonly ToolStripMenuItem _waterPauseItem;
    private DateTimeOffset _lastNotif = DateTimeOffset.MinValue;

    public event Action? OpenRequested;
    public event Action? QuickScanRequested;
    public event Action? FullScanRequested;
    public event Action? CheckUpdatesRequested;
    public event Action? QuarantineRequested;
    public event Action? ToggleAdBlockerRequested;
    public event Action? ToggleWaterReminderRequested;
    public event Action? PauseWaterReminderRequested;
    public event Action? SettingsRequested;
    public event Action? ExitUiRequested;

    public TrayIconService()
    {
        _statusItem = new("Status: Initializing...") { Enabled = false };
        _adBlockItem = new("Ad Blocker: OFF", null, (_, _) => ToggleAdBlockerRequested?.Invoke());
        _waterItem = new("Water Reminder: OFF", null, (_, _) => ToggleWaterReminderRequested?.Invoke());
        _waterPauseItem = new("Pause Water Reminders", null, (_, _) => PauseWaterReminderRequested?.Invoke());
        ContextMenuStrip menu = new();
        menu.Items.Add("Open AI Shield", null, (_, _) => OpenRequested?.Invoke());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Quick Scan", null, (_, _) => QuickScanRequested?.Invoke());
        menu.Items.Add("Full PC Scan", null, (_, _) => FullScanRequested?.Invoke());
        menu.Items.Add("Check for Updates", null, (_, _) => CheckUpdatesRequested?.Invoke());
        menu.Items.Add("Open Quarantine", null, (_, _) => QuarantineRequested?.Invoke());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_adBlockItem);
        menu.Items.Add(_waterItem);
        menu.Items.Add(_waterPauseItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Settings", null, (_, _) => SettingsRequested?.Invoke());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit Interface", null, (_, _) => ExitUiRequested?.Invoke());

        Icon shieldIcon = SystemIcons.Shield;
        try
        {
            var streamInfo = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/aishield.ico"));
            if (streamInfo?.Stream is not null) shieldIcon = new Icon(streamInfo.Stream);
        }
        catch { }

        _icon = new() { Icon = shieldIcon, Text = AIShieldPaths.ProductName, ContextMenuStrip = menu, Visible = true };
        _icon.DoubleClick += (_, _) => OpenRequested?.Invoke();
    }

    public void UpdateStatus(string text)
    {
        string shortText = text.Length > 42 ? text[..42] : text;
        _icon.Text = $"{AIShieldPaths.ShortName} — {shortText}";
        _statusItem.Text = $"Status: {text}";
    }

    public void UpdateToggles(bool adBlockOn, bool waterOn, bool waterPaused)
    {
        _adBlockItem.Text = adBlockOn ? "Ad Blocker: ON (click to turn OFF)" : "Ad Blocker: OFF (click to turn ON)";
        _waterItem.Text = waterOn ? "Water Reminder: ON (click to disable)" : "Water Reminder: OFF (click to enable)";
        _waterPauseItem.Text = waterPaused ? "Resume Water Reminders" : "Pause Water Reminders";
        _waterPauseItem.Enabled = waterOn;
    }

    public void ShowNotification(string title, string message, ToolTipIcon icon = ToolTipIcon.Info, bool force = false)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (!force && (now - _lastNotif) < TimeSpan.FromSeconds(5)) return;
        _lastNotif = now;
        _icon.ShowBalloonTip(5000, title, message, icon);
    }

    public void Dispose() { _icon.Visible = false; _icon.Dispose(); }
}
