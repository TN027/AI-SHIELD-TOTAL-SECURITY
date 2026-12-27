using System.Buffers.Binary;
using System.IO;
using System.Media;
using System.Security;
using AIShield.Core.Security;
using Microsoft.Win32;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace AIShield.UI.Services;

/// <summary>
/// Per-user native Windows Toast notification host (runs inside the Desktop UI / tray agent,
/// NEVER inside Session 0 AIShieldService). Supports Threat Detected, Dangerous Website Blocked,
/// and Water Reminder notifications with action buttons and volume-scaled offline WAV playback.
/// </summary>
public sealed class NativeToastService
{
    public const string AppUserModelId = "AIShield.TotalSecurity";
    private readonly TrayIconService _trayFallback;
    private readonly bool _registered;

    public event Action<string, string>? ActionActivated;

    public NativeToastService(TrayIconService trayFallback)
    {
        _trayFallback = trayFallback;
        _registered = TryRegisterPerUserAumid();
    }

    public bool IsNativeToastReady => _registered;

    public (bool UsedNativeToast, string Status) ShowThreatToast(string title, string threatName, string engine, string target, string actionTaken)
    {
        string body = $"{threatName}\nEngine: {engine}\nTarget: {Path.GetFileName(target)}\nAction: {actionTaken}";
        string iconPath = Path.Combine(AIShieldPaths.AppInstallDirectory, "assets", "aishield_logo.png");
        string iconXml = File.Exists(iconPath) ? $@"<image placement=""appLogoOverride"" src=""file:///{EscapeXml(iconPath.Replace('\\', '/'))}""/>" : "";
        string xml = $@"
<toast scenario=""alarm"" activationType=""foreground"" launch=""action=open"">
  <visual>
    <binding template=""ToastGeneric"">
      {iconXml}
      <text>{EscapeXml(title)}</text>
      <text>{EscapeXml(body)}</text>
      <text placement=""attribution"">AI Shield Total Security • {DateTime.Now:t}</text>
    </binding>
  </visual>
  <actions>
    <action content=""View Threat Details"" arguments=""action=threat"" activationType=""foreground""/>
    <action content=""Open Quarantine"" arguments=""action=quarantine"" activationType=""foreground""/>
    <action content=""Open AI Shield"" arguments=""action=open"" activationType=""foreground""/>
  </actions>
  <audio src=""ms-winsoundevent:Notification.Looping.Alarm2"" loop=""false""/>
</toast>";
        return TryShowXmlToast(xml, title, body, System.Windows.Forms.ToolTipIcon.Error);
    }

    public (bool UsedNativeToast, string Status) ShowPhishingToast(string domain, string category)
    {
        string title = "Dangerous Website Blocked";
        string body = $"AI Shield prevented access to a known {category} website: {domain}.";
        string iconPath = Path.Combine(AIShieldPaths.AppInstallDirectory, "assets", "aishield_logo.png");
        string iconXml = File.Exists(iconPath) ? $@"<image placement=""appLogoOverride"" src=""file:///{EscapeXml(iconPath.Replace('\\', '/'))}""/>" : "";
        string xml = $@"
<toast activationType=""foreground"" launch=""action=phish"">
  <visual>
    <binding template=""ToastGeneric"">
      {iconXml}
      <text>{EscapeXml(title)}</text>
      <text>{EscapeXml(body)}</text>
      <text placement=""attribution"">AI Shield Local DNS • {DateTime.Now:t}</text>
    </binding>
  </visual>
  <actions>
    <action content=""View Threat Details"" arguments=""action=phish"" activationType=""foreground""/>
  </actions>
  <audio src=""ms-winsoundevent:Notification.Reminder""/>
</toast>";
        return TryShowXmlToast(xml, title, body, System.Windows.Forms.ToolTipIcon.Warning);
    }

    public (bool UsedNativeToast, string Status) ShowWaterToast(bool playSound, int volumePercent)
    {
        string title = "Time to Drink Water!";
        string body = "Stay hydrated. Take a moment to drink a glass of water.";
        string dropletPath = Path.Combine(AIShieldPaths.AppInstallDirectory, "assets", "water_droplet.png");
        string iconXml = File.Exists(dropletPath) ? $@"<image placement=""appLogoOverride"" src=""file:///{EscapeXml(dropletPath.Replace('\\', '/'))}""/>" : "";
        string xml = $@"
<toast activationType=""foreground"" launch=""action=open"">
  <visual>
    <binding template=""ToastGeneric"">
      {iconXml}
      <text>{EscapeXml(title)}</text>
      <text>{EscapeXml(body)}</text>
      <text placement=""attribution"">AI Shield Water Reminder • {DateTime.Now:t}</text>
    </binding>
  </visual>
  <actions>
    <action content=""I Drank Water"" arguments=""action=water_drank"" activationType=""foreground""/>
    <action content=""Snooze"" arguments=""action=water_snooze"" activationType=""foreground""/>
    <action content=""Skip"" arguments=""action=water_skip"" activationType=""foreground""/>
  </actions>
  <audio silent=""true""/>
</toast>";
        if (playSound) PlayWaterSound(volumePercent);
        return TryShowXmlToast(xml, title, body, System.Windows.Forms.ToolTipIcon.Info);
    }

    public void PlayWaterSound(int volumePercent)
    {
        int vol = Math.Clamp(volumePercent, 0, 100);
        if (vol == 0) return;
        string wavPath = Path.Combine(AIShieldPaths.AppInstallDirectory, "assets", "sounds", "water_reminder.wav");
        if (!File.Exists(wavPath)) return;

        Task.Run(() =>
        {
            try
            {
                byte[] scaled = ScalePcm16Wav(File.ReadAllBytes(wavPath), vol / 100.0);
                using MemoryStream ms = new(scaled);
                using SoundPlayer sp = new(ms);
                sp.PlaySync();
            }
            catch { }
        });
    }

    private (bool UsedNativeToast, string Status) TryShowXmlToast(string xml, string fallbackTitle, string fallbackBody, System.Windows.Forms.ToolTipIcon fallbackIcon)
    {
        try
        {
            XmlDocument doc = new();
            doc.LoadXml(xml);
            ToastNotification toast = new(doc);
            toast.Activated += (_, args) =>
            {
                string argStr = (args as ToastActivatedEventArgs)?.Arguments ?? "action=open";
                ActionActivated?.Invoke(argStr, fallbackTitle);
            };
            ToastNotificationManager.CreateToastNotifier(AppUserModelId).Show(toast);
            return (true, "Delivered via native Windows Toast API.");
        }
        catch (Exception ex)
        {
            _trayFallback.ShowNotification(fallbackTitle, fallbackBody, fallbackIcon, force: true);
            return (false, $"Toast API fallback to tray balloon ({ex.Message}).");
        }
    }

    public static byte[] ScalePcm16Wav(byte[] wavBytes, double gain)
        => AIShieldPaths.ProductName.Length > 0 ? AIShield.Core.Security.WaterReminderLogic.ScalePcm16Wav(wavBytes, gain) : wavBytes;

    private static bool TryRegisterPerUserAumid()
    {
        try
        {
            using RegistryKey key = Registry.CurrentUser.CreateSubKey($@"Software\Classes\AppUserModelId\{AppUserModelId}");
            key.SetValue("DisplayName", AIShieldPaths.ProductName);
            string icon = Path.Combine(AIShieldPaths.AppInstallDirectory, "assets", "aishield_logo.png");
            if (File.Exists(icon)) key.SetValue("IconUri", icon);
            return true;
        }
        catch { return false; }
    }

    private static string EscapeXml(string s) => SecurityElement.Escape(s) ?? string.Empty;
}
