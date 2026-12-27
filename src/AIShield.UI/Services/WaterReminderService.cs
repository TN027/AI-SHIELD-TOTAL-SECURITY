using AIShield.Core.Models;
using AIShield.Infrastructure;

namespace AIShield.UI.Services;

/// <summary>
/// Customizable local-only Water Reminder scheduler and hydration helper.
/// Prevents missed-reminder bursts after waking from sleep and NEVER auto-records
/// intake without explicit user confirmation.
/// </summary>
public sealed class WaterReminderService
{
    private readonly IWaterReminderStore _store;
    private readonly NativeToastService _toasts;
    private readonly SemaphoreSlim _tickLock = new(1, 1);

    public event Action? StateChanged;

    public WaterReminderService(IWaterReminderStore store, NativeToastService toasts)
    {
        _store = store;
        _toasts = toasts;
    }

    public Task<WaterReminderSettings> LoadSettingsAsync(CancellationToken ct = default) => _store.LoadSettingsAsync(ct);

    public async Task SaveSettingsAsync(WaterReminderSettings s, CancellationToken ct = default)
    {
        if (s.Enabled && !s.IsPaused)
        {
            if (!s.NextReminderUtc.HasValue || s.NextReminderUtc.Value <= DateTimeOffset.UtcNow)
                s.NextReminderUtc = DateTimeOffset.UtcNow.AddMinutes(Math.Clamp(s.IntervalMinutes, 1, 720));
        }
        await _store.SaveSettingsAsync(s, ct);
        StateChanged?.Invoke();
    }

    public async Task TickAsync(CancellationToken ct = default)
    {
        if (!await _tickLock.WaitAsync(0, ct)) return;
        try
        {
            WaterReminderSettings s = await _store.LoadSettingsAsync(ct);
            if (!s.Enabled) return;
            if (s.IsPaused)
            {
                if (s.PausedUntilUtc.HasValue && DateTimeOffset.UtcNow >= s.PausedUntilUtc.Value)
                { s.IsPaused = false; s.PausedUntilUtc = null; }
                else return;
            }

            DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
            DateTime nowLocal = nowUtc.ToLocalTime().DateTime;

            if (!IsScheduleActiveNow(s, nowLocal)) return;

            if (!s.NextReminderUtc.HasValue)
            {
                s.NextReminderUtc = nowUtc.AddMinutes(Math.Clamp(s.IntervalMinutes, 1, 720));
                await _store.SaveSettingsAsync(s, ct);
                return;
            }

            if (nowUtc < s.NextReminderUtc.Value) return;

            // Fire AT MOST ONE reminder even if PC slept for hours (no burst!)
            s.NextReminderUtc = nowUtc.AddMinutes(Math.Clamp(s.IntervalMinutes, 1, 720));
            await _store.SaveSettingsAsync(s, ct);
            _toasts.ShowWaterToast(s.SoundEnabled, s.SoundVolumePercent);
            StateChanged?.Invoke();
        }
        finally { _tickLock.Release(); }
    }

    public async Task RecordDrinkAsync(int amountMl, string source = "Manual", CancellationToken ct = default)
    {
        await _store.AddIntakeAsync(amountMl, source, DateTimeOffset.UtcNow, ct);
        StateChanged?.Invoke();
    }

    public async Task SnoozeAsync(CancellationToken ct = default)
    {
        WaterReminderSettings s = await _store.LoadSettingsAsync(ct);
        s.NextReminderUtc = DateTimeOffset.UtcNow.AddMinutes(Math.Clamp(s.SnoozeMinutes, 1, 120));
        await _store.SaveSettingsAsync(s, ct);
        StateChanged?.Invoke();
    }

    public async Task SkipNextAsync(CancellationToken ct = default)
    {
        WaterReminderSettings s = await _store.LoadSettingsAsync(ct);
        s.NextReminderUtc = DateTimeOffset.UtcNow.AddMinutes(Math.Clamp(s.IntervalMinutes, 1, 720));
        await _store.SaveSettingsAsync(s, ct);
        StateChanged?.Invoke();
    }

    public async Task<bool> UndoLastAsync(CancellationToken ct = default)
    {
        bool ok = await _store.UndoLastEntryAsync(DateOnly.FromDateTime(DateTime.Now), ct);
        if (ok) StateChanged?.Invoke();
        return ok;
    }

    public async Task ResetTodayAsync(CancellationToken ct = default)
    {
        await _store.ResetDayAsync(DateOnly.FromDateTime(DateTime.Now), ct);
        StateChanged?.Invoke();
    }

    public Task<HydrationDailySummary> GetTodaySummaryAsync(CancellationToken ct = default)
        => _store.GetDailySummaryAsync(DateOnly.FromDateTime(DateTime.Now), ct);

    public static bool IsScheduleActiveNow(WaterReminderSettings s, DateTime localNow)
        => AIShield.Core.Security.WaterReminderLogic.IsScheduleActiveNow(s, localNow);

    public static string FormatCountdown(DateTimeOffset? nextUtc, bool enabled, bool paused)
        => AIShield.Core.Security.WaterReminderLogic.FormatCountdown(nextUtc, enabled, paused);
}
