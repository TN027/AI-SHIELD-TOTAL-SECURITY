namespace AIShield.Core.Models;

public sealed class WaterReminderSettings
{
    public bool Enabled { get; set; }
    public bool IsPaused { get; set; }
    public DateTimeOffset? PausedUntilUtc { get; set; }
    public int IntervalMinutes { get; set; } = 60;
    public int CustomHours { get; set; } = 1;
    public int CustomMinutes { get; set; } = 0;
    public string StartTime { get; set; } = "08:00";
    public string EndTime { get; set; } = "22:00";
    public bool QuietHoursEnabled { get; set; }
    public string QuietStart { get; set; } = "22:30";
    public string QuietEnd { get; set; } = "07:00";
    public List<DayOfWeek> ActiveDays { get; set; } = [
        DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday,
        DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday
    ];
    public int SnoozeMinutes { get; set; } = 10;
    public bool SoundEnabled { get; set; } = true;
    public int SoundVolumePercent { get; set; } = 75;
    public int DailyGoalMl { get; set; } = 2000;
    public int GlassSizeMl { get; set; } = 250;
    public DateTimeOffset? NextReminderUtc { get; set; }

    public IReadOnlyList<string> Validate()
    {
        List<string> errors = [];
        if (IntervalMinutes is < 1 or > 720) errors.Add("Interval must be between 1 and 720 minutes.");
        if (SnoozeMinutes is < 1 or > 120) errors.Add("Snooze duration must be between 1 and 120 minutes.");
        if (SoundVolumePercent is < 0 or > 100) errors.Add("Sound volume must be 0–100%.");
        if (DailyGoalMl is < 200 or > 10000) errors.Add("Daily water goal must be 200–10,000 ml.");
        if (GlassSizeMl is < 50 or > 2000) errors.Add("Glass size must be 50–2,000 ml.");
        if (!TimeSpan.TryParse(StartTime, out _)) errors.Add("Invalid reminder start time.");
        if (!TimeSpan.TryParse(EndTime, out _)) errors.Add("Invalid reminder end time.");
        if (!TimeSpan.TryParse(QuietStart, out _)) errors.Add("Invalid quiet hours start time.");
        if (!TimeSpan.TryParse(QuietEnd, out _)) errors.Add("Invalid quiet hours end time.");
        return errors;
    }
}

public sealed record HydrationLogEntry(
    string Id,
    DateTimeOffset RecordedAtUtc,
    string LocalDate,
    int AmountMl,
    string Source);

public sealed record HydrationDailySummary(
    string LocalDate,
    int TotalMl,
    int GoalMl,
    double ProgressPercent,
    IReadOnlyList<HydrationLogEntry> Entries);

public sealed record PendingUserNotification(
    string Id,
    DateTimeOffset CreatedAtUtc,
    string Kind,
    string Title,
    string Message,
    string? ThreatName = null,
    string? Engine = null,
    string? Target = null,
    string? ActionTaken = null);
