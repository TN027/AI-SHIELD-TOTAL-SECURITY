using AIShield.Core;
using AIShield.Core.Contracts;
using AIShield.Core.Models;
using Microsoft.Extensions.DependencyInjection;

namespace AIShield.Scheduler;

public static class ScheduleCalculator
{
    public static DateTimeOffset? CalculateNextRunUtc(ScheduledTaskItem task, DateTimeOffset fromUtc)
    {
        if (!task.IsEnabled) return null;
        if (task.IsSuspended && task.SuspendedUntilUtc is { } sus && sus > fromUtc) fromUtc = sus;
        if (task.Frequency is ScheduleFrequency.AtWindowsStartup or ScheduleFrequency.OnUsbInsertion) return null;

        if (task.Frequency is ScheduleFrequency.SpecificTime or ScheduleFrequency.SelectedWeekdays)
        {
            TimeOnly tod = task.TimeOfDay ?? new TimeOnly(12, 0);
            DateTimeOffset local = fromUtc.ToLocalTime();
            for (int d = 0; d <= 7; d++)
            {
                DateOnly date = DateOnly.FromDateTime(local.DateTime.AddDays(d));
                if (task.DaysOfWeek.Count > 0 && !task.DaysOfWeek.Contains(date.DayOfWeek)) continue;
                DateTimeOffset cand = new DateTimeOffset(date.ToDateTime(tod, DateTimeKind.Local)).ToUniversalTime();
                if (cand > fromUtc) return cand;
            }
            return fromUtc.AddDays(1);
        }

        if (task.Frequency == ScheduleFrequency.Monthly)
        {
            DateTimeOffset baselineMonth = task.LastRunUtc ?? fromUtc;
            DateTimeOffset nextMonth = baselineMonth.AddMonths(1);
            return nextMonth <= fromUtc ? fromUtc.AddMonths(1) : nextMonth;
        }

        TimeSpan interval = GetInterval(task);
        DateTimeOffset next = (task.LastRunUtc ?? fromUtc) + interval;
        return next <= fromUtc ? fromUtc + interval : next;
    }

    public static TimeSpan GetInterval(ScheduledTaskItem t) => t.Frequency switch
    {
        ScheduleFrequency.Every30Minutes => TimeSpan.FromMinutes(30),
        ScheduleFrequency.Every1Hour => TimeSpan.FromHours(1),
        ScheduleFrequency.Every2Hours => TimeSpan.FromHours(2),
        ScheduleFrequency.Every3Hours => TimeSpan.FromHours(3),
        ScheduleFrequency.Every6Hours => TimeSpan.FromHours(6),
        ScheduleFrequency.Every12Hours => TimeSpan.FromHours(12),
        ScheduleFrequency.EveryDay => TimeSpan.FromDays(1),
        ScheduleFrequency.Every2Days => TimeSpan.FromDays(2),
        ScheduleFrequency.Every3Days => TimeSpan.FromDays(3),
        ScheduleFrequency.Weekly => TimeSpan.FromDays(7),
        ScheduleFrequency.Every2Weeks => TimeSpan.FromDays(14),
        ScheduleFrequency.Monthly => TimeSpan.FromDays(30),
        ScheduleFrequency.CustomInterval => TimeSpan.FromMinutes(Math.Clamp(t.CustomIntervalMinutes, 15, 525600)),
        _ => TimeSpan.FromDays(1)
    };
}

public sealed class ScheduleEvaluator
{
    private readonly ISchedulerRepository _repo;
    private readonly SemaphoreSlim _gate = new(1, 1);
    public ScheduleEvaluator(ISchedulerRepository repo) => _repo = repo;

    public async Task<IReadOnlyList<ScheduledTaskItem>> GetDueTasksAsync(DateTimeOffset nowUtc, bool isStartup, CancellationToken ct = default)
    {
        List<ScheduledTaskItem> due = [];
        foreach (var t in await _repo.GetAllAsync(ct))
        {
            if (!t.IsEnabled || (t.IsSuspended && (!t.SuspendedUntilUtc.HasValue || t.SuspendedUntilUtc > nowUtc))) continue;
            if (isStartup && t.Frequency == ScheduleFrequency.AtWindowsStartup) { due.Add(t); continue; }
            if (t.NextRunUtc.HasValue && t.NextRunUtc <= nowUtc)
            {
                if (t.RunMissedTaskAfterStartup || (nowUtc - t.NextRunUtc.Value) <= TimeSpan.FromMinutes(15)) due.Add(t);
                else { t.NextRunUtc = ScheduleCalculator.CalculateNextRunUtc(t, nowUtc); await _repo.UpsertAsync(t, ct); }
            }
        }
        return due;
    }

    public async Task<ScheduledTaskExecutionResult> ExecuteIfAllowedAsync(ScheduledTaskItem task, bool ac, int batPct, int lowBat, bool gaming, bool scanRunning,
        Func<ScheduledTaskItem, CancellationToken, Task<string>> action, CancellationToken ct = default)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (task.RunOnlyOnAcPower && !ac) return new(task.Id, false, true, "Deferred: on battery.", now);
        if (task.SkipWhenBatteryLow && !ac && batPct <= lowBat) return new(task.Id, false, true, $"Deferred: low battery ({batPct}%).", now);
        if (task.PauseDuringHeavyLoadOrGaming && gaming && task.TaskKind != ScheduleTaskKind.DefinitionUpdate) return new(task.Id, false, true, "Deferred: Gaming Mode.", now);
        if (scanRunning && task.TaskKind is ScheduleTaskKind.QuickScan or ScheduleTaskKind.SmartIncrementalScan or ScheduleTaskKind.FullScan or ScheduleTaskKind.CustomScan) return new(task.Id, false, true, "Deferred: scan already running.", now);
        if (!await _gate.WaitAsync(0, ct)) return new(task.Id, false, true, "Deferred: scheduler busy.", now);
        try
        {
            string summary = await action(task, ct);
            task.LastRunUtc = now; task.LastResult = summary; task.IsSuspended = false; task.SuspendedUntilUtc = null;
            task.NextRunUtc = ScheduleCalculator.CalculateNextRunUtc(task, now);
            await _repo.UpsertAsync(task, CancellationToken.None);
            return new(task.Id, true, false, summary, now);
        }
        finally { _gate.Release(); }
    }

    public async Task EnsureDefaultSchedulesAsync(CancellationToken ct = default)
    {
        if ((await _repo.GetAllAsync(ct)).Count > 0) return;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        await _repo.UpsertAsync(new() { Name = "Automatic Virus Database Update", TaskKind = ScheduleTaskKind.DefinitionUpdate, Frequency = ScheduleFrequency.CustomInterval, CustomIntervalMinutes = 240, IsEnabled = true, NextRunUtc = now.AddMinutes(5) }, ct);
        await _repo.UpsertAsync(new() { Name = "Daily Quick Scan", TaskKind = ScheduleTaskKind.QuickScan, Frequency = ScheduleFrequency.EveryDay, IsEnabled = true, NextRunUtc = now.AddHours(1) }, ct);
        await _repo.UpsertAsync(new() { Name = "Weekly Full PC Scan", TaskKind = ScheduleTaskKind.FullScan, Frequency = ScheduleFrequency.Weekly, RunOnlyOnAcPower = true, PauseDuringHeavyLoadOrGaming = true, IsEnabled = true, NextRunUtc = now.AddDays(3) }, ct);
    }
}

public static class SchedulerServiceCollectionExtensions { public static IServiceCollection AddAIShieldScheduler(this IServiceCollection s) => s.AddSingleton<ScheduleEvaluator>(); }
