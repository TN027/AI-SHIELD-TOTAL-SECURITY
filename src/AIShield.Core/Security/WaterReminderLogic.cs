using System.Buffers.Binary;
using AIShield.Core.Models;

namespace AIShield.Core.Security;

/// <summary>
/// Pure, testable Water Reminder scheduling, quiet-hours, countdown, and PCM-16 WAV
/// volume-scaling helpers. Shared between UI tray agent and automated tests.
/// </summary>
public static class WaterReminderLogic
{
    public static bool IsScheduleActiveNow(WaterReminderSettings s, DateTime localNow)
    {
        if (s.ActiveDays.Count > 0 && !s.ActiveDays.Contains(localNow.DayOfWeek)) return false;
        TimeSpan tod = localNow.TimeOfDay;
        if (TimeSpan.TryParse(s.StartTime, out var start) && TimeSpan.TryParse(s.EndTime, out var end))
        {
            if (start <= end ? (tod < start || tod > end) : (tod < start && tod > end))
                return false;
        }
        if (s.QuietHoursEnabled && TimeSpan.TryParse(s.QuietStart, out var qs) && TimeSpan.TryParse(s.QuietEnd, out var qe))
        {
            bool inQuiet = qs <= qe ? (tod >= qs && tod <= qe) : (tod >= qs || tod <= qe);
            if (inQuiet) return false;
        }
        return true;
    }

    public static string FormatCountdown(DateTimeOffset? nextUtc, bool enabled, bool paused)
    {
        if (!enabled) return "Off";
        if (paused) return "Paused";
        if (!nextUtc.HasValue) return "Scheduled";
        TimeSpan rem = nextUtc.Value - DateTimeOffset.UtcNow;
        if (rem <= TimeSpan.Zero) return "Due now";
        return rem.TotalHours >= 1 ? $"{(int)rem.TotalHours}h {rem.Minutes:00}m {rem.Seconds:00}s" : $"{rem.Minutes:00}:{rem.Seconds:00}";
    }

    public static byte[] ScalePcm16Wav(byte[] wavBytes, double gain)
    {
        byte[] copy = (byte[])wavBytes.Clone();
        if (copy.Length <= 44) return copy;
        int pos = 12;
        while (pos + 8 <= copy.Length)
        {
            bool isData = copy[pos] == 'd' && copy[pos + 1] == 'a' && copy[pos + 2] == 't' && copy[pos + 3] == 'a';
            int chunkLen = BinaryPrimitives.ReadInt32LittleEndian(copy.AsSpan(pos + 4, 4));
            if (isData)
            {
                int start = pos + 8;
                int end = Math.Min(copy.Length, start + chunkLen);
                for (int i = start; i + 1 < end; i += 2)
                {
                    short s = BinaryPrimitives.ReadInt16LittleEndian(copy.AsSpan(i, 2));
                    int scaled = (int)Math.Clamp(Math.Round(s * gain), short.MinValue, short.MaxValue);
                    BinaryPrimitives.WriteInt16LittleEndian(copy.AsSpan(i, 2), (short)scaled);
                }
                break;
            }
            pos += 8 + Math.Max(0, chunkLen);
        }
        return copy;
    }
}
