namespace AIShield.UI.Services;

public sealed record WindowRect(double Left, double Top, double Width, double Height);

/// <summary>
/// Pure DPI-aware window geometry calculator ensuring AI Shield Total Security
/// ALWAYS opens as a compact centered window (default 960x600, min 800x520, max 85%x85%)
/// within the active monitor working area, never fullscreen or covering the taskbar.
/// </summary>
public static class WindowBoundsCalculator
{
    public const double DefaultWidth = 960;
    public const double DefaultHeight = 600;
    public const double DefaultMinWidth = 800;
    public const double DefaultMinHeight = 520;
    public const double MaxWorkAreaFraction = 0.85;

    public static (double MinW, double MinH, double MaxW, double MaxH) ComputeLimits(double workWidth, double workHeight)
    {
        double maxW = Math.Max(320, Math.Floor(workWidth * MaxWorkAreaFraction));
        double maxH = Math.Max(240, Math.Floor(workHeight * MaxWorkAreaFraction));
        double minW = Math.Min(DefaultMinWidth, maxW);
        double minH = Math.Min(DefaultMinHeight, maxH);
        return (minW, minH, maxW, maxH);
    }

    public static WindowRect ComputeStartupBounds(
        double workLeft, double workTop, double workWidth, double workHeight,
        double? preferredWidth = null, double? preferredHeight = null)
    {
        var (minW, minH, maxW, maxH) = ComputeLimits(workWidth, workHeight);
        double targetW = preferredWidth ?? Math.Min(DefaultWidth, Math.Max(minW, Math.Round(workWidth * 0.65)));
        double targetH = preferredHeight ?? Math.Min(DefaultHeight, Math.Max(minH, Math.Round(workHeight * 0.66)));
        double width = Math.Clamp(targetW, minW, maxW);
        double height = Math.Clamp(targetH, minH, maxH);
        double left = workLeft + Math.Max(0, (workWidth - width) / 2.0);
        double top = workTop + Math.Max(0, (workHeight - height) / 2.0);
        return new(Math.Round(left), Math.Round(top), Math.Round(width), Math.Round(height));
    }

    public static WindowRect ComputeCompactMaximizeBounds(double workLeft, double workTop, double workWidth, double workHeight)
    {
        var (_, _, maxW, maxH) = ComputeLimits(workWidth, workHeight);
        double left = workLeft + Math.Max(0, (workWidth - maxW) / 2.0);
        double top = workTop + Math.Max(0, (workHeight - maxH) / 2.0);
        return new(Math.Round(left), Math.Round(top), Math.Round(maxW), Math.Round(maxH));
    }
}
