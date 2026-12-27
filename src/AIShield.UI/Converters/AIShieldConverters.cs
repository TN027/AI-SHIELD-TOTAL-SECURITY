using System.Globalization;
using System.Windows;
using System.Windows.Data;
using AIShield.Core;
using AIShield.Core.Security;
using MediaBrush = System.Windows.Media.SolidColorBrush;
using MediaColor = System.Windows.Media.Color;

namespace AIShield.UI.Converters;

public sealed class BytesToHumanConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is long b ? PathGuard.FormatBytes(b) : "0 B";
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool flag = value is bool b && b;
        if (Invert) flag = !flag;
        return flag ? Visibility.Visible : Visibility.Collapsed;
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class HealthBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ProtectionHealthState.Active => new MediaBrush(MediaColor.FromRgb(0x48, 0xE3, 0x29)),
        ProtectionHealthState.Limited => new MediaBrush(MediaColor.FromRgb(0xFF, 0xB5, 0x47)),
        ProtectionHealthState.AttentionRequired => new MediaBrush(MediaColor.FromRgb(0xFF, 0x50, 0x5A)),
        ProtectionHealthState.Unavailable => new MediaBrush(MediaColor.FromRgb(0xA7, 0xBD, 0xD3)),
        _ => new MediaBrush(MediaColor.FromRgb(0xA7, 0xBD, 0xD3))
    };
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class ProgressToArcDashConverter : IValueConverter
{
    // StrokeThickness=10 on circle diameter 180 -> circumference / thickness = (pi * 170) / 10 ≈ 53.4
    private const double NormalizedCircumference = 53.4;
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        double pct = value is double d ? Math.Clamp(d, 0, 100) : 0;
        double dash = NormalizedCircumference * (pct / 100.0);
        return new System.Windows.Media.DoubleCollection([dash, NormalizedCircumference]);
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is not bool b || !b;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => value is not bool b || !b;
}
