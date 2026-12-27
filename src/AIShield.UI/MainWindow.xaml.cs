using System.ComponentModel;
using System.Windows;
using AIShield.UI.Services;
using AIShield.UI.ViewModels;

namespace AIShield.UI;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private bool _isCompactExpanded;
    private WindowRect? _normalBounds;

    public MainWindow(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        DataContext = vm;
        _vm.PropertyChanged += OnVmChanged;
        Loaded += (_, _) => ApplyCompactCenteredBounds();
        SizeChanged += (_, _) => EnforceWorkingAreaLimits();
        Closing += (_, _) => PersistNormalWindowBounds();
        StateChanged += (_, _) =>
        {
            if (WindowState == WindowState.Maximized)
            {
                WindowState = WindowState.Normal;
                ToggleCompactExpand();
            }
        };
        ShowPage(_vm.CurrentPage);
    }

    private void ApplyCompactCenteredBounds()
    {
        Rect wa = SystemParameters.WorkArea;
        var limits = WindowBoundsCalculator.ComputeLimits(wa.Width, wa.Height);
        MinWidth = limits.MinW;
        MinHeight = limits.MinH;
        MaxWidth = limits.MaxW;
        MaxHeight = limits.MaxH;

        WindowRect bounds = WindowBoundsCalculator.ComputeStartupBounds(
            wa.Left, wa.Top, wa.Width, wa.Height,
            _vm.Settings.WindowWidth > 0 ? _vm.Settings.WindowWidth : null,
            _vm.Settings.WindowHeight > 0 ? _vm.Settings.WindowHeight : null);

        Width = bounds.Width;
        Height = bounds.Height;
        Left = bounds.Left;
        Top = bounds.Top;
        _normalBounds = bounds;
    }

    private void EnforceWorkingAreaLimits()
    {
        Rect wa = SystemParameters.WorkArea;
        var limits = WindowBoundsCalculator.ComputeLimits(wa.Width, wa.Height);
        MaxWidth = limits.MaxW;
        MaxHeight = limits.MaxH;
    }

    private void ToggleCompactExpand()
    {
        Rect wa = SystemParameters.WorkArea;
        if (!_isCompactExpanded)
        {
            _normalBounds = new(Left, Top, Width, Height);
            WindowRect expanded = WindowBoundsCalculator.ComputeCompactMaximizeBounds(wa.Left, wa.Top, wa.Width, wa.Height);
            Left = expanded.Left; Top = expanded.Top; Width = expanded.Width; Height = expanded.Height;
            CompactMaxBtn.Content = "❐";
            CompactMaxBtn.ToolTip = "Restore compact size";
            _isCompactExpanded = true;
        }
        else
        {
            WindowRect restore = _normalBounds ?? WindowBoundsCalculator.ComputeStartupBounds(wa.Left, wa.Top, wa.Width, wa.Height);
            Left = restore.Left; Top = restore.Top; Width = restore.Width; Height = restore.Height;
            CompactMaxBtn.Content = "□";
            CompactMaxBtn.ToolTip = "Expand to compact max (85%)";
            _isCompactExpanded = false;
        }
    }

    private void OnVmChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.CurrentPage)) ShowPage(_vm.CurrentPage);
    }

    private void OnNavClick(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.RadioButton { Tag: string tag } && Enum.TryParse<NavPage>(tag, out var page))
            _vm.Navigate(page);
    }

    private void ShowPage(NavPage page)
    {
        PageHome.Visibility = page == NavPage.Home ? Visibility.Visible : Visibility.Collapsed;
        PageScan.Visibility = page == NavPage.Scan ? Visibility.Visible : Visibility.Collapsed;
        PageProtection.Visibility = page == NavPage.Protection ? Visibility.Visible : Visibility.Collapsed;
        PageInternet.Visibility = page == NavPage.InternetSecurity ? Visibility.Visible : Visibility.Collapsed;
        PagePrivacy.Visibility = page == NavPage.Privacy ? Visibility.Visible : Visibility.Collapsed;
        PageFamily.Visibility = page == NavPage.FamilyProtection ? Visibility.Visible : Visibility.Collapsed;
        PageTools.Visibility = page == NavPage.Tools ? Visibility.Visible : Visibility.Collapsed;
        PageReports.Visibility = page == NavPage.Reports ? Visibility.Visible : Visibility.Collapsed;
        PageUpdate.Visibility = page == NavPage.Update ? Visibility.Visible : Visibility.Collapsed;
        PageSettings.Visibility = page == NavPage.Settings ? Visibility.Visible : Visibility.Collapsed;

        NavHome.IsChecked = page == NavPage.Home;
        NavScan.IsChecked = page == NavPage.Scan;
        NavProtection.IsChecked = page == NavPage.Protection;
        NavInternet.IsChecked = page == NavPage.InternetSecurity;
        NavPrivacy.IsChecked = page == NavPage.Privacy;
        NavFamily.IsChecked = page == NavPage.FamilyProtection;
        NavTools.IsChecked = page == NavPage.Tools;
        NavReports.IsChecked = page == NavPage.Reports;
        NavUpdate.IsChecked = page == NavPage.Update;
        NavSettings.IsChecked = page == NavPage.Settings;
    }

    private void OnBellClick(object sender, RoutedEventArgs e) => _vm.Navigate(NavPage.Reports);
    private void OnSettingsClick(object sender, RoutedEventArgs e) => _vm.Navigate(NavPage.Settings);
    private void OnMinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void OnCompactMaximizeToggleClick(object sender, RoutedEventArgs e) => ToggleCompactExpand();

    private void PersistNormalWindowBounds()
    {
        if (!_isCompactExpanded && WindowState == WindowState.Normal)
            _ = _vm.PersistWindowBoundsAsync(Width, Height, Left, Top);
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        PersistNormalWindowBounds();
        Close();
    }
}
