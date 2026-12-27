using System.Windows;
using AIShield.AI;
using AIShield.Cleaner;
using AIShield.Core.Contracts;
using AIShield.Core.Security;
using AIShield.Infrastructure;
using AIShield.Network;
using AIShield.Optimization;
using AIShield.Quarantine;
using AIShield.Realtime;
using AIShield.Recovery;
using AIShield.Reports;
using AIShield.Scheduler;
using AIShield.Security;
using AIShield.UI.Services;
using AIShield.UI.ViewModels;
using AIShield.Updates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog;

namespace AIShield.UI;

public partial class App : System.Windows.Application
{
    private IHost? _host;
    private TrayIconService? _tray;
    private MainWindow? _window;
    private bool _explicitExit;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += (_, args) =>
        {
            Log.Error(args.Exception, "Unhandled WPF exception.");
            System.Windows.MessageBox.Show($"Unexpected error:\n{args.Exception.Message}", AIShieldPaths.ProductName, MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };

        AIShieldStorageOptions storage = new()
        {
            DataRoot = AIShieldPaths.ResolveUserDataRoot(),
            SharedReadRoot = AIShieldPaths.SharedDataRoot,
            IsServiceOwned = false,
            UseMachineDpapiScope = false
        };
        Serilog.ILogger logger = LoggingConfiguration.CreateLogger(storage, "aishield-ui");
        Log.Logger = logger;

        var builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.AddSerilog(logger, dispose: true);

        builder.Services.AddAIShieldInfrastructure(storage);
        builder.Services.AddAIShieldQuarantine();
        builder.Services.AddAIShieldSecurity();
        builder.Services.AddAIShieldAi();
        builder.Services.AddAIShieldRealtime();
        builder.Services.AddAIShieldNetwork();
        builder.Services.AddAIShieldRecovery();
        builder.Services.AddAIShieldCleaner();
        builder.Services.AddAIShieldOptimization();
        builder.Services.AddAIShieldScheduler();
        builder.Services.AddAIShieldUpdates();
        builder.Services.AddAIShieldReports();

        builder.Services.AddSingleton<IIpcClient, NamedPipeIpcClient>();
        builder.Services.AddSingleton<IProtectionSelfTestService, ProtectionSelfTestService>();
        builder.Services.AddSingleton<TrayIconService>();
        builder.Services.AddSingleton<NativeToastService>();
        builder.Services.AddSingleton<WaterReminderService>();
        builder.Services.AddSingleton<MainViewModel>();
        builder.Services.AddSingleton<MainWindow>();

        _host = builder.Build();
        await _host.StartAsync();

        _tray = _host.Services.GetRequiredService<TrayIconService>();
        var toasts = _host.Services.GetRequiredService<NativeToastService>();
        var water = _host.Services.GetRequiredService<WaterReminderService>();
        var vm = _host.Services.GetRequiredService<MainViewModel>();
        _window = _host.Services.GetRequiredService<MainWindow>();

        toasts.ActionActivated += (arg, _) => Dispatcher.Invoke(async () =>
        {
            if (arg.Contains("water_drank")) { await water.RecordDrinkAsync(vm.WaterSettings.GlassSizeMl, "Toast Confirm"); await vm.RefreshWaterAsync(); }
            else if (arg.Contains("water_snooze")) { await water.SnoozeAsync(); await vm.RefreshWaterAsync(); }
            else if (arg.Contains("water_skip")) { await water.SkipNextAsync(); await vm.RefreshWaterAsync(); }
            else if (arg.Contains("quarantine")) { ShowMain(); vm.OpenQuarantineTab(); }
            else if (arg.Contains("threat")) { ShowMain(); vm.Navigate(NavPage.Reports); }
            else if (arg.Contains("phish")) { ShowMain(); vm.Navigate(NavPage.InternetSecurity); }
            else ShowMain();
        });

        _tray.OpenRequested += ShowMain;
        _tray.QuickScanRequested += () => { ShowMain(); _ = vm.StartQuickScanCommand.ExecuteAsync(null); };
        _tray.FullScanRequested += () => { ShowMain(); _ = vm.StartFullScanCommand.ExecuteAsync(null); };
        _tray.CheckUpdatesRequested += () => { ShowMain(); vm.Navigate(NavPage.Update); _ = vm.CheckDefinitionUpdatesCommand.ExecuteAsync(null); };
        _tray.QuarantineRequested += () => { ShowMain(); vm.OpenQuarantineTab(); };
        _tray.ToggleAdBlockerRequested += () => _ = vm.ToggleAdBlockerFromTrayAsync();
        _tray.ToggleWaterReminderRequested += () => _ = vm.ToggleWaterFromTrayAsync();
        _tray.PauseWaterReminderRequested += () => _ = vm.TogglePauseWaterCommand.ExecuteAsync(null);
        _tray.SettingsRequested += () => { ShowMain(); vm.Navigate(NavPage.Settings); };
        _tray.ExitUiRequested += () =>
        {
            if (System.Windows.MessageBox.Show("Close AI Shield interface? (AIShieldService background antivirus protection will keep running.)", "Exit Interface", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
                return;
            _explicitExit = true;
            _window?.Close();
            Shutdown();
        };

        _window.Closing += (_, args) =>
        {
            if (!_explicitExit && vm.Settings.MinimizeToTrayOnClose)
            {
                args.Cancel = true;
                _window.Hide();
                _tray?.ShowNotification(AIShieldPaths.ProductName, "Minimized to tray. Authorized background service continues running.");
            }
        };

        string? scanArg = null;
        for (int i = 0; i < e.Args.Length - 1; i++)
            if (e.Args[i].Equals("--scan-path", StringComparison.OrdinalIgnoreCase)) scanArg = e.Args[i + 1];
        bool minimized = e.Args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);

        await vm.InitializeFastAsync();
        if (!minimized) _window.Show();
        _ = vm.CompleteBackgroundStartupAsync(scanArg);
    }

    public void RequestExplicitExit()
    {
        _explicitExit = true;
        _window?.Close();
        Shutdown();
    }

    private void ShowMain()
    {
        if (_window is null) return;
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        if (_host is not null) { await _host.StopAsync(); _host.Dispose(); }
        await Log.CloseAndFlushAsync();
        base.OnExit(e);
    }
}
