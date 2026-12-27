using System.Windows;
using AIShield.UI.ViewModels;
using Microsoft.Win32;

namespace AIShield.UI.Views;

public partial class ScanView : System.Windows.Controls.UserControl
{
    public ScanView() => InitializeComponent();

    private void OnBrowseFile(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;
        Microsoft.Win32.OpenFileDialog dlg = new() { Title = "Select file to scan" };
        if (dlg.ShowDialog() == true) vm.CustomScanPath = dlg.FileName;
    }

    private void OnBrowseFolder(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;
        OpenFolderDialog dlg = new() { Title = "Select folder to scan" };
        if (dlg.ShowDialog() == true) vm.CustomScanPath = dlg.FolderName;
    }
}
