using System.Windows;
using AIShield.UI.ViewModels;

namespace AIShield.UI.Views;

public partial class ProtectionView : System.Windows.Controls.UserControl
{
    public ProtectionView() => InitializeComponent();

    private void OnBrowseAiFile(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;
        Microsoft.Win32.OpenFileDialog dlg = new() { Title = "Select executable/script for static AI analysis" };
        if (dlg.ShowDialog() == true) vm.AiTargetPath = dlg.FileName;
    }
}
