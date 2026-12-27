using System.Windows;
using AIShield.UI.ViewModels;

namespace AIShield.UI.Views;

public partial class HomeView : System.Windows.Controls.UserControl
{
    public HomeView() => InitializeComponent();

    private void OnCardClick(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm && sender is System.Windows.Controls.Button { Tag: string tag } && Enum.TryParse<NavPage>(tag, out var page))
            vm.Navigate(page);
    }
}
