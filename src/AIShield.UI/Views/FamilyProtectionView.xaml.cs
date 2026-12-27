using System.Windows;
using AIShield.UI.ViewModels;

namespace AIShield.UI.Views;

public partial class FamilyProtectionView : System.Windows.Controls.UserControl
{
    public FamilyProtectionView() => InitializeComponent();

    private MainViewModel? Vm => DataContext as MainViewModel;

    private async void OnSetOrVerifyPinClick(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        await Vm.SetOrVerifyParentalPinAsync(ParentPinBox.Password);
    }

    private async void OnSaveParentalPolicyClick(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        await Vm.SaveParentalPolicyAsync(ParentPinBox.Password);
    }

    private async void OnGrantExceptionClick(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        await Vm.GrantTempParentalExceptionAsync(30, ParentPinBox.Password);
    }

    private async void OnAdminResetPinClick(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        await Vm.AdminResetParentalPinAsync(ParentPinBox.Password);
    }
}
