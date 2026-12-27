using System.Windows;
using System.Windows.Media.Animation;
using AIShield.Core;
using MediaColor = System.Windows.Media.Color;
using MediaBrush = System.Windows.Media.SolidColorBrush;

namespace AIShield.UI.Controls;

public partial class DynamicShieldControl : System.Windows.Controls.UserControl
{
    public static readonly DependencyProperty ShieldStateProperty = DependencyProperty.Register(
        nameof(ShieldState), typeof(ShieldVisualState), typeof(DynamicShieldControl),
        new PropertyMetadata(ShieldVisualState.Gray, OnStateChanged));

    public static readonly DependencyProperty ReducedMotionProperty = DependencyProperty.Register(
        nameof(ReducedMotion), typeof(bool), typeof(DynamicShieldControl),
        new PropertyMetadata(false, OnMotionChanged));

    private Storyboard? _orbitStory;

    public DynamicShieldControl()
    {
        InitializeComponent();
        Loaded += (_, _) => { ApplyVisualState(ShieldState); SyncAnimation(); };
    }

    public ShieldVisualState ShieldState
    {
        get => (ShieldVisualState)GetValue(ShieldStateProperty);
        set => SetValue(ShieldStateProperty, value);
    }

    public bool ReducedMotion
    {
        get => (bool)GetValue(ReducedMotionProperty);
        set => SetValue(ReducedMotionProperty, value);
    }

    private static void OnStateChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
        => ((DynamicShieldControl)d).ApplyVisualState((ShieldVisualState)e.NewValue);

    private static void OnMotionChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
        => ((DynamicShieldControl)d).SyncAnimation();

    private void ApplyVisualState(ShieldVisualState state)
    {
        (string c1, string c2, string aura, string o1, string o2) = state switch
        {
            ShieldVisualState.Green => ("#56F236", "#199B48", "#48E329", "#48E329", "#0788F5"),
            ShieldVisualState.Amber => ("#FFD06B", "#D97F17", "#FFB547", "#FFB547", "#FF9436"),
            ShieldVisualState.Red => ("#FF6D76", "#B81D27", "#FF505A", "#FF505A", "#FF9436"),
            ShieldVisualState.Blue => ("#2EA4FF", "#0A5CB8", "#0788F5", "#0788F5", "#48E329"),
            _ => ("#8B9DB0", "#516377", "#6E8196", "#6E8196", "#23496C")
        };

        CoreStop1.Color = Parse(c1);
        CoreStop2.Color = Parse(c2);
        GlowAura.Fill = new MediaBrush(Parse(aura));
        OrbitStop1.Color = Parse(o1);
        OrbitStop2.Color = Parse(o2);
    }

    private void SyncAnimation()
    {
        if (ReducedMotion)
        {
            _orbitStory?.Stop();
            OrbitRotate.Angle = 0;
            return;
        }

        if (_orbitStory is null)
        {
            DoubleAnimation anim = new(0, 360, TimeSpan.FromSeconds(18)) { RepeatBehavior = RepeatBehavior.Forever };
            Storyboard.SetTarget(anim, OrbitRing);
            Storyboard.SetTargetProperty(anim, new PropertyPath("(UIElement.RenderTransform).(RotateTransform.Angle)"));
            _orbitStory = new Storyboard();
            _orbitStory.Children.Add(anim);
        }
        _orbitStory.Begin();
    }

    private static MediaColor Parse(string hex) => (MediaColor)System.Windows.Media.ColorConverter.ConvertFromString(hex);
}
