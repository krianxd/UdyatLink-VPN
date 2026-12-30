using System.Windows;
using System.Windows.Media;
using FortiVpnClient.Core.Branding;

namespace FortiVpnClient.App.Themes;

// Isotipo de UdyatLink dibujado con los colores del tema activo (acento y Accent2).
public sealed class BrandMark : FrameworkElement
{
    private const double Grid = 64;
    private static readonly Geometry Lines = Frozen(Brand.EyeLines), Trace = Frozen(Brand.EyeTrace), Nodes = Frozen(Brand.EyeNodes);

    public static readonly DependencyProperty LineBrushProperty = Register(nameof(LineBrush));
    public static readonly DependencyProperty DataBrushProperty = Register(nameof(DataBrush));

    public Brush? LineBrush { get => (Brush?)GetValue(LineBrushProperty); set => SetValue(LineBrushProperty, value); }
    public Brush? DataBrush { get => (Brush?)GetValue(DataBrushProperty); set => SetValue(DataBrushProperty, value); }

    public BrandMark()
    {
        SetResourceReference(LineBrushProperty, "RoseDeep");
        SetResourceReference(DataBrushProperty, "Accent2");
        IsHitTestVisible = false;
    }

    protected override void OnRender(DrawingContext dc)
    {
        double k = Math.Min(ActualWidth, ActualHeight) / Grid;
        dc.PushTransform(new ScaleTransform(k, k));
        dc.DrawGeometry(null, Line(LineBrush, 3.6), Lines);
        dc.DrawGeometry(null, Line(DataBrush, 3.2), Trace);
        dc.DrawGeometry(DataBrush, null, Nodes);
        dc.Pop();
    }

    private static Pen Line(Brush? brush, double width) => new(brush, width)
    {
        StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round
    };

    private static DependencyProperty Register(string name) => DependencyProperty.Register(name, typeof(Brush), typeof(BrandMark),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    private static Geometry Frozen(string data)
    {
        var g = Geometry.Parse(data);
        g.Freeze();
        return g;
    }
}
