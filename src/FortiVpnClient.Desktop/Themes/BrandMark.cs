using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using FortiVpnClient.Core.Branding;

namespace FortiVpnClient.Desktop.Themes;

// Isotipo de UdyatLink dibujado con los colores del tema activo (acento y Accent2).
public sealed class BrandMark : Control
{
    private const double Grid = 64;
    private static readonly Geometry Lines = StreamGeometry.Parse(Brand.EyeLines), Trace = StreamGeometry.Parse(Brand.EyeTrace),
        Nodes = StreamGeometry.Parse(Brand.EyeNodes);

    public static readonly StyledProperty<IBrush?> LineBrushProperty = AvaloniaProperty.Register<BrandMark, IBrush?>(nameof(LineBrush));
    public static readonly StyledProperty<IBrush?> DataBrushProperty = AvaloniaProperty.Register<BrandMark, IBrush?>(nameof(DataBrush));

    public IBrush? LineBrush { get => GetValue(LineBrushProperty); set => SetValue(LineBrushProperty, value); }
    public IBrush? DataBrush { get => GetValue(DataBrushProperty); set => SetValue(DataBrushProperty, value); }

    static BrandMark() => AffectsRender<BrandMark>(LineBrushProperty, DataBrushProperty);

    public BrandMark()
    {
        Bind(LineBrushProperty, this.GetResourceObservable("RoseDeep"));
        Bind(DataBrushProperty, this.GetResourceObservable("Accent2"));
        IsHitTestVisible = false;
    }

    public override void Render(DrawingContext context)
    {
        double k = Math.Min(Bounds.Width, Bounds.Height) / Grid;
        using var _ = context.PushTransform(Matrix.CreateScale(k, k));
        context.DrawGeometry(null, Line(LineBrush, 3.6), Lines);
        context.DrawGeometry(null, Line(DataBrush, 3.2), Trace);
        context.DrawGeometry(DataBrush, null, Nodes);
    }

    private static Pen Line(IBrush? brush, double width) => new(brush, width, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
}
