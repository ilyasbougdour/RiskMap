using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using RiskMap.Core.Models;

namespace RiskMap.App;

/// <summary>
/// Carte du réseau — responsable : Aida.
/// Le réseau au centre, les machines autour (sur plusieurs anneaux s'il y en a beaucoup), une couleur par niveau de risque,
/// le score dans le cercle et une icône par type d'appareil. Clic = détail, molette = zoom, glisser = déplacer.
/// Pour travailler dessus sans scanner : bouton « Ouvrir » → fixtures/3-analyzed.json.
/// </summary>
public partial class NetworkMapControl : UserControl
{
    private const double NodeSize = 50;
    private const double CenterSize = 92;
    private const double LabelWidth = 160;
    private const int MaxPerRing = 14;

    private static readonly FontFamily IconFont = new("Segoe Fluent Icons, Segoe MDL2 Assets");

    private ScanResult? _result;
    private Host? _selected;
    private Point? _dragStart;
    private Point _panAtDragStart;

    /// <summary>Déclenché quand on clique sur une machine.</summary>
    public event EventHandler<Host>? HostSelected;

    public NetworkMapControl()
    {
        InitializeComponent();
        SizeChanged += (_, _) => Redraw();
        LegendItems.ItemsSource = new[] { RiskLevel.Critical, RiskLevel.High, RiskLevel.Medium, RiskLevel.Low }
            .Select(l => new { Label = RiskDisplay.TextFor(l), Brush = RiskDisplay.BrushFor(l) })
            .Append(new { Label = RiskDisplay.TextFor(null), Brush = RiskDisplay.BrushFor(null) })
            .ToList();
    }

    public void ShowResult(ScanResult? result)
    {
        _result = result;
        _selected = null;
        ResetView();
        Redraw();
    }

    public void Highlight(Host? host)
    {
        _selected = host;
        Redraw();
    }

    // --- Dessin --------------------------------------------------------------------------------------

    private void Redraw()
    {
        MapCanvas.Children.Clear();
        var hosts = (_result?.Hosts ?? new List<Host>())
            .OrderBy(h => h.IpAddress, IpComparer.Instance)
            .ToList();
        var empty = hosts.Count == 0;
        EmptyText.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
        Legend.Visibility = ZoomButtons.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
        if (empty || ActualWidth < 50 || ActualHeight < 50) return;

        var center = new Point(ActualWidth / 2, ActualHeight / 2 - 20);
        var positions = Layout(hosts.Count, center);

        // Liens d'abord, pour qu'ils passent sous les cercles. Plus la machine est à risque, plus le lien est marqué.
        for (var i = 0; i < hosts.Count; i++)
        {
            var level = hosts[i].Risk?.Level;
            MapCanvas.Children.Add(new Line
            {
                X1 = center.X, Y1 = center.Y, X2 = positions[i].X, Y2 = positions[i].Y,
                Stroke = level is RiskLevel.Critical or RiskLevel.High ? RiskDisplay.BrushFor(level) : Brushes.LightGray,
                StrokeThickness = level is RiskLevel.Critical ? 2.5 : 1.5,
                Opacity = level is RiskLevel.Critical or RiskLevel.High ? 0.45 : 1,
                IsHitTestVisible = false,
            });
        }

        DrawCenter(center);

        for (var i = 0; i < hosts.Count; i++)
            DrawHost(hosts[i], positions[i]);
    }

    /// <summary>Positions des machines : une ellipse qui épouse la zone, plusieurs anneaux au-delà de 14 machines.</summary>
    private List<Point> Layout(int count, Point center)
    {
        var rings = (int)Math.Ceiling(count / (double)MaxPerRing);
        var radiusX = Math.Max(120, ActualWidth / 2 - LabelWidth / 2 - 10);
        var radiusY = Math.Max(100, ActualHeight / 2 - NodeSize - 50);
        var points = new List<Point>(count);
        for (var i = 0; i < count; i++)
        {
            // Les machines sont réparties en alternance sur les anneaux, pour garder l'ordre des adresses autour du centre.
            var ring = i % rings;
            var scale = rings == 1 ? 1 : 0.55 + 0.45 * ring / (rings - 1);
            var angle = 2 * Math.PI * i / count - Math.PI / 2;
            points.Add(new Point(center.X + radiusX * scale * Math.Cos(angle), center.Y + radiusY * scale * Math.Sin(angle)));
        }
        return points;
    }

    private void DrawCenter(Point at)
    {
        var circle = new Ellipse { Width = CenterSize, Height = CenterSize, Fill = new SolidColorBrush(Color.FromRgb(0x37, 0x47, 0x4F)) };
        Place(circle, at.X - CenterSize / 2, at.Y - CenterSize / 2);
        var icon = Glyph("", 22, Brushes.White); // antenne réseau
        Place(icon, at.X - 11, at.Y - 30);
        var text = new TextBlock
        {
            Text = _result!.Target, Foreground = Brushes.White, FontWeight = FontWeights.SemiBold, FontSize = 11.5,
            Width = CenterSize, TextAlignment = TextAlignment.Center, IsHitTestVisible = false,
        };
        Place(text, at.X - CenterSize / 2, at.Y + 2);
        var count = new TextBlock
        {
            Text = $"{_result.Hosts.Count} machine(s)", Foreground = Brushes.LightGray, FontSize = 10,
            Width = CenterSize, TextAlignment = TextAlignment.Center, IsHitTestVisible = false,
        };
        Place(count, at.X - CenterSize / 2, at.Y + 18);
    }

    private void DrawHost(Host host, Point at)
    {
        var isSelected = host == _selected;
        if (isSelected)
        {
            var halo = new Ellipse
            {
                Width = NodeSize + 18, Height = NodeSize + 18,
                Fill = new SolidColorBrush(Color.FromArgb(0x30, 0x15, 0x65, 0xC0)),
                Stroke = new SolidColorBrush(Color.FromRgb(0x15, 0x65, 0xC0)), StrokeThickness = 2,
                IsHitTestVisible = false,
            };
            Place(halo, at.X - (NodeSize + 18) / 2, at.Y - (NodeSize + 18) / 2);
        }

        var circle = new Ellipse
        {
            Width = NodeSize, Height = NodeSize, Fill = RiskDisplay.BrushFor(host.Risk?.Level),
            Stroke = Brushes.White, StrokeThickness = 3, Cursor = Cursors.Hand,
            ToolTip = BuildTooltip(host), Tag = host,
            Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 6, ShadowDepth = 1, Opacity = 0.25 },
        };
        circle.MouseLeftButtonUp += (_, e) => { e.Handled = true; HostSelected?.Invoke(this, host); };
        Place(circle, at.X - NodeSize / 2, at.Y - NodeSize / 2);

        var score = new TextBlock
        {
            Text = host.Risk?.Score.ToString() ?? "?", Foreground = Brushes.White, FontWeight = FontWeights.Bold, FontSize = 15,
            Width = NodeSize, TextAlignment = TextAlignment.Center, IsHitTestVisible = false,
        };
        Place(score, at.X - NodeSize / 2, at.Y - 10);

        // Pastille du type d'appareil, en haut à droite du cercle.
        var (glyph, kind) = DeviceIcon(host);
        var badge = new Border
        {
            Width = 22, Height = 22, CornerRadius = new CornerRadius(11), Background = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(0xB0, 0xBE, 0xC5)), BorderThickness = new Thickness(1),
            Child = Glyph(glyph, 12, new SolidColorBrush(Color.FromRgb(0x37, 0x47, 0x4F))),
            IsHitTestVisible = false, // le type d'appareil est rappelé dans l'infobulle du cercle
        };
        Place(badge, at.X + NodeSize / 2 - 14, at.Y - NodeSize / 2 - 6);

        // Étiquette : IP, puis le nom (ou à défaut le fabricant), puis le système.
        var name = !string.IsNullOrEmpty(host.Hostname) ? host.Hostname : host.Vendor;
        var label = new TextBlock { Width = LabelWidth, TextAlignment = TextAlignment.Center, FontSize = 12, IsHitTestVisible = false, TextTrimming = TextTrimming.CharacterEllipsis };
        label.Inlines.Add(new System.Windows.Documents.Run(host.IpAddress) { FontWeight = FontWeights.SemiBold });
        if (!string.IsNullOrEmpty(name)) label.Inlines.Add(new System.Windows.Documents.Run("\n" + Shorten(name, 26)));
        if (host.Os.Name != null) label.Inlines.Add(new System.Windows.Documents.Run("\n" + Shorten(host.Os.Name, 26)) { Foreground = Brushes.Gray });
        Place(label, at.X - LabelWidth / 2, at.Y + NodeSize / 2 + 4);
    }

    /// <summary>Icône (police Segoe) et nom du type d'appareil, déduits du système estimé.</summary>
    private static (string Glyph, string Kind) DeviceIcon(Host host)
    {
        var os = host.Os.Name ?? "";
        if (os.StartsWith("Imprimante")) return ("", "Imprimante");
        if (os.StartsWith("Équipement réseau")) return ("", "Équipement réseau");
        if (os.StartsWith("Windows")) return ("", "Ordinateur Windows");
        if (os.StartsWith("Linux")) return ("", "Ordinateur ou serveur Linux");
        if (os.StartsWith("macOS")) return ("", "Ordinateur Apple");
        return ("", "Type d'appareil inconnu");
    }

    /// <summary>Texte affiché quand la souris passe sur une machine.</summary>
    private static string BuildTooltip(Host host)
    {
        var lines = new List<string> { $"{host.IpAddress} — {DeviceIcon(host).Kind}" };

        if (!string.IsNullOrEmpty(host.Hostname))
            lines.Add("Nom : " + host.Hostname);

        if (!string.IsNullOrEmpty(host.MacAddress))
            lines.Add("MAC : " + host.MacAddress + (!string.IsNullOrEmpty(host.Vendor) ? " (" + host.Vendor + ")" : ""));

        if (host.Os.Name != null)
            lines.Add($"Système : {host.Os.Name} (confiance {host.Os.Confidence} %)");

        lines.Add("Ports ouverts : " + (host.Services.Count == 0 ? "aucun" : string.Join(", ", host.Services.Select(s => s.Port))));

        var cves = host.Services.SelectMany(s => s.Vulnerabilities).ToList();
        if (cves.Count > 0)
        {
            var critical = cves.Count(v => v.Severity == "CRITICAL");
            var exploited = cves.Count(v => v.KnownExploited);
            lines.Add($"CVE potentielles : {cves.Count} (dont {critical} critique(s)" + (exploited > 0 ? $", {exploited} exploitée(s) activement)" : ")"));
        }

        lines.Add("Risque : " + RiskDisplay.TextFor(host.Risk?.Level).ToLower()
            + (host.Risk != null ? $" (score {host.Risk.Score})" : ""));
        lines.Add("Cliquer pour voir le détail.");

        return string.Join("\n", lines);
    }

    private static TextBlock Glyph(string glyph, double size, Brush color) => new()
    {
        Text = glyph, FontFamily = IconFont, FontSize = size, Foreground = color,
        HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false,
    };

    private static string Shorten(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    private void Place(UIElement element, double left, double top)
    {
        Canvas.SetLeft(element, left);
        Canvas.SetTop(element, top);
        MapCanvas.Children.Add(element);
    }

    // --- Zoom et déplacement -------------------------------------------------------------------------

    private void Viewport_MouseWheel(object sender, MouseWheelEventArgs e)
    {
        ZoomAt(e.GetPosition(Viewport), e.Delta > 0 ? 1.15 : 1 / 1.15);
        e.Handled = true;
    }

    private void ZoomIn_Click(object sender, RoutedEventArgs e) => ZoomAt(new Point(ActualWidth / 2, ActualHeight / 2), 1.25);

    private void ZoomOut_Click(object sender, RoutedEventArgs e) => ZoomAt(new Point(ActualWidth / 2, ActualHeight / 2), 1 / 1.25);

    private void Reset_Click(object sender, RoutedEventArgs e) => ResetView();

    /// <summary>Zoome en gardant fixe le point sous la souris.</summary>
    private void ZoomAt(Point point, double factor)
    {
        var newScale = Math.Clamp(Zoom.ScaleX * factor, 0.4, 4);
        factor = newScale / Zoom.ScaleX;
        Pan.X = point.X - (point.X - Pan.X) * factor;
        Pan.Y = point.Y - (point.Y - Pan.Y) * factor;
        Zoom.ScaleX = Zoom.ScaleY = newScale;
    }

    private void ResetView()
    {
        Zoom.ScaleX = Zoom.ScaleY = 1;
        Pan.X = Pan.Y = 0;
    }

    private void Viewport_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        // Clic sur une machine : c'est une sélection, pas un déplacement. Sans ce test, la zone capturerait la souris
        // et le cercle ne recevrait jamais le relâchement du bouton.
        if (e.OriginalSource is FrameworkElement { Tag: Host }) return;
        _dragStart = e.GetPosition(Viewport);
        _panAtDragStart = new Point(Pan.X, Pan.Y);
        Viewport.CaptureMouse();
        Viewport.Cursor = Cursors.SizeAll;
    }

    private void Viewport_MouseMove(object sender, MouseEventArgs e)
    {
        if (_dragStart is not Point start) return;
        var now = e.GetPosition(Viewport);
        Pan.X = _panAtDragStart.X + now.X - start.X;
        Pan.Y = _panAtDragStart.Y + now.Y - start.Y;
    }

    private void Viewport_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        _dragStart = null;
        Viewport.ReleaseMouseCapture();
        Viewport.Cursor = null;
    }
}
