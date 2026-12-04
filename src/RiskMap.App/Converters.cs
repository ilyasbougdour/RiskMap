using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using RiskMap.Core.Models;
using RiskMap.Core.Reports;

namespace RiskMap.App;

/// <summary>Couleurs et libellés communs au tableau, au détail et à la carte.</summary>
public static class RiskDisplay
{
    private static SolidColorBrush Frozen(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze(); // partagé entre plusieurs contrôles : figé pour éviter les copies
        return brush;
    }

    public static readonly Brush LowBrush = Frozen(0x2E, 0x7D, 0x32);       // vert
    public static readonly Brush MediumBrush = Frozen(0xC7, 0x8A, 0x00);    // jaune foncé
    public static readonly Brush HighBrush = Frozen(0xE6, 0x5C, 0x00);      // orange
    public static readonly Brush CriticalBrush = Frozen(0xC6, 0x28, 0x28);  // rouge
    public static readonly Brush UnknownBrush = Frozen(0x75, 0x75, 0x75);   // gris : pas encore analysé

    public static Brush BrushFor(RiskLevel? level) => level switch
    {
        RiskLevel.Low => LowBrush,
        RiskLevel.Medium => MediumBrush,
        RiskLevel.High => HighBrush,
        RiskLevel.Critical => CriticalBrush,
        _ => UnknownBrush,
    };

    public static string TextFor(RiskLevel? level) => HtmlReport.LevelText(level);

    public static string TextFor(InfoState state) => state switch
    {
        InfoState.Identified => "Identifiée",
        InfoState.Hidden => "Masquée",
        _ => "Non déterminée",
    };

    public static Brush BrushFor(InfoState state) => state switch
    {
        InfoState.Identified => Frozen(0xE8, 0xF5, 0xE9),
        InfoState.Hidden => Frozen(0xFF, 0xF8, 0xE1),
        _ => Frozen(0xEC, 0xEF, 0xF1),
    };

    public static Brush BrushForSeverity(string? severity) => severity switch
    {
        "CRITICAL" => CriticalBrush,
        "HIGH" => HighBrush,
        "MEDIUM" => MediumBrush,
        "LOW" => LowBrush,
        _ => UnknownBrush,
    };

    public static string TextForSeverity(string? severity) => severity switch
    {
        "CRITICAL" => "Critique",
        "HIGH" => "Élevée",
        "MEDIUM" => "Moyenne",
        "LOW" => "Faible",
        _ => "Non notée",
    };
}

public class RiskLevelToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        RiskDisplay.BrushFor(value as RiskLevel?);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public class RiskLevelToTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        RiskDisplay.TextFor(value as RiskLevel?);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public class InfoStateToTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is InfoState s ? RiskDisplay.TextFor(s) : "";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public class InfoStateToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is InfoState s ? RiskDisplay.BrushFor(s) : Brushes.Transparent;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public class SeverityToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        RiskDisplay.BrushForSeverity(value as string);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public class SeverityToTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        RiskDisplay.TextForSeverity(value as string);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

/// <summary>Résultat de la recherche de CVE d'un service : « 3 », « aucune connue », « non recherchées (sans version) »...</summary>
public class ServiceCvesConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is Service s ? HtmlReport.CveLookupText(s) : "";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
