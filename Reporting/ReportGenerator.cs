using System.Text.Json;
using System.Text.RegularExpressions;
using AdpFileReader.Models;

namespace AdpFileReader.Reporting;

public sealed class ReportGenerator
{
    private static readonly Regex KeyStringRegex = new(
        "(?i)(sql server|server=|data source|initial catalog|uid=|user id|pwd=|password|provider=|docclass=|vbaproject|startupform|apptitle)",
        RegexOptions.Compiled);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public string ToJson(OrganizedAdpReport report) =>
        JsonSerializer.Serialize(report, JsonOptions);

    public string ToRawJson(AdpAnalysisReport report) =>
        JsonSerializer.Serialize(report, JsonOptions);

    public void WriteJsonFile(AdpAnalysisReport report, string outputPath)
    {
        var organized = BuildOrganizedReport(report);
        var json = ToJson(organized);
        File.WriteAllText(outputPath, json);
    }

    public void WriteRawJsonFile(AdpAnalysisReport report, string outputPath)
    {
        var json = ToRawJson(report);
        File.WriteAllText(outputPath, json);
    }

    public void WriteStringsFile(IEnumerable<ExtractedString> strings, string outputPath)
    {
        var lines = strings.Select(s =>
            $"0x{s.Offset:X8}\t{s.EncodingType}\t{s.Length}\t{s.Value.Replace(Environment.NewLine, " ")}");

        File.WriteAllLines(outputPath, lines);
    }

    private static OrganizedAdpReport BuildOrganizedReport(AdpAnalysisReport report)
    {
        var stringsByEncoding = report.StringsFound
            .GroupBy(s => s.EncodingType)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        var objectsByType = report.DetectedObjects
            .GroupBy(o => o.ObjectType)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        var patternsByType = report.SectionPatterns
            .GroupBy(p => p.PatternType)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        var connectionSamples = report.PossibleConnections
            .Take(20)
            .Select(c => c.Length <= 300 ? c : c[..300] + "...")
            .ToList();

        var keyStrings = report.StringsFound
            .Where(s => KeyStringRegex.IsMatch(s.Value))
            .Take(120)
            .Select(s => new KeyStringSample
            {
                Offset = s.Offset,
                EncodingType = s.EncodingType,
                Value = s.Value.Length <= 300 ? s.Value : s.Value[..300] + "..."
            })
            .ToList();

        return new OrganizedAdpReport
        {
            File = new OrganizedFileInfo
            {
                Name = report.FileName,
                Path = report.FilePath,
                SizeBytes = report.FileSizeBytes,
                Sha256 = report.Sha256,
                HeaderHex = report.HeaderHex
            },
            Summary = new OrganizedSummary
            {
                StringsTotal = report.StringsFound.Count,
                StringsByEncoding = stringsByEncoding,
                PossibleConnectionsCount = report.PossibleConnections.Count,
                DetectedObjectsCount = report.DetectedObjects.Count,
                DetectedObjectsByType = objectsByType,
                SqlSnippetsCount = report.EmbeddedSqlSnippets.Count,
                SectionPatternsCount = report.SectionPatterns.Count,
                SectionPatternsByType = patternsByType,
                WarningsCount = report.Warnings.Count,
                PatternLogCount = report.PatternLog.Count
            },
            Highlights = new OrganizedHighlights
            {
                PossibleConnections = connectionSamples,
                KeyStrings = keyStrings,
                ObjectSamples = report.DetectedObjects.Take(150).ToList(),
                SqlSamples = report.EmbeddedSqlSnippets.Take(50).ToList(),
                SectionPatternSamples = report.SectionPatterns.Take(120).ToList(),
                Warnings = report.Warnings,
                Limitations = report.Limitations
            }
        };
    }
}
