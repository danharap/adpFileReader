using System.Text.RegularExpressions;
using AdpFileReader.Core;
using AdpFileReader.Models;

namespace AdpFileReader.Analysis;

public sealed class PatternDetector
{
    private static readonly Regex ConnectionRegex = new(
        "(?i)(provider\\s*=|data source\\s*=|server\\s*=|initial catalog\\s*=|integrated security\\s*=|uid\\s*=|user id\\s*=|pwd\\s*=)",
        RegexOptions.Compiled);

    private static readonly Regex SqlRegex = new(
        "(?is)\\b(select|insert|update|delete|exec(?:ute)?|create\\s+(procedure|view|function)|alter\\s+procedure|from|where|join)\\b",
        RegexOptions.Compiled);

    public HeuristicDetectionResult Detect(List<ExtractedString> strings, DiagnosticLogger logger)
    {
        var result = new HeuristicDetectionResult();

        foreach (var entry in strings)
        {
            var value = entry.Value;

            if (ConnectionRegex.IsMatch(value))
            {
                result.PossibleConnections.Add(value);
                logger.Info("Connection-like string detected.", entry.Offset);
            }

            if (SqlRegex.IsMatch(value) && value.Length >= 16)
            {
                result.EmbeddedSqlSnippets.Add(TrimForReport(value, 500));
                logger.Info("SQL-like snippet detected.", entry.Offset);
            }

            foreach (var obj in DetectObjectNames(value, entry.Offset))
            {
                result.DetectedObjects.Add(obj);
            }
        }

        result.PossibleConnections = result.PossibleConnections
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(100)
            .ToList();

        result.EmbeddedSqlSnippets = result.EmbeddedSqlSnippets
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(200)
            .ToList();

        result.DetectedObjects = result.DetectedObjects
            .GroupBy(d => $"{d.ObjectType}:{d.Name}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderBy(d => d.ObjectType)
            .ThenBy(d => d.Name)
            .Take(300)
            .ToList();

        logger.Info(
            $"Heuristic detection complete: {result.PossibleConnections.Count} connections, {result.DetectedObjects.Count} objects, {result.EmbeddedSqlSnippets.Count} SQL snippets.");

        return result;
    }

    private static IEnumerable<DetectedObject> DetectObjectNames(string text, int offset)
    {
        var patterns = new (string Type, Regex Regex)[]
        {
            (
                "Form",
                new Regex("(?i)\\b(form|frm)\\s*[:=\\-]?\\s*([A-Za-z0-9_.$#\\-]{2,})", RegexOptions.Compiled)
            ),
            (
                "Report",
                new Regex("(?i)\\b(report|rpt)\\s*[:=\\-]?\\s*([A-Za-z0-9_.$#\\-]{2,})", RegexOptions.Compiled)
            ),
            (
                "Query",
                new Regex("(?i)\\b(query|qry)\\s*[:=\\-]?\\s*([A-Za-z0-9_.$#\\-]{2,})", RegexOptions.Compiled)
            ),
            (
                "StoredProcedure",
                new Regex("(?i)\\b(proc|procedure|stored\\s+procedure|sp)\\s*[:=\\-]?\\s*([A-Za-z0-9_.$#\\-]{2,})", RegexOptions.Compiled)
            )
        };

        foreach (var (type, regex) in patterns)
        {
            foreach (Match match in regex.Matches(text))
            {
                if (!match.Success || match.Groups.Count < 3)
                {
                    continue;
                }

                var name = match.Groups[2].Value;
                if (name.Length < 2)
                {
                    continue;
                }

                yield return new DetectedObject
                {
                    ObjectType = type,
                    Name = name,
                    OffsetHint = offset
                };
            }
        }

        foreach (Match match in Regex.Matches(text, "(?i)\\b(exec|execute)\\s+([A-Za-z0-9_.$#\\-]{2,})"))
        {
            if (match.Groups.Count < 3)
            {
                continue;
            }

            yield return new DetectedObject
            {
                ObjectType = "StoredProcedure",
                Name = match.Groups[2].Value,
                OffsetHint = offset
            };
        }
    }

    private static string TrimForReport(string value, int maxLength)
    {
        var normalized = value.Replace('\0', ' ').Trim();
        if (normalized.Length <= maxLength)
        {
            return normalized;
        }

        return normalized[..maxLength] + "...";
    }
}

public sealed class HeuristicDetectionResult
{
    public List<string> PossibleConnections { get; set; } = new();
    public List<DetectedObject> DetectedObjects { get; set; } = new();
    public List<string> EmbeddedSqlSnippets { get; set; } = new();
}
