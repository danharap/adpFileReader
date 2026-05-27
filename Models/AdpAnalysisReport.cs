namespace AdpFileReader.Models;

public sealed class AdpAnalysisReport
{
    public string FileName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public string? Sha256 { get; set; }
    public string HeaderHex { get; set; } = string.Empty;
    public List<ExtractedString> StringsFound { get; set; } = new();
    public List<string> PossibleConnections { get; set; } = new();
    public List<DetectedObject> DetectedObjects { get; set; } = new();
    public List<string> EmbeddedSqlSnippets { get; set; } = new();
    public List<SectionPattern> SectionPatterns { get; set; } = new();
    public List<PatternLogEntry> PatternLog { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public string Limitations { get; set; } =
        "Best-effort analysis only. ADP is a proprietary binary format without public specification; structural interpretation may be incomplete or incorrect.";
}

public sealed class ExtractedString
{
    public int Offset { get; set; }
    public int Length { get; set; }
    public string EncodingType { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
}

public sealed class DetectedObject
{
    public string ObjectType { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public int? OffsetHint { get; set; }
}

public sealed class SectionPattern
{
    public string PatternType { get; set; } = string.Empty;
    public int Offset { get; set; }
    public int Length { get; set; }
    public string Details { get; set; } = string.Empty;
}

public sealed class PatternLogEntry
{
    public DateTime TimestampUtc { get; set; }
    public string Level { get; set; } = "Info";
    public string Message { get; set; } = string.Empty;
    public int? Offset { get; set; }
}
