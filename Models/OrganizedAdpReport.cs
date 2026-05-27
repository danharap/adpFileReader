namespace AdpFileReader.Models;

public sealed class OrganizedAdpReport
{
    public OrganizedFileInfo File { get; set; } = new();
    public OrganizedSummary Summary { get; set; } = new();
    public OrganizedHighlights Highlights { get; set; } = new();
}

public sealed class OrganizedFileInfo
{
    public string Name { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public string? Sha256 { get; set; }
    public string HeaderHex { get; set; } = string.Empty;
}

public sealed class OrganizedSummary
{
    public int StringsTotal { get; set; }
    public Dictionary<string, int> StringsByEncoding { get; set; } = new();
    public int PossibleConnectionsCount { get; set; }
    public int DetectedObjectsCount { get; set; }
    public Dictionary<string, int> DetectedObjectsByType { get; set; } = new();
    public int SqlSnippetsCount { get; set; }
    public int SectionPatternsCount { get; set; }
    public Dictionary<string, int> SectionPatternsByType { get; set; } = new();
    public int WarningsCount { get; set; }
    public int PatternLogCount { get; set; }
}

public sealed class OrganizedHighlights
{
    public List<string> PossibleConnections { get; set; } = new();
    public List<KeyStringSample> KeyStrings { get; set; } = new();
    public List<DetectedObject> ObjectSamples { get; set; } = new();
    public List<string> SqlSamples { get; set; } = new();
    public List<SectionPattern> SectionPatternSamples { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public string Limitations { get; set; } = string.Empty;
}

public sealed class KeyStringSample
{
    public int Offset { get; set; }
    public string EncodingType { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
}
