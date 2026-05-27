using AdpFileReader.Analysis;
using AdpFileReader.Core;
using AdpFileReader.Models;
using AdpFileReader.Reporting;

if (args.Length == 0)
{
    PrintUsage();
    return 1;
}

var inputPath = args[0];
var outputPath = GetOption(args, "--out") ?? Path.ChangeExtension(inputPath, ".adp.report.json");
var rawOutputPath = GetOption(args, "--raw-out");
var stringsOutPath = GetOption(args, "--strings-out");

var minLength = 4;
if (int.TryParse(GetOption(args, "--min-length"), out var parsedMin) && parsedMin >= 3)
{
    minLength = parsedMin;
}

var logger = new DiagnosticLogger();
var fileLoader = new FileLoader();
var binaryAnalyzer = new BinaryAnalyzer();
var stringExtractor = new StringExtractor();
var patternDetector = new PatternDetector();
var reportGenerator = new ReportGenerator();

logger.Info("Starting ADP best-effort analysis.");
var loadResult = fileLoader.Load(inputPath);

if (!loadResult.Success)
{
    Console.Error.WriteLine($"[error] Failed to load file: {loadResult.Error}");
    return 2;
}

var report = new AdpAnalysisReport
{
    FileName = Path.GetFileName(loadResult.FilePath),
    FilePath = Path.GetFullPath(loadResult.FilePath),
    FileSizeBytes = loadResult.FileSizeBytes,
    Sha256 = loadResult.Sha256,
    HeaderHex = binaryAnalyzer.BuildHeaderHex(loadResult.Bytes)
};

try
{
    report.SectionPatterns = binaryAnalyzer.Analyze(loadResult.Bytes, logger);
}
catch (Exception ex)
{
    report.Warnings.Add($"Binary analysis failed: {ex.Message}");
    logger.Warn("Binary analysis failed; continuing with string extraction.");
}

try
{
    report.StringsFound = stringExtractor
        .Extract(loadResult.Bytes, minLength, logger)
        .Take(5000)
        .ToList();
}
catch (Exception ex)
{
    report.Warnings.Add($"String extraction failed: {ex.Message}");
    logger.Warn("String extraction failed; continuing with partial report.");
}

try
{
    var heuristics = patternDetector.Detect(report.StringsFound, logger);
    report.PossibleConnections = heuristics.PossibleConnections;
    report.DetectedObjects = heuristics.DetectedObjects;
    report.EmbeddedSqlSnippets = heuristics.EmbeddedSqlSnippets;
}
catch (Exception ex)
{
    report.Warnings.Add($"Heuristic detection failed: {ex.Message}");
    logger.Warn("Heuristic detection failed; keeping raw extracted strings.");
}

report.PatternLog = logger.Entries.ToList();

try
{
    reportGenerator.WriteJsonFile(report, outputPath);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[error] Failed to write JSON report: {ex.Message}");
    return 3;
}

if (!string.IsNullOrWhiteSpace(rawOutputPath))
{
    try
    {
        reportGenerator.WriteRawJsonFile(report, rawOutputPath);
        Console.WriteLine($"[info] Raw report written: {rawOutputPath}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[warn] Could not write raw report: {ex.Message}");
    }
}

if (!string.IsNullOrWhiteSpace(stringsOutPath))
{
    try
    {
        reportGenerator.WriteStringsFile(report.StringsFound, stringsOutPath);
        Console.WriteLine($"[info] Strings export written: {stringsOutPath}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[warn] Could not write strings export: {ex.Message}");
    }
}

PrintSummary(report, outputPath);
return 0;

static string? GetOption(string[] args, string option)
{
    for (var i = 1; i < args.Length; i++)
    {
        if (!args[i].Equals(option, StringComparison.OrdinalIgnoreCase))
        {
            continue;
        }

        if (i + 1 < args.Length)
        {
            return args[i + 1];
        }
    }

    return null;
}

static void PrintSummary(AdpAnalysisReport report, string outputPath)
{
    Console.WriteLine("ADP analysis complete.");
    Console.WriteLine($"- File: {report.FileName}");
    Console.WriteLine($"- Size: {report.FileSizeBytes} bytes");
    Console.WriteLine($"- Strings found: {report.StringsFound.Count}");
    Console.WriteLine($"- Possible connections: {report.PossibleConnections.Count}");
    Console.WriteLine($"- Detected objects: {report.DetectedObjects.Count}");
    Console.WriteLine($"- SQL snippets: {report.EmbeddedSqlSnippets.Count}");
    Console.WriteLine($"- Patterns logged: {report.PatternLog.Count}");
    Console.WriteLine($"- JSON report: {outputPath}");

    if (report.Warnings.Count > 0)
    {
        Console.WriteLine("Warnings:");
        foreach (var warning in report.Warnings)
        {
            Console.WriteLine($"  - {warning}");
        }
    }
}

static void PrintUsage()
{
    Console.WriteLine("Usage:");
    Console.WriteLine("  AdpFileReader <path-to-file.adp> [--out <organized-report.json>] [--raw-out <raw-report.json>] [--strings-out <strings.txt>] [--min-length <n>]");
    Console.WriteLine();
    Console.WriteLine("Example:");
    Console.WriteLine("  AdpFileReader legacy.adp --out report.organized.json --raw-out report.raw.json --strings-out strings.txt --min-length 5");
}
