using AdpFileReader.Models;

namespace AdpFileReader.Core;

public sealed class DiagnosticLogger
{
    private readonly List<PatternLogEntry> _entries = new();

    public IReadOnlyList<PatternLogEntry> Entries => _entries;

    public void Info(string message, int? offset = null) =>
        Add("Info", message, offset);

    public void Warn(string message, int? offset = null) =>
        Add("Warning", message, offset);

    public void Error(string message, int? offset = null) =>
        Add("Error", message, offset);

    private void Add(string level, string message, int? offset)
    {
        _entries.Add(new PatternLogEntry
        {
            TimestampUtc = DateTime.UtcNow,
            Level = level,
            Message = message,
            Offset = offset
        });
    }
}
