using AdpFileReader.Core;
using AdpFileReader.Models;

namespace AdpFileReader.Analysis;

public sealed class BinaryAnalyzer
{
    private const int ChunkSize = 4096;

    public string BuildHeaderHex(byte[] bytes, int count = 64)
    {
        var length = Math.Min(count, bytes.Length);
        return Convert.ToHexString(bytes.AsSpan(0, length)).ToLowerInvariant();
    }

    public List<SectionPattern> Analyze(byte[] bytes, DiagnosticLogger logger)
    {
        var patterns = new List<SectionPattern>();

        DetectNullRuns(bytes, patterns, logger);
        DetectEntropyBoundaries(bytes, patterns, logger);
        DetectRepeatingDwordPatterns(bytes, patterns, logger);

        return patterns
            .OrderBy(p => p.Offset)
            .ThenBy(p => p.PatternType)
            .ToList();
    }

    private static void DetectNullRuns(byte[] bytes, List<SectionPattern> patterns, DiagnosticLogger logger)
    {
        var runStart = -1;

        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] == 0x00)
            {
                if (runStart == -1)
                {
                    runStart = i;
                }
            }
            else if (runStart != -1)
            {
                var length = i - runStart;
                if (length >= 32)
                {
                    patterns.Add(new SectionPattern
                    {
                        PatternType = "NullRun",
                        Offset = runStart,
                        Length = length,
                        Details = "Long run of null bytes may indicate padding or section delimiter."
                    });
                    logger.Info($"Null run detected (len={length}).", runStart);
                }

                runStart = -1;
            }
        }
    }

    private static void DetectEntropyBoundaries(byte[] bytes, List<SectionPattern> patterns, DiagnosticLogger logger)
    {
        if (bytes.Length < ChunkSize * 2)
        {
            return;
        }

        var entropyByChunk = new List<(int Offset, double Entropy)>();

        for (var offset = 0; offset < bytes.Length; offset += ChunkSize)
        {
            var length = Math.Min(ChunkSize, bytes.Length - offset);
            var entropy = ComputeEntropy(bytes.AsSpan(offset, length));
            entropyByChunk.Add((offset, entropy));
        }

        for (var i = 1; i < entropyByChunk.Count; i++)
        {
            var delta = Math.Abs(entropyByChunk[i].Entropy - entropyByChunk[i - 1].Entropy);
            if (delta >= 1.0)
            {
                patterns.Add(new SectionPattern
                {
                    PatternType = "EntropyBoundary",
                    Offset = entropyByChunk[i].Offset,
                    Length = ChunkSize,
                    Details = $"Entropy shift detected: {entropyByChunk[i - 1].Entropy:F2} -> {entropyByChunk[i].Entropy:F2}."
                });

                logger.Info($"Entropy boundary candidate (delta={delta:F2}).", entropyByChunk[i].Offset);
            }
        }
    }

    private static void DetectRepeatingDwordPatterns(byte[] bytes, List<SectionPattern> patterns, DiagnosticLogger logger)
    {
        if (bytes.Length < 16)
        {
            return;
        }

        var counts = new Dictionary<uint, int>();

        for (var i = 0; i <= bytes.Length - 4; i += 4)
        {
            uint value =
                (uint)(bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24));

            counts.TryGetValue(value, out var current);
            counts[value] = current + 1;
        }

        foreach (var kv in counts.Where(kv => kv.Value >= 24).OrderByDescending(kv => kv.Value).Take(5))
        {
            patterns.Add(new SectionPattern
            {
                PatternType = "RepeatingDword",
                Offset = 0,
                Length = kv.Value * 4,
                Details = $"Value 0x{kv.Key:x8} appears {kv.Value} times on 4-byte boundaries."
            });

            logger.Info($"Frequent dword value: 0x{kv.Key:x8} (count={kv.Value}).");
        }
    }

    private static double ComputeEntropy(ReadOnlySpan<byte> data)
    {
        Span<int> freq = stackalloc int[256];

        for (var i = 0; i < data.Length; i++)
        {
            freq[data[i]]++;
        }

        var entropy = 0.0;
        var length = (double)data.Length;

        for (var i = 0; i < freq.Length; i++)
        {
            if (freq[i] == 0)
            {
                continue;
            }

            var p = freq[i] / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
