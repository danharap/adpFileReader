using System.Text;
using AdpFileReader.Core;
using AdpFileReader.Models;

namespace AdpFileReader.Analysis;

public sealed class StringExtractor
{
    public List<ExtractedString> Extract(byte[] bytes, int minLength, DiagnosticLogger logger)
    {
        var found = new List<ExtractedString>();

        found.AddRange(ExtractAscii(bytes, minLength));
        found.AddRange(ExtractUtf16Le(bytes, minLength));
        found.AddRange(ExtractUtf8Segments(bytes, minLength));

        var distinct = found
            .Where(s => IsMostlyReadable(s.Value))
            .GroupBy(s => $"{s.Offset}:{s.EncodingType}:{s.Value}")
            .Select(g => g.First())
            .OrderBy(s => s.Offset)
            .ThenBy(s => s.EncodingType)
            .ToList();

        logger.Info($"Extracted {distinct.Count} candidate strings.");
        return distinct;
    }

    private static IEnumerable<ExtractedString> ExtractAscii(byte[] bytes, int minLength)
    {
        var start = -1;

        for (var i = 0; i < bytes.Length; i++)
        {
            if (IsAsciiTextByte(bytes[i]))
            {
                if (start == -1)
                {
                    start = i;
                }
                continue;
            }

            if (start != -1)
            {
                var length = i - start;
                if (length >= minLength)
                {
                    var value = Encoding.ASCII.GetString(bytes, start, length).Trim();
                    if (!string.IsNullOrWhiteSpace(value))
                    {
                        yield return new ExtractedString
                        {
                            Offset = start,
                            Length = length,
                            EncodingType = "ASCII",
                            Value = value
                        };
                    }
                }

                start = -1;
            }
        }
    }

    private static IEnumerable<ExtractedString> ExtractUtf16Le(byte[] bytes, int minLength)
    {
        for (var i = 0; i < bytes.Length - 3; i++)
        {
            if (!IsLikelyUtf16Start(bytes, i))
            {
                continue;
            }

            var j = i;
            while (j + 1 < bytes.Length && IsUtf16PrintablePair(bytes[j], bytes[j + 1]))
            {
                j += 2;
            }

            var byteLength = j - i;
            var charLength = byteLength / 2;
            if (charLength >= minLength)
            {
                var value = Encoding.Unicode.GetString(bytes, i, byteLength).Trim();
                if (!string.IsNullOrWhiteSpace(value) && IsMostlyReadable(value))
                {
                    yield return new ExtractedString
                    {
                        Offset = i,
                        Length = byteLength,
                        EncodingType = "UTF-16LE",
                        Value = value
                    };
                }
            }

            i = Math.Max(i, j - 1);
        }
    }

    private static IEnumerable<ExtractedString> ExtractUtf8Segments(byte[] bytes, int minLength)
    {
        var start = -1;

        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] == 0x00 || bytes[i] < 0x09 || (bytes[i] > 0x0D && bytes[i] < 0x20))
            {
                if (start != -1)
                {
                    foreach (var result in DecodeUtf8Candidate(bytes, start, i - start, minLength))
                    {
                        yield return result;
                    }
                }

                start = -1;
            }
            else if (start == -1)
            {
                start = i;
            }
        }

        if (start != -1)
        {
            foreach (var result in DecodeUtf8Candidate(bytes, start, bytes.Length - start, minLength))
            {
                yield return result;
            }
        }
    }

    private static IEnumerable<ExtractedString> DecodeUtf8Candidate(byte[] bytes, int offset, int length, int minLength)
    {
        if (length < minLength)
        {
            yield break;
        }

        string? value = null;
        try
        {
            var encoding = new UTF8Encoding(false, true);
            value = encoding.GetString(bytes, offset, length).Trim();
        }
        catch (DecoderFallbackException)
        {
            // Ignore invalid UTF-8 regions.
            yield break;
        }

        if (value.Length >= minLength && value.Any(c => c > 127) && IsMostlyReadable(value))
        {
            yield return new ExtractedString
            {
                Offset = offset,
                Length = length,
                EncodingType = "UTF-8",
                Value = value
            };
        }
    }

    private static bool IsAsciiTextByte(byte b) =>
        b is 0x09 or 0x0A or 0x0D || (b >= 0x20 && b <= 0x7E);

    private static bool IsLikelyUtf16Start(byte[] bytes, int i)
    {
        if (i + 1 >= bytes.Length)
        {
            return false;
        }

        return IsUtf16PrintablePair(bytes[i], bytes[i + 1]);
    }

    private static bool IsUtf16PrintablePair(byte lo, byte hi)
    {
        if (hi != 0x00)
        {
            return false;
        }

        return lo is 0x09 or 0x0A or 0x0D || (lo >= 0x20 && lo <= 0x7E);
    }

    private static bool IsMostlyReadable(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var printable = value.Count(c => !char.IsControl(c) || c is '\r' or '\n' or '\t');
        return printable >= Math.Max(4, (int)(value.Length * 0.8));
    }
}
