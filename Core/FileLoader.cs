using System.Security.Cryptography;

namespace AdpFileReader.Core;

public sealed class FileLoader
{
    public FileLoadResult Load(string filePath)
    {
        var result = new FileLoadResult { FilePath = filePath };

        try
        {
            if (!File.Exists(filePath))
            {
                result.Error = "File not found.";
                return result;
            }

            var bytes = File.ReadAllBytes(filePath);
            result.Bytes = bytes;
            result.FileSizeBytes = bytes.LongLength;
            result.Sha256 = ComputeSha256(bytes);
            result.Success = true;
        }
        catch (UnauthorizedAccessException ex)
        {
            result.Error = $"Access denied: {ex.Message}";
        }
        catch (IOException ex)
        {
            result.Error = $"I/O error while reading file: {ex.Message}";
        }
        catch (Exception ex)
        {
            result.Error = $"Unexpected error while loading file: {ex.Message}";
        }

        return result;
    }

    private static string ComputeSha256(byte[] bytes)
    {
        using var sha = SHA256.Create();
        var hash = sha.ComputeHash(bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}

public sealed class FileLoadResult
{
    public bool Success { get; set; }
    public string FilePath { get; set; } = string.Empty;
    public byte[] Bytes { get; set; } = Array.Empty<byte>();
    public long FileSizeBytes { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string? Error { get; set; }
}
