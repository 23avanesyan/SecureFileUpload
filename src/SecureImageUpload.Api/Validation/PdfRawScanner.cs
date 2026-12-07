using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace SecureImageUpload.Api.Validation;

/// <summary>
/// Byte-level checks on a PDF before any PDF library touches it: header at offset 0, nothing after the
/// final %%EOF, no encryption, and a bounded decompression of every non-image stream so that zip bombs are
/// refused and compressed content (object streams included) is visible to the signature and canary scan.
/// </summary>
public static partial class PdfRawScanner
{
    private const int MaxStreams = 200_000;
    private const int MaxStructuralStreamBytes = 16 * 1024 * 1024;
    private const int DictionaryWindow = 16 * 1024;

    public static void Scan(byte[] data, UploadOptions options, byte[][] canaryPatterns, ScanReport report)
    {
        CheckHeader(data);
        CheckTail(data);

        // An encrypted document cannot be inspected, so it is never accepted.
        if (data.AsSpan().IndexOf("/Encrypt"u8) >= 0)
            throw new UploadRejectedException(RejectReason.Encrypted, "document is encrypted");

        ThreatScanner.ScanDocumentRegion(data, canaryPatterns, report);
        ScanStreams(data, options, canaryPatterns, report);
    }

    /// <summary>Viewers accept "%PDF-" anywhere in the first kilobyte, which is what polyglots rely on. Here it must be byte 0.</summary>
    public static bool HasPdfHeader(ReadOnlySpan<byte> data) =>
        data.Length >= 8 && data[..5].SequenceEqual("%PDF-"u8)
        && data[6] == (byte)'.'
        && ((data[5] == (byte)'1' && data[7] is >= (byte)'0' and <= (byte)'7') || (data[5] == (byte)'2' && data[7] == (byte)'0'));

    private static void CheckHeader(byte[] data)
    {
        if (!HasPdfHeader(data)) throw new UploadRejectedException(RejectReason.UnsupportedType, "file does not start with a %PDF-1.x / %PDF-2.0 header");
    }

    private static void CheckTail(byte[] data)
    {
        int end = data.Length;
        while (end > 0 && IsWhitespace(data[end - 1])) end--;

        ReadOnlySpan<byte> body = data.AsSpan(0, end);
        if (!body.EndsWith("%%EOF"u8))
        {
            int lastEof = body.LastIndexOf("%%EOF"u8);
            if (lastEof < 0) throw Malformed("missing %%EOF");
            throw new UploadRejectedException(RejectReason.TrailingData, $"{end - lastEof - 5} bytes after %%EOF");
        }

        if (body[Math.Max(0, end - 2048)..].LastIndexOf("startxref"u8) < 0) throw Malformed("missing startxref");
    }

    private static void ScanStreams(byte[] data, UploadOptions options, byte[][] canaryPatterns, ScanReport report)
    {
        long budget = (long)options.PdfMaxInflatedMegabytes * 1024 * 1024;
        int position = 0, streams = 0;

        while (position < data.Length)
        {
            int found = data.AsSpan(position).IndexOf("stream"u8);
            if (found < 0) break;
            int keyword = position + found;
            position = keyword + 6;

            // A stream keyword follows the closing ">>" of its dictionary and is followed by an end-of-line.
            int dictionaryEnd = keyword - 1;
            while (dictionaryEnd >= 0 && IsWhitespace(data[dictionaryEnd])) dictionaryEnd--;
            if (dictionaryEnd < 1 || data[dictionaryEnd] != (byte)'>' || data[dictionaryEnd - 1] != (byte)'>') continue;

            int start = keyword + 6;
            if (start < data.Length && data[start] == (byte)'\r') start++;
            if (start >= data.Length || data[start] != (byte)'\n') continue;
            start++;

            if (++streams > MaxStreams) throw Malformed("too many streams");

            string dictionary = DictionaryText(data, dictionaryEnd + 1);
            bool structural = dictionary.Contains("/ObjStm", StringComparison.Ordinal) || dictionary.Contains("/XRef", StringComparison.Ordinal);
            string[] filters = [.. FilterName().Matches(dictionary).Select(m => m.Groups[1].Value)];
            bool flateOnly = filters is ["FlateDecode"];

            if (structural)
            {
                // Object and cross-reference streams are expanded by the PDF parser itself, so they get the
                // tightest limits: one Flate filter at most, 16 MB decompressed.
                if (filters.Length > 0 && !flateOnly) throw Malformed("unsupported filter on an object or cross-reference stream");
            }
            else if (ImageSubtype().IsMatch(dictionary))
            {
                continue; // pixel data: never decompressed on the server
            }

            if (!flateOnly) continue;

            long limit = structural ? Math.Min(MaxStructuralStreamBytes, budget) : budget;
            byte[]? inflated = Inflate(data, start, limit);
            if (inflated is null)
                throw Malformed(structural ? "object stream expands beyond 16 MB (zip bomb)" : "streams expand beyond the configured limit (zip bomb)");

            budget -= inflated.Length;
            ThreatScanner.ScanDocumentRegion(inflated, canaryPatterns, report);
        }
    }

    /// <summary>Text of the dictionary that ends at <paramref name="end"/>, with #xx name escapes decoded.</summary>
    private static string DictionaryText(byte[] data, int end)
    {
        int from = Math.Max(0, end - DictionaryWindow);
        ReadOnlySpan<byte> window = data.AsSpan(from, end - from);
        int objectKeyword = window.LastIndexOf("obj"u8);
        if (objectKeyword >= 0) window = window[objectKeyword..];
        return HexEscape().Replace(Encoding.Latin1.GetString(window), m => ((char)Convert.ToByte(m.Groups[1].Value, 16)).ToString());
    }

    /// <summary>Returns the decompressed bytes, or null when they exceed <paramref name="limit"/>. Corrupt data yields what was readable.</summary>
    private static byte[]? Inflate(byte[] data, int start, long limit)
    {
        using var output = new MemoryStream();
        try
        {
            using var input = new MemoryStream(data, start, data.Length - start, writable: false);
            using var zlib = new ZLibStream(input, CompressionMode.Decompress);
            byte[] buffer = new byte[81920];
            int read;
            while ((read = zlib.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (output.Length + read > limit) return null;
                output.Write(buffer, 0, read);
            }
        }
        catch (InvalidDataException)
        {
            // Not valid zlib data from this offset on; the PDF parser decides whether the file is usable.
        }

        return output.ToArray();
    }

    private static bool IsWhitespace(byte b) => b is 0x00 or 0x09 or 0x0A or 0x0C or 0x0D or 0x20;

    private static UploadRejectedException Malformed(string detail) => new(RejectReason.MalformedDocument, "PDF: " + detail);

    [GeneratedRegex(@"/(\w+Decode)\b")]
    private static partial Regex FilterName();

    [GeneratedRegex(@"/Subtype\s*/Image\b")]
    private static partial Regex ImageSubtype();

    [GeneratedRegex("#([0-9A-Fa-f]{2})")]
    private static partial Regex HexEscape();
}
