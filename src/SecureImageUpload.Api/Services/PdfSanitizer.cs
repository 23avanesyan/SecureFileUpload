using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using PdfSharp.Pdf;
using PdfSharp.Pdf.Advanced;
using PdfSharp.Pdf.IO;
using SecureImageUpload.Api.Validation;

namespace SecureImageUpload.Api.Services;

/// <summary>
/// Content disarm and reconstruction for PDF, using a fully managed parser. The upload is parsed, every
/// object is inspected, and only the pages (content, fonts, images) are copied into a brand-new document.
/// Nothing at document level survives: no open actions, scripts, forms, attachments, bookmarks, metadata.
/// Annotations (links, form widgets, multimedia) are removed from every page.
/// </summary>
public sealed partial class PdfSanitizer(IOptions<UploadOptions> options)
{
    private const int MaxNesting = 100;
    private const int MaxCollectedStringBytes = 8 * 1024 * 1024;

    private readonly UploadOptions _options = options.Value;

    /// <summary>Keys whose presence means the document carries active content.</summary>
    private static readonly HashSet<string> ActiveKeys = new(StringComparer.Ordinal)
    {
        "/JS", "/JavaScript", "/EmbeddedFiles", "/EF", "/XFA", "/RichMediaContent",
    };

    /// <summary>Values of /S, /Subtype or /Type that mean active content: action types, multimedia, attachments.</summary>
    private static readonly HashSet<string> ActiveNames = new(StringComparer.Ordinal)
    {
        "/JavaScript", "/Launch", "/GoToR", "/GoToE", "/SubmitForm", "/ImportData", "/Rendition", "/Movie", "/Sound",
        "/RichMedia", "/3D", "/Screen", "/EmbeddedFile", "/Filespec", "/FileAttachment", "/PS",
    };

    /// <summary>Removed from every dictionary of the input, and required to be absent from the output.</summary>
    private static readonly HashSet<string> StripKeys = new(ActiveKeys, StringComparer.Ordinal)
    {
        "/OpenAction", "/AA", "/Annots", "/AcroForm", "/URI", "/Ref", "/AF", "/Metadata", "/PieceInfo", "/OPI",
    };

    /// <summary>Everything else on a page dictionary (thumbnails, beads, transitions, private data) is dropped.</summary>
    private static readonly HashSet<string> AllowedPageKeys = new(StringComparer.Ordinal)
    {
        "/Type", "/Parent", "/Resources", "/Contents", "/MediaBox", "/CropBox", "/BleedBox", "/TrimBox", "/ArtBox",
        "/Rotate", "/UserUnit", "/Group",
    };

    /// <param name="beforeRebuild">Called after inspection, so the caller can reject on what was found before any output is produced.</param>
    public (byte[] Data, int Pages) Sanitize(byte[] data, byte[][] canaryPatterns, ScanReport report, Action beforeRebuild)
    {
        try
        {
            using PdfDocument input = PdfReader.Open(new MemoryStream(data, writable: false), PdfDocumentOpenMode.Import);

            int pages = input.PageCount;
            if (pages == 0) throw new UploadRejectedException(RejectReason.MalformedDocument, "PDF: no pages");
            if (pages > _options.MaxPdfPages) throw new UploadRejectedException(RejectReason.DimensionsExceeded, $"{pages} pages");

            // Inspect and disarm every object of the input, reachable or not.
            var strings = new MemoryStream();
            var removed = new SortedSet<string>(StringComparer.Ordinal);
            foreach (PdfObject pdfObject in input.Internals.GetAllObjects())
                Visit(pdfObject, 0, strip: true, report.DocumentFeatures, removed, strings);

            // Literal and hex strings, decoded by the parser: this is where "<68747470...>" style URLs become readable.
            ThreatScanner.ScanDocumentRegion(strings.GetBuffer().AsSpan(0, (int)strings.Length), canaryPatterns, report);
            beforeRebuild();

            using var output = new PdfDocument();
            for (int i = 0; i < pages; i++)
            {
                PdfPage page = input.Pages[i];
                foreach (string key in page.Elements.Keys.ToArray())
                {
                    if (!AllowedPageKeys.Contains(key)) page.Elements.Remove(key);
                }
                output.AddPage(page);
            }

            using var buffer = new MemoryStream();
            output.Save(buffer, closeStream: false);
            byte[] clean = StripWriterMetadata(buffer.ToArray());

            Verify(clean, pages);
            return (clean, pages);
        }
        catch (Exception ex) when (ex is not UploadRejectedException)
        {
            // Any parser failure - corrupt file, unsupported feature, password - is a rejection, never a 500.
            throw new UploadRejectedException(RejectReason.DecodeFailed, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// PDFsharp always adds an <c>/Info</c> dictionary and an XMP <c>/Metadata</c> packet (producer, dates) when
    /// it saves, and there is no option to turn that off. Both are blanked out afterwards. Every removed byte is
    /// replaced by a space, so the cross-reference offsets stay valid; the entries of the removed objects are
    /// marked free and the writer's "Created with PDFsharp" comment is removed too.
    /// </summary>
    private static byte[] StripWriterMetadata(byte[] pdf)
    {
        string text = Encoding.Latin1.GetString(pdf);
        (Dictionary<int, (int Offset, int EntryPosition)> objects, int trailer) = ReadCrossReference(text);

        Match root = RootReference().Match(text, trailer, text.Length - trailer);
        if (!root.Success) throw new InvalidOperationException("PDF: rebuilt document has no catalog reference.");
        int rootNumber = int.Parse(root.Groups[1].Value, CultureInfo.InvariantCulture);
        if (!objects.TryGetValue(rootNumber, out (int Offset, int EntryPosition) catalogEntry))
            throw new InvalidOperationException("PDF: rebuilt catalog is missing from the cross-reference table.");

        (int Start, int End) catalog = ObjectRange(text, catalogEntry.Offset);
        var blanks = new List<(int Start, int End)>();
        var freed = new List<int>();

        Match metadata = MetadataReference().Match(text, catalog.Start, catalog.End - catalog.Start);
        if (metadata.Success)
        {
            blanks.Add((metadata.Index, metadata.Index + metadata.Length));
            int objectNumber = int.Parse(metadata.Groups[1].Value, CultureInfo.InvariantCulture);
            blanks.Add(ObjectRange(text, objects[objectNumber].Offset));
            freed.Add(objectNumber);
        }

        Match info = InfoReference().Match(text, trailer, text.Length - trailer);
        if (info.Success)
        {
            blanks.Add((info.Index, info.Index + info.Length));
            int objectNumber = int.Parse(info.Groups[1].Value, CultureInfo.InvariantCulture);
            blanks.Add(ObjectRange(text, objects[objectNumber].Offset));
            freed.Add(objectNumber);
        }

        int signature = text.LastIndexOf("% Created with PDFsharp", StringComparison.Ordinal);
        if (signature >= 0)
        {
            int lineEnd = text.IndexOf('\n', signature);
            blanks.Add((signature, lineEnd < 0 ? text.Length : lineEnd));
        }

        byte[] clean = (byte[])pdf.Clone();
        foreach ((int start, int end) in blanks)
        {
            for (int i = start; i < end; i++)
                if (clean[i] is not (byte)'\r' and not (byte)'\n') clean[i] = (byte)' ';
        }

        foreach (int objectNumber in freed)
            Encoding.ASCII.GetBytes("0000000000 65535 f \n", clean.AsSpan(objects[objectNumber].EntryPosition, 20));

        return clean;
    }

    /// <summary>Reads the classic cross-reference table PDFsharp writes: object offset per object number, and the trailer position.</summary>
    private static (Dictionary<int, (int Offset, int EntryPosition)> Objects, int Trailer) ReadCrossReference(string text)
    {
        int startxref = text.LastIndexOf("startxref", StringComparison.Ordinal);
        if (startxref < 0) throw new InvalidOperationException("PDF: rebuilt document has no startxref.");

        int position = SkipWhitespace(text, startxref + "startxref".Length);
        int digits = position;
        while (position < text.Length && char.IsAsciiDigit(text[position])) position++;
        if (position == digits) throw new InvalidOperationException("PDF: rebuilt document has a broken startxref.");
        int xref = int.Parse(text.AsSpan(digits, position - digits), CultureInfo.InvariantCulture);

        if (xref < 0 || xref + 4 > text.Length || string.CompareOrdinal(text, xref, "xref", 0, 4) != 0)
            throw new InvalidOperationException("PDF: rebuilt document has no cross-reference table.");

        var objects = new Dictionary<int, (int Offset, int EntryPosition)>();
        position = SkipWhitespace(text, xref + 4);
        while (position + 7 <= text.Length)
        {
            if (string.CompareOrdinal(text, position, "trailer", 0, 7) == 0) return (objects, position);

            int lineEnd = text.IndexOf('\n', position);
            if (lineEnd < 0) break;

            string[] header = text[position..lineEnd].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (header.Length != 2) break;
            int first = int.Parse(header[0], CultureInfo.InvariantCulture);
            int count = int.Parse(header[1], CultureInfo.InvariantCulture);

            int entry = lineEnd + 1;
            for (int number = first; number < first + count; number++, entry += 20)
            {
                if (entry + 20 > text.Length) throw new InvalidOperationException("PDF: rebuilt cross-reference table is truncated.");
                string line = text.Substring(entry, 20);
                if (line[17] == 'n') objects[number] = (int.Parse(line[..10], CultureInfo.InvariantCulture), entry);
            }
            position = entry;
        }

        throw new InvalidOperationException("PDF: rebuilt document has no trailer.");
    }

    /// <summary>Span of the indirect object that starts at the offset from the cross-reference table.</summary>
    private static (int Start, int End) ObjectRange(string text, int offset)
    {
        int end = text.IndexOf("endobj", offset, StringComparison.Ordinal);
        if (end < 0) throw new InvalidOperationException("PDF: rebuilt object is truncated.");
        return (offset, end + "endobj".Length);
    }

    private static int SkipWhitespace(string text, int position)
    {
        while (position < text.Length && text[position] is ' ' or '\r' or '\n' or '\t' or '\f' or '\0') position++;
        return position;
    }

    /// <summary>Re-parses the rebuilt document and fails closed if anything that should be gone is still there.</summary>
    private static void Verify(byte[] clean, int expectedPages)
    {
        if (!PdfRawScanner.HasPdfHeader(clean)) throw new InvalidOperationException("Sanitizer produced an unexpected format.");

        using PdfDocument output = PdfReader.Open(new MemoryStream(clean, writable: false), PdfDocumentOpenMode.Import);
        var features = new SortedSet<string>(StringComparer.Ordinal);
        var leftovers = new SortedSet<string>(StringComparer.Ordinal);
        foreach (PdfObject pdfObject in output.Internals.GetAllObjects())
            Visit(pdfObject, 0, strip: false, features, leftovers, strings: null);

        if (output.PageCount != expectedPages || features.Count > 0 || leftovers.Count > 0)
            throw new UploadRejectedException(RejectReason.ActiveContent,
                "content survived sanitization: " + string.Join(", ", features.Concat(leftovers)));
    }

    private static void Visit(PdfItem? item, int depth, bool strip, SortedSet<string> features, SortedSet<string> stripKeysFound, MemoryStream? strings)
    {
        if (depth > MaxNesting) throw new UploadRejectedException(RejectReason.MalformedDocument, "PDF: objects nested too deeply");

        switch (item)
        {
            case PdfDictionary dictionary:
                foreach (string key in dictionary.Elements.Keys.ToArray())
                {
                    PdfItem? value = dictionary.Elements[key];

                    if (ActiveKeys.Contains(key)) features.Add(key);
                    if (key is "/S" or "/Subtype" or "/Type" && NameValue(value) is { } name && ActiveNames.Contains(name))
                        features.Add($"{key} {name}");

                    Visit(value, depth + 1, strip, features, stripKeysFound, strings);

                    if (StripKeys.Contains(key))
                    {
                        stripKeysFound.Add(key);
                        if (strip) dictionary.Elements.Remove(key);
                    }
                }
                break;

            case PdfArray array:
                foreach (PdfItem element in array.Elements) Visit(element, depth + 1, strip, features, stripKeysFound, strings);
                break;

            case PdfString text:
                Collect(strings, text.Value);
                break;

            case PdfStringObject text:
                Collect(strings, text.Value);
                break;
        }
    }

    private static string? NameValue(PdfItem? item) => item switch
    {
        PdfName name => name.Value,
        PdfNameObject name => name.Value,
        _ => null,
    };

    private static void Collect(MemoryStream? strings, string? value)
    {
        if (strings is null || string.IsNullOrEmpty(value) || strings.Length > MaxCollectedStringBytes) return;
        strings.Write(Encoding.UTF8.GetBytes(value));
        strings.WriteByte((byte)'\n');
    }

    [GeneratedRegex(@"/Root\s+(\d+)\s+0\s+R")]
    private static partial Regex RootReference();

    [GeneratedRegex(@"/Info\s+(\d+)\s+0\s+R")]
    private static partial Regex InfoReference();

    [GeneratedRegex(@"/Metadata\s+(\d+)\s+0\s+R")]
    private static partial Regex MetadataReference();
}
