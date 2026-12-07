using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using SecureImageUpload.Api.Validation;

namespace SecureImageUpload.Api.Services;

public sealed record StoredDocument(string Id, int Pages, long Size);

/// <summary>The PDF validation pipeline. Like the image pipeline, it never stores the client's bytes.</summary>
public sealed class PdfUploadService(
    IOptions<UploadOptions> options,
    PdfSanitizer sanitizer,
    ImageStorage storage,
    ILogger<PdfUploadService> logger)
{
    private static readonly EventId SecurityEvent = new(4001, "UploadSecurityEvent");
    private static readonly EventId Rejected = new(4002, "UploadRejected");

    private readonly UploadOptions _options = options.Value;
    private readonly SemaphoreSlim _gate = new(options.Value.MaxConcurrentDecodes);

    public async Task<StoredDocument> ProcessAsync(string userId, string? fileName, string? contentType, byte[] data, CancellationToken cancellationToken)
    {
        try
        {
            return await ProcessCoreAsync(userId, fileName, contentType, data, cancellationToken);
        }
        catch (UploadRejectedException ex)
        {
            logger.Log(
                ex.IsSecurityEvent ? LogLevel.Warning : LogLevel.Information,
                ex.IsSecurityEvent ? SecurityEvent : Rejected,
                "Upload rejected. Reason={Reason} Detail={Detail} User={User} File={File} Size={Size} Sha256={Sha256}",
                ex.Reason, ex.Message, userId, ForLog(fileName), data.Length, Convert.ToHexStringLower(SHA256.HashData(data)));
            throw;
        }
    }

    private async Task<StoredDocument> ProcessCoreAsync(string userId, string? fileName, string? contentType, byte[] data, CancellationToken cancellationToken)
    {
        // 1. Size.
        if (data.Length == 0) throw new UploadRejectedException(RejectReason.BadRequest, "empty file");
        if (data.Length > _options.MaxPdfBytes) throw new UploadRejectedException(RejectReason.TooLarge, "file exceeds limit");

        // 2. File name: same rules as images, and it must end in .pdf.
        FileNameValidator.ValidatePdf(fileName);

        // 3. Declared Content-Type.
        if (!MediaTypeHeaderValue.TryParse(contentType, out MediaTypeHeaderValue? mediaType)
            || !string.Equals(mediaType.MediaType.Value, ImageSignature.ContentType(FileFormat.Pdf), StringComparison.OrdinalIgnoreCase))
            throw new UploadRejectedException(RejectReason.TypeMismatch, "Content-Type is not application/pdf");

        // 4-7. Byte-level scan, parse, inspect, rebuild and verify: CPU-bound, so gated and under a timeout.
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_options.ProcessingTimeoutSeconds));

        var report = new ScanReport();
        byte[] clean;
        int pages;
        try
        {
            await _gate.WaitAsync(timeout.Token);
            try
            {
                (clean, pages) = await Task.Run(() => Sanitize(data, report), CancellationToken.None).WaitAsync(timeout.Token);
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UploadRejectedException(RejectReason.Timeout, "processing timed out");
        }

        if (report.DocumentFeatures.Count > 0)
            logger.LogInformation("Active PDF content removed: {Features} User={User}", string.Join(", ", report.DocumentFeatures), userId);
        if (report.ExternalUrls.Count > 0)
            logger.LogInformation("PDF references external hosts: {Hosts} User={User}", string.Join(", ", report.ExternalUrls), userId);

        // 8. Store under a random server-generated name with a server-chosen extension.
        string id = await storage.SaveAsync(userId, FileFormat.Pdf, clean, cancellationToken);
        logger.LogInformation("Upload stored. Id={Id} User={User} Format=Pdf Pages={Pages} Size={Size}", id, userId, pages, clean.Length);
        return new StoredDocument(id, pages, clean.Length);
    }

    private (byte[] Data, int Pages) Sanitize(byte[] data, ScanReport report)
    {
        byte[][] canaryPatterns = ThreatScanner.CanaryPatterns(_options);

        // 4. Raw bytes: header at offset 0, nothing after %%EOF, not encrypted, bounded decompression of streams.
        PdfRawScanner.Scan(data, _options, canaryPatterns, report);
        ThrowIfRejected(report);

        // 5-7. Parse with a managed parser, inspect every object, rebuild from pages only, verify the result.
        return sanitizer.Sanitize(data, canaryPatterns, report, beforeRebuild: () => ThrowIfRejected(report));
    }

    private void ThrowIfRejected(ScanReport report)
    {
        if (report.ActiveContent.Count > 0)
            throw new UploadRejectedException(RejectReason.ActiveContent, "signatures: " + string.Join(", ", report.ActiveContent));
        if (report.DocumentFeatures.Count > 0 && _options.PdfRejectActiveContent)
            throw new UploadRejectedException(RejectReason.ActiveContent, "PDF features: " + string.Join(", ", report.DocumentFeatures));
        if (report.CanaryHits.Count > 0)
            throw new UploadRejectedException(RejectReason.CanaryToken, "callback domains: " + string.Join(", ", report.CanaryHits));
        if (report.ExternalUrls.Count > 0 && _options.RejectExternalUrls)
            throw new UploadRejectedException(RejectReason.ExternalUrl, "external references: " + string.Join(", ", report.ExternalUrls));
    }

    /// <summary>Client strings go to logs only after neutralising CR/LF and other log-forging characters.</summary>
    private static string ForLog(string? value) => value is null
        ? "<null>"
        : new string([.. value.Take(100).Select(c => char.IsLetterOrDigit(c) ? c : '?')]);
}
