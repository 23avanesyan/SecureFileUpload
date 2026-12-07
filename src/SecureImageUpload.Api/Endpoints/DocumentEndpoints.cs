using Microsoft.Extensions.Options;
using SecureImageUpload.Api.Services;
using SecureImageUpload.Api.Validation;

namespace SecureImageUpload.Api.Endpoints;

public static class DocumentEndpoints
{
    public static void MapDocumentEndpoints(this IEndpointRouteBuilder app)
    {
        RouteGroupBuilder group = app.MapGroup("/api/documents").RequireAuthorization();

        group.MapPost("/", UploadAsync)
            .RequireRateLimiting(ImageEndpoints.UploadRateLimitPolicy)
            .WithSummary("Upload one PDF document (.pdf)")
            .Produces(StatusCodes.Status201Created)
            .Produces(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status413PayloadTooLarge)
            .Produces(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status422UnprocessableEntity)
            .Produces(StatusCodes.Status429TooManyRequests)
            .AddOpenApiOperationTransformer(ImageEndpoints.DescribeFileUpload);

        group.MapGet("/{id}", Download)
            .WithSummary("Download a PDF you uploaded")
            .Produces(StatusCodes.Status200OK, contentType: "application/pdf")
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status404NotFound);
    }

    private static async Task<IResult> UploadAsync(
        HttpContext context, PdfUploadService uploads, IOptions<UploadOptions> options, CancellationToken cancellationToken)
    {
        string? userId = ImageEndpoints.GetUserId(context.User);
        if (string.IsNullOrEmpty(userId)) return Results.Unauthorized();

        try
        {
            (string? fileName, string? contentType, byte[] data) =
                await MultipartFileReader.ReadSingleFileAsync(context.Request, options.Value.MaxPdfBytes, cancellationToken);

            StoredDocument document = await uploads.ProcessAsync(userId, fileName, contentType, data, cancellationToken);

            return Results.Created($"/api/documents/{document.Id}", new
            {
                id = document.Id,
                contentType = ImageSignature.ContentType(FileFormat.Pdf),
                pages = document.Pages,
                size = document.Size,
            });
        }
        catch (UploadRejectedException ex)
        {
            // Coarse code only: the precise reason stays in the server log.
            (int status, string code) = ex.DocumentClientError;
            return Results.Json(new { error = code }, statusCode: status);
        }
    }

    private static IResult Download(string id, HttpContext context, ImageStorage storage)
    {
        string? userId = ImageEndpoints.GetUserId(context.User);
        if (string.IsNullOrEmpty(userId)) return Results.Unauthorized();

        if (storage.TryOpen(userId, id, FileFormat.Pdf) is not var (stream, format)) return Results.NotFound();

        // Always a download, never rendered inline by the browser's PDF viewer on this origin.
        IHeaderDictionary headers = context.Response.Headers;
        headers.XContentTypeOptions = "nosniff";
        headers.ContentSecurityPolicy = "default-src 'none'; sandbox";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";
        headers.CacheControl = "private, no-store";
        headers.ContentDisposition = $"attachment; filename=\"{id}{ImageSignature.Extension(format)}\"";

        return Results.Stream(stream, ImageSignature.ContentType(format));
    }
}
