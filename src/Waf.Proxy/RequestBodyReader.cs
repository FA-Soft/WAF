using System.Buffers;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.Proxy;

/// <summary>
/// Reads at most a fixed number of bytes of a request body for inspection, without consuming it: the
/// body is buffered and rewound, so the proxy still forwards it in full.
/// </summary>
public static class RequestBodyReader
{
    /// <summary>The largest body whose end is read too (step 84): larger ones only have their first part inspected.</summary>
    public const int MaxTailBodyBytes = 1024 * 1024;

    /// <summary>
    /// Returns the first <paramref name="maxBytes"/> bytes of the body, or null when there is no body. One byte more is
    /// read to tell whether the body is longer (<see cref="RequestBody.IsTruncated"/>), also for a chunked body without
    /// Content-Length. Of a longer body up to <see cref="MaxTailBodyBytes"/>, the last
    /// <see cref="AttackDetector.TailBytes"/> are read as well (<see cref="RequestBody.Tail"/>), so padding the start of a
    /// body does not hide an attack at its end.
    /// </summary>
    public static async Task<RequestBody?> ReadAsync(HttpRequest request, int maxBytes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, 1);

        if (request.ContentLength == 0 || (request.ContentLength is null && !request.Headers.ContainsKey("Transfer-Encoding")))
        {
            return null;
        }

        // Keep up to maxBytes in memory; larger bodies spill to a temporary file while the proxy forwards them.
        request.EnableBuffering(bufferThreshold: Math.Min(maxBytes, 1024 * 1024));

        var limit = maxBytes + 1;
        var buffer = ArrayPool<byte>.Shared.Rent(limit);
        try
        {
            var total = 0;
            while (total < limit)
            {
                var read = await request.Body.ReadAsync(buffer.AsMemory(total, limit - total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            var tail = total > maxBytes && request.ContentLength is null or <= MaxTailBodyBytes
                ? await ReadTailAsync(request.Body, buffer.AsMemory(0, total), cancellationToken).ConfigureAwait(false)
                : default;
            request.Body.Position = 0;
            var encoding = request.Headers.ContentEncoding;
            return total == 0
                ? null
                : new RequestBody(request.ContentType, buffer.AsSpan(0, Math.Min(total, maxBytes)).ToArray(), encoding.Count == 0 ? null : encoding.ToString(), IsTruncated: total > maxBytes, tail);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// Reads the rest of the body (it stays buffered for the proxy) and keeps its last bytes; empty when the body turns
    /// out to be larger than <see cref="MaxTailBodyBytes"/> (a chunked body without Content-Length).
    /// </summary>
    private static async Task<ReadOnlyMemory<byte>> ReadTailAsync(Stream body, ReadOnlyMemory<byte> start, CancellationToken cancellationToken)
    {
        var window = new byte[AttackDetector.TailBytes];
        var filled = 0;
        void Append(ReadOnlySpan<byte> data)
        {
            if (data.Length >= window.Length)
            {
                data[^window.Length..].CopyTo(window);
                filled = window.Length;
                return;
            }

            var keep = Math.Min(filled, window.Length - data.Length);
            window.AsSpan(filled - keep, keep).CopyTo(window);
            data.CopyTo(window.AsSpan(keep));
            filled = keep + data.Length;
        }

        Append(start.Span);
        var read = start.Length;
        var chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            while (true)
            {
                var count = await body.ReadAsync(chunk.AsMemory(0, 16 * 1024), cancellationToken).ConfigureAwait(false);
                if (count == 0)
                {
                    return window.AsMemory(0, filled);
                }

                read += count;
                if (read > MaxTailBodyBytes)
                {
                    return default;
                }

                Append(chunk.AsSpan(0, count));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }
    }
}
