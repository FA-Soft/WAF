using FASoft.Waf.Engine.GraphQl;
using Microsoft.AspNetCore.Http;

namespace FASoft.Waf.Proxy;

/// <summary>
/// The response stream of a GraphQL endpoint whose field suggestions are hidden (step 81.2): an uncompressed JSON response
/// up to the limit is kept until it is complete, then sent without "Did you mean …?" (<see cref="FieldSuggestions"/>).
/// Any other response (another type, compressed, longer than the limit) is passed through unchanged as it comes.
/// </summary>
internal sealed class SuggestionFilter(HttpResponse response, Stream inner, int limit) : Stream
{
    private MemoryStream? _buffer;
    private bool _decided;

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    /// <summary>Sends what was kept, without suggestions; called once the backend's response is complete.</summary>
    public async Task CompleteAsync(CancellationToken cancellationToken)
    {
        if (_buffer is not { } buffer)
        {
            return;
        }

        _buffer = null;
        var content = buffer.GetBuffer().AsMemory(0, (int)buffer.Length);
        if (FieldSuggestions.Remove(content.Span) is { } rewritten)
        {
            content = rewritten;
            if (!response.HasStarted)
            {
                response.ContentLength = content.Length;
            }
        }

        await inner.WriteAsync(content, cancellationToken).ConfigureAwait(false);
        await buffer.DisposeAsync().ConfigureAwait(false);
    }

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Decide();
        if (_buffer is { } kept)
        {
            if (kept.Length + buffer.Length <= limit)
            {
                kept.Write(buffer.Span);
                return;
            }

            // Longer than the limit: what was kept goes out unchanged, and the rest passes through.
            _buffer = null;
            await inner.WriteAsync(kept.GetBuffer().AsMemory(0, (int)kept.Length), cancellationToken).ConfigureAwait(false);
            await kept.DisposeAsync().ConfigureAwait(false);
        }

        await inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
    }

    public override void Flush()
    {
        if (_buffer is null)
        {
            inner.Flush();
        }
    }

    /// <summary>Flushes only what passes through; a kept response is not started early.</summary>
    public override Task FlushAsync(CancellationToken cancellationToken) => _buffer is null ? inner.FlushAsync(cancellationToken) : Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _buffer?.Dispose();
            _buffer = null;
        }

        base.Dispose(disposing);
    }

    /// <summary>At the first write the headers are known: only uncompressed JSON is kept.</summary>
    private void Decide()
    {
        if (_decided)
        {
            return;
        }

        _decided = true;
        var type = response.ContentType?.Split(';')[0].Trim();
        var json = type is not null && (type.Equals("application/json", StringComparison.OrdinalIgnoreCase) || type.EndsWith("+json", StringComparison.OrdinalIgnoreCase));
        var encoded = response.Headers.ContentEncoding is { Count: > 0 } encoding && !string.Equals(encoding.ToString(), "identity", StringComparison.OrdinalIgnoreCase);
        if (json && !encoded && (response.ContentLength is null || response.ContentLength <= limit))
        {
            _buffer = new MemoryStream();
        }
    }
}
