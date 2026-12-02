using System.Buffers;

namespace FASoft.Waf.Proxy;

/// <summary>
/// Passes a response through to the client unchanged, at once, and keeps a copy of its first bytes (step 79.2): what the
/// API contract's response check reads after the response is complete. Never delays or buffers the response itself.
/// </summary>
internal sealed class ResponseTee(Stream inner, int limit) : Stream
{
    private byte[]? _copy = ArrayPool<byte>.Shared.Rent(Math.Min(limit, 64 * 1024));
    private int _length;

    /// <summary>The bytes kept (at most the limit).</summary>
    public ReadOnlyMemory<byte> Copy => _copy is null ? ReadOnlyMemory<byte>.Empty : _copy.AsMemory(0, _length);

    /// <summary>The response was longer than the limit: only its start was kept.</summary>
    public bool Truncated { get; private set; }

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Write(byte[] buffer, int offset, int count)
    {
        Keep(buffer.AsSpan(offset, count));
        inner.Write(buffer, offset, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        Keep(buffer);
        inner.Write(buffer);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        Keep(buffer.AsSpan(offset, count));
        return inner.WriteAsync(buffer, offset, count, cancellationToken);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Keep(buffer.Span);
        return inner.WriteAsync(buffer, cancellationToken);
    }

    public override void Flush() => inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Returns the copy's buffer to the pool; the inner stream belongs to the response and stays open.</summary>
    protected override void Dispose(bool disposing)
    {
        if (disposing && _copy is { } copy)
        {
            _copy = null;
            ArrayPool<byte>.Shared.Return(copy);
        }

        base.Dispose(disposing);
    }

    private void Keep(ReadOnlySpan<byte> data)
    {
        if (_copy is null || Truncated)
        {
            return;
        }

        var room = Math.Min(limit, _copy.Length) - _length;
        if (data.Length > room)
        {
            data[..room].CopyTo(_copy.AsSpan(_length));
            _length += room;
            Truncated = true;
            return;
        }

        data.CopyTo(_copy.AsSpan(_length));
        _length += data.Length;
    }
}
