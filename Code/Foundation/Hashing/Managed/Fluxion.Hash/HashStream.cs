// SPDX-License-Identifier: CC0-1.0
namespace Fluxion.Hash;

public sealed class HashStream : Stream
{
    private readonly Hasher _hasher;
    private bool _disposed;
    public HashStream(Hasher? hasher = null) { _hasher = hasher ?? new Hasher(); }
    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => !_disposed;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public ulong GetCurrentHash() => _hasher.GetCurrentHash();
    public override void Flush() => ObjectDisposedException.ThrowIf(_disposed, this);
    public override void Write(byte[] buffer, int offset, int count)
    { ArgumentNullException.ThrowIfNull(buffer); Write(buffer.AsSpan(offset, count)); }
    public override void Write(ReadOnlySpan<byte> buffer)
    { ObjectDisposedException.ThrowIf(_disposed, this); _hasher.Append(buffer); }
    public override void WriteByte(byte value) { Span<byte> one = stackalloc byte[1] { value }; Write(one); }
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    { cancellationToken.ThrowIfCancellationRequested(); Write(buffer.Span); return ValueTask.CompletedTask; }
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    { cancellationToken.ThrowIfCancellationRequested(); Write(buffer, offset, count); return Task.CompletedTask; }
    protected override void Dispose(bool disposing) { _disposed = true; base.Dispose(disposing); }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
