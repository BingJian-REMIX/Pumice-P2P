using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Pumice.Daemon;

/// <summary>本机控制面的一个 HTTP 请求。</summary>
public sealed record ControlRequest(
    string Method,
    string Path,
    string? Query,
    string Body,
    IReadOnlyDictionary<string, string>? Headers = null)
{
    /// <summary>按名称取请求头（大小写不敏感）；不存在或未解析请求头时返回 null。</summary>
    public string? Header(string name)
        => Headers is not null && Headers.TryGetValue(name, out var value) ? value : null;
}

/// <summary>本机控制面的一个 HTTP 响应。</summary>
public sealed record ControlResponse(int StatusCode, object Body)
{
    public static ControlResponse Ok(object body) => new(200, body);
    public static ControlResponse Created(object body) => new(201, body);
    public static ControlResponse BadRequest(string code, string message) => Error(400, code, message);
    public static ControlResponse Unauthorized(string code, string message) => Error(401, code, message);
    public static ControlResponse Forbidden(string code, string message) => Error(403, code, message);
    public static ControlResponse NotFound(string code, string message) => Error(404, code, message);
    public static ControlResponse Unavailable(string code, string message) => Error(503, code, message);

    public static ControlResponse Error(int status, string code, string message)
        => new(status, new { ok = false, error = code + ": " + message, code });
}

/// <summary>
/// 零依赖的 loopback-only HTTP/1.1 控制面。
/// 只监听回环地址、只接受短请求体（≤ 65536 字节）、每请求独立处理，避免一个慢客户端拖垮守护进程。
/// </summary>
public sealed class LoopbackHttpServer : IDisposable
{
    private const int MaxBodyBytes = 64 * 1024;

    private readonly TcpListener _listener;
    private readonly Func<ControlRequest, ControlResponse> _handler;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;

    public LoopbackHttpServer(IPAddress bindAddress, int port, Func<ControlRequest, ControlResponse> handler)
    {
        if (!IPAddress.IsLoopback(bindAddress))
            throw new ArgumentException("Pumice 控制面只允许监听 loopback 地址", nameof(bindAddress));

        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _listener = new TcpListener(bindAddress, port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(AcceptLoopAsync);
    }

    public IPAddress BindAddress => ((IPEndPoint)_listener.LocalEndpoint).Address;
    public int Port { get; }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }

                _ = Task.Run(() => HandleClientAsync(client), _cts.Token);
            }
        }
        catch { /* 关闭时静默 */ }
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                client.ReceiveTimeout = 5000;
                client.SendTimeout = 5000;
                using var stream = client.GetStream();
                // Latin1 逐字节读，保证 Content-Length（字节数）与读取字符数严格一致；body 再按 UTF-8 解码。
                using var reader = new StreamReader(stream, Encoding.Latin1, false, 1024, leaveOpen: true);
                using var writer = new StreamWriter(stream, new UTF8Encoding(false), 1024, leaveOpen: true);

                string? requestLine = await reader.ReadLineAsync().ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(requestLine)) return;
                var parts = requestLine.Split(' ', 3);
                if (parts.Length < 2) return;

                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                int contentLength = 0;
                string? line;
                while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync().ConfigureAwait(false)))
                {
                    int colon = line.IndexOf(':');
                    if (colon <= 0) continue;
                    string name = line[..colon].Trim();
                    string value = line[(colon + 1)..].Trim();
                    headers[name] = value;
                    if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                        int.TryParse(value, out int len))
                        contentLength = len;
                }
                if (contentLength < 0 || contentLength > MaxBodyBytes)
                {
                    await WriteResponseAsync(writer, ControlResponse.BadRequest("E_INVALID_PARAMS", "请求体过大")).ConfigureAwait(false);
                    return;
                }

                string body = contentLength > 0
                    ? Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(
                        await ReadExactAsync(reader, contentLength).ConfigureAwait(false)))
                    : string.Empty;

                var target = parts[1];
                int q = target.IndexOf('?');
                string path = q < 0 ? target : target[..q];
                string? query = q < 0 ? null : target[(q + 1)..];

                ControlResponse response;
                try
                {
                    response = _handler(new ControlRequest(parts[0].ToUpperInvariant(), path, query, body, headers));
                }
                catch (Exception ex)
                {
                    response = ControlResponse.Error(500, "E_INTERNAL", ex.Message);
                }

                await WriteResponseAsync(writer, response).ConfigureAwait(false);
            }
            catch { /* 客户端断开或超时 */ }
        }
    }

    private static async Task<string> ReadExactAsync(StreamReader reader, int length)
    {
        var buffer = new char[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await reader.ReadAsync(buffer.AsMemory(offset, length - offset)).ConfigureAwait(false);
            if (read <= 0) break;
            offset += read;
        }
        return new string(buffer, 0, offset);
    }

    private static async Task WriteResponseAsync(StreamWriter writer, ControlResponse response)
    {
        string json = JsonSerializer.Serialize(response.Body);
        byte[] bytes = new UTF8Encoding(false).GetBytes(json);
        string reason = response.StatusCode switch
        {
            200 => "OK", 201 => "Created", 400 => "Bad Request", 401 => "Unauthorized",
            403 => "Forbidden", 404 => "Not Found", 500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "OK"
        };
        await writer.WriteAsync($"HTTP/1.1 {response.StatusCode} {reason}\r\n").ConfigureAwait(false);
        await writer.WriteAsync("Content-Type: application/json; charset=utf-8\r\n").ConfigureAwait(false);
        await writer.WriteAsync($"Content-Length: {bytes.Length}\r\n").ConfigureAwait(false);
        await writer.WriteAsync("Connection: close\r\n\r\n").ConfigureAwait(false);
        await writer.WriteAsync(json).ConfigureAwait(false);
        await writer.FlushAsync().ConfigureAwait(false);
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        try { _loop.Wait(TimeSpan.FromSeconds(2)); } catch { }
        _cts.Dispose();
    }
}
