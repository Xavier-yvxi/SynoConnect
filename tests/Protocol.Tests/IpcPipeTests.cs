using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

public class IpcPipeTests
{
    static string UniquePipe() => $"BtProximity.Test.{Guid.NewGuid():N}";
    static byte[] RandKey() => RandomNumberGenerator.GetBytes(IpcKeyStore.KeyLen);

    [Fact]
    public async Task Roundtrip_DeviceNear_DeviceAway_Heartbeat()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new IpcPipeServer(pipe, key, restrictAcl: false);
        using var client = new IpcPipeClient(pipe, key);

        var acceptTask = server.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await acceptTask;

        await server.SendAsync(IpcType.DeviceNear, new byte[] { 1, 2, 3 }, cts.Token);
        await server.SendAsync(IpcType.DeviceAway, ReadOnlyMemory<byte>.Empty, cts.Token);
        await client.SendAsync(IpcType.Heartbeat, new byte[] { 0x42 }, cts.Token);

        var m1 = await client.ReceiveAsync(cts.Token);
        var m2 = await client.ReceiveAsync(cts.Token);
        var m3 = await server.ReceiveAsync(cts.Token);

        Assert.NotNull(m1);
        Assert.Equal(IpcType.DeviceNear, m1!.Type);
        Assert.Equal(1u, m1.Seq);
        Assert.Equal(new byte[] { 1, 2, 3 }, m1.Payload);

        Assert.NotNull(m2);
        Assert.Equal(IpcType.DeviceAway, m2!.Type);
        Assert.Equal(2u, m2.Seq);
        Assert.Empty(m2.Payload);

        Assert.NotNull(m3);
        Assert.Equal(IpcType.Heartbeat, m3!.Type);
        Assert.Equal(1u, m3.Seq);
        Assert.Equal(new byte[] { 0x42 }, m3.Payload);
    }

    [Fact]
    public async Task Wrong_key_rejected_and_connection_survives()
    {
        var pipe = UniquePipe();
        var serverKey = RandKey();
        var wrongKey = RandKey();
        var errors = new List<IpcError>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new IpcPipeServer(pipe, serverKey, restrictAcl: false, onError: errors.Add);
        using var client = new IpcPipeClient(pipe, wrongKey);

        var acceptTask = server.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await acceptTask;

        // 错误密钥帧应被丢弃
        await client.SendAsync(IpcType.DeviceNear, new byte[] { 9 }, cts.Token);
        // 随后发送正确密钥帧应正常收到
        var validFrame = IpcCodec.Encode(serverKey, IpcType.Heartbeat, 1, DateTimeOffset.UtcNow, ReadOnlySpan<byte>.Empty);
        await client.SendFrameAsync(validFrame, cts.Token);

        var msg = await server.ReceiveAsync(cts.Token);
        Assert.NotNull(msg);
        Assert.Equal(IpcType.Heartbeat, msg!.Type);
        Assert.Equal(new[] { IpcError.BadMac }, errors);
    }

    [Fact]
    public async Task Replay_and_stale_frames_rejected()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        var errors = new List<IpcError>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new IpcPipeServer(pipe, key, restrictAcl: false, onError: errors.Add);
        using var client = new IpcPipeClient(pipe, key);

        var acceptTask = server.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await acceptTask;

        var now = DateTimeOffset.UtcNow;
        var f1 = IpcCodec.Encode(key, IpcType.Heartbeat, 1, now, ReadOnlySpan<byte>.Empty);
        var fReplay = IpcCodec.Encode(key, IpcType.Heartbeat, 1, now, ReadOnlySpan<byte>.Empty);
        var fStale = IpcCodec.Encode(key, IpcType.Heartbeat, 2, now.AddSeconds(-30), ReadOnlySpan<byte>.Empty);
        var fOk = IpcCodec.Encode(key, IpcType.DeviceNear, 3, now, new byte[] { 7 });

        await client.SendFrameAsync(f1, cts.Token);
        await client.SendFrameAsync(fReplay, cts.Token);
        await client.SendFrameAsync(fStale, cts.Token);
        await client.SendFrameAsync(fOk, cts.Token);

        var m1 = await server.ReceiveAsync(cts.Token);
        var m2 = await server.ReceiveAsync(cts.Token);

        Assert.NotNull(m1);
        Assert.Equal(1u, m1!.Seq);
        Assert.NotNull(m2);
        Assert.Equal(3u, m2!.Seq);
        Assert.Equal(new[] { IpcError.Replay, IpcError.Stale }, errors);
    }

    [Fact]
    public async Task Oversize_length_prefix_rejected_and_disconnects()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        var errors = new List<IpcError>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new IpcPipeServer(pipe, key, restrictAcl: false, onError: errors.Add);
        using var rawClient = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous);

        var acceptTask = server.WaitForConnectionAsync(cts.Token);
        await rawClient.ConnectAsync(3000, cts.Token);
        await acceptTask;

        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)(IpcPipeFraming.MaxFrameLen + 1));
        await rawClient.WriteAsync(header, cts.Token);
        await rawClient.FlushAsync(cts.Token);

        var msg = await server.ReceiveAsync(cts.Token);
        Assert.Null(msg);
        Assert.False(server.IsConnected);
        Assert.Equal(new[] { IpcError.TooLarge }, errors);
    }

    [Fact]
    public async Task Reconnect_resets_replay_guard_seq()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new IpcPipeServer(pipe, key, restrictAcl: false);
        using var client = new IpcPipeClient(pipe, key);

        // 第一次连接
        var accept1 = server.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await accept1;
        await client.SendAsync(IpcType.Heartbeat, ReadOnlyMemory<byte>.Empty, cts.Token);
        var m1 = await server.ReceiveAsync(cts.Token);
        Assert.Equal(1u, m1!.Seq);

        // 断开并重连
        client.Disconnect();
        Assert.Null(await server.ReceiveAsync(cts.Token));

        var accept2 = server.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await accept2;
        await client.SendAsync(IpcType.DeviceNear, new byte[] { 5 }, cts.Token);
        var m2 = await server.ReceiveAsync(cts.Token);
        Assert.NotNull(m2);
        Assert.Equal(1u, m2!.Seq);
        Assert.Equal(IpcType.DeviceNear, m2.Type);
    }

    [Fact]
    public void IpcKeyStore_roundtrip_and_lifecycle()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"BtProximity.Test.{Guid.NewGuid():N}");
        var path = Path.Combine(dir, "ipc.bin");
        try
        {
            var store = new IpcKeyStore(path, restrictAcl: false);
            Assert.False(store.Exists);
            Assert.False(store.TryLoad(out _));

            var key = RandKey();
            store.Save(key);
            Assert.True(store.Exists);
            Assert.True(store.TryLoad(out var loaded));
            Assert.Equal(key, loaded);

            // LoadOrCreate 返回已有密钥
            Assert.Equal(key, store.LoadOrCreate());

            // 长度错误应抛出异常
            Assert.Throws<ArgumentException>(() => store.Save(new byte[16]));

            // 损坏文件返回 false
            File.WriteAllBytes(path, new byte[] { 1, 2, 3, 4 });
            Assert.False(store.TryLoad(out _));

            // LoadOrCreate 遇到损坏文件会重新生成并保存
            var regenerated = store.LoadOrCreate();
            Assert.Equal(IpcKeyStore.KeyLen, regenerated.Length);
            Assert.True(store.TryLoad(out var reloaded));
            Assert.Equal(regenerated, reloaded);

            store.Delete();
            Assert.False(store.Exists);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task FirstPipeInstance_rejects_preexisting_squatted_pipe()
    {
        if (!OperatingSystem.IsWindows()) return;
        var pipe = UniquePipe();
        var key = RandKey();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        // 模拟本地抢注者以 maxNumberOfServerInstances > 1 先创建管道;若未传 FirstPipeInstance,后续服务端会静默挂入抢注者的管道
        using var squatter = new NamedPipeServerStream(pipe, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var server = new IpcPipeServer(pipe, key, restrictAcl: false);

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => server.WaitForConnectionAsync(cts.Token));
    }

    [Fact]
    public async Task Dispose_while_waiting_for_connection_unblocks_with_ObjectDisposedException()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var server = new IpcPipeServer(pipe, key, restrictAcl: false);

        var accept = server.WaitForConnectionAsync(cts.Token);
        await Task.Delay(50, cts.Token);
        server.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => accept);
    }

    [Fact]
    public async Task Client_uses_Anonymous_impersonation_level()
    {
        if (!OperatingSystem.IsWindows()) return;
        var pipe = UniquePipe();
        var key = RandKey();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var rawServer = new NamedPipeServerStream(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096);
        using var client = new IpcPipeClient(pipe, key);

        var accept = rawServer.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await accept;

        // Win32 要求服务端至少读取过客户端数据才允许调用 ImpersonateNamedPipeClient
        var readTask = IpcPipeFraming.ReadFrameAsync(rawServer, cts.Token);
        await client.SendAsync(IpcType.Heartbeat, ReadOnlyMemory<byte>.Empty, cts.Token);
        var (err, frame) = await readTask;
        Assert.Equal(IpcError.None, err);
        Assert.NotNull(frame);

        // 客户端使用 TokenImpersonationLevel.Anonymous 时,服务端无法打开或模拟客户端真实用户令牌 (ERROR_CANT_OPEN_ANONYMOUS)
        bool impersonatedRealUser = false;
        try
        {
            rawServer.RunAsClient(() =>
            {
                if (!OperatingSystem.IsWindows()) return;
                using var id = System.Security.Principal.WindowsIdentity.GetCurrent(ifImpersonating: true);
                if (id is not null && id.ImpersonationLevel >= System.Security.Principal.TokenImpersonationLevel.Identification)
                    impersonatedRealUser = true;
            });
        }
        catch (UnauthorizedAccessException) { }
        catch (System.Security.SecurityException) { }
        catch (IOException) { }
        Assert.False(impersonatedRealUser);
    }

    [Fact]
    public async Task Concurrent_send_and_dispose_never_signs_with_zero_key()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        var zeroKey = new byte[IpcKeyStore.KeyLen];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var rawServer = new NamedPipeServerStream(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096);
        using var client = new IpcPipeClient(pipe, key);

        var accept = rawServer.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await accept;

        var sendTask = Task.Run(async () =>
        {
            for (int i = 0; i < 200; i++)
            {
                try { await client.SendAsync(IpcType.Heartbeat, ReadOnlyMemory<byte>.Empty, cts.Token); }
                catch (Exception e) when (e is ObjectDisposedException or IOException or InvalidOperationException) { break; }
            }
        }, cts.Token);

        var readTask = Task.Run(async () =>
        {
            while (true)
            {
                (IpcError err, byte[]? frame) res;
                try { res = await IpcPipeFraming.ReadFrameAsync(rawServer, cts.Token); }
                catch (IOException) { break; }
                if (res.err != IpcError.None || res.frame is null) break;
                // 每一帧都必须用原密钥通过校验,绝不能出现被 Dispose 清零后的全零密钥签名帧
                Assert.Equal(IpcError.None, IpcCodec.Decode(key, res.frame, out _));
                Assert.Equal(IpcError.BadMac, IpcCodec.Decode(zeroKey, res.frame, out _));
            }
        }, cts.Token);

        await Task.Delay(5, cts.Token);
        client.Dispose();
        await Task.WhenAll(sendTask, readTask);
    }

    [Fact]
    public async Task Dispose_guards_post_dispose_and_concurrent_ops()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var server = new IpcPipeServer(pipe, key, restrictAcl: false);
        var client = new IpcPipeClient(pipe, key);

        var accept = server.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await accept;

        var recvTask = client.ReceiveAsync(cts.Token);
        await Task.Delay(30, cts.Token);

        server.Dispose();
        server.Dispose(); // 幂等
        client.Dispose();
        client.Dispose();

        Assert.Null(await recvTask);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.SendAsync(IpcType.Heartbeat, ReadOnlyMemory<byte>.Empty, cts.Token));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.SendFrameAsync(ReadOnlyMemory<byte>.Empty, cts.Token));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.ReceiveAsync(cts.Token));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.WaitForConnectionAsync(cts.Token));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ConnectAsync(TimeSpan.FromSeconds(1), cts.Token));
    }

    [Fact]
    public async Task ReceiveAsync_handles_out_of_range_timestamp_without_crashing()
    {
        var pipe = UniquePipe();
        var key = RandKey();
        var errors = new List<IpcError>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var server = new IpcPipeServer(pipe, key, restrictAcl: false, onError: errors.Add);
        using var client = new IpcPipeClient(pipe, key);

        var accept = server.WaitForConnectionAsync(cts.Token);
        await client.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await accept;

        // 构造合法 MAC 但时间戳超范围的帧
        var badFrame = new byte[IpcCodec.HeaderLen + IpcCodec.MacLen];
        badFrame[0] = IpcCodec.Version;
        badFrame[1] = (byte)IpcType.Heartbeat;
        Wire.WriteU32(badFrame.AsSpan(2, 4), 1u);
        Wire.WriteU64(badFrame.AsSpan(6, 8), unchecked((ulong)long.MaxValue));
        HMACSHA256.HashData(key, badFrame.AsSpan(0, IpcCodec.HeaderLen)).CopyTo(badFrame, IpcCodec.HeaderLen);

        await client.SendFrameAsync(badFrame, cts.Token);
        await client.SendAsync(IpcType.Heartbeat, ReadOnlyMemory<byte>.Empty, cts.Token);

        var msg = await server.ReceiveAsync(cts.Token);
        Assert.NotNull(msg);
        Assert.Equal(IpcType.Heartbeat, msg!.Type);
        Assert.Equal(new[] { IpcError.Stale }, errors);
    }

    [Fact]
    public async Task RequireProcessName_accepts_current_process_and_rejects_mismatch()
    {
        if (!OperatingSystem.IsWindows()) return;
        var pipe = UniquePipe();
        var key = RandKey();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        using var rejectServer = new IpcPipeServer(pipe, key, restrictAcl: false, requireProcessName: "DefinitelyNotThisProcess.exe");
        using var client1 = new IpcPipeClient(pipe, key);
        var badAccept = rejectServer.WaitForConnectionAsync(cts.Token);
        await client1.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => badAccept);
        client1.Dispose();
        rejectServer.Dispose();

        var myExe = Path.GetFileName(Environment.ProcessPath!);
        var pipe2 = UniquePipe();
        using var okServer = new IpcPipeServer(pipe2, key, restrictAcl: false, requireProcessName: myExe);
        using var client2 = new IpcPipeClient(pipe2, key);
        var okAccept = okServer.WaitForConnectionAsync(cts.Token);
        await client2.ConnectAsync(TimeSpan.FromSeconds(3), cts.Token);
        await okAccept;
        Assert.True(okServer.IsConnected);
    }

    [Fact]
    public void IpcKeyStore_LoadOrCreate_does_not_overwrite_on_IOException()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"BtProximity.LockTest.{Guid.NewGuid():N}");
        var path = Path.Combine(dir, "ipc.bin");
        try
        {
            var store = new IpcKeyStore(path, restrictAcl: false);
            var original = RandKey();
            store.Save(original);

            using (var locker = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.Throws<IOException>(() => store.LoadOrCreate());
            }

            Assert.True(store.TryLoad(out var after));
            Assert.Equal(original, after);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void IpcKeyStore_deletes_file_on_Restrict_failure_and_supports_bare_filename()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"BtProximity.RestrictTest.{Guid.NewGuid():N}");
        var path = Path.Combine(dir, "ipc.bin");
        var bareName = $"btp-bare-ipc-{Guid.NewGuid():N}.bin";
        try
        {
            var key = RandKey();
            var failStore = new IpcKeyStore(path, restrictAcl: true, restrictOverride: _ => throw new UnauthorizedAccessException("mock fail"));
            Assert.Throws<UnauthorizedAccessException>(() => failStore.Save(key));
            Assert.False(File.Exists(path));
            Assert.Empty(Directory.GetFiles(dir));

            var bareStore = new IpcKeyStore(bareName, restrictAcl: false);
            bareStore.Save(key);
            Assert.True(bareStore.TryLoad(out var loaded));
            Assert.Equal(key, loaded);
            bareStore.Delete();
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
            try { if (File.Exists(bareName)) File.Delete(bareName); } catch { }
        }
    }
}
