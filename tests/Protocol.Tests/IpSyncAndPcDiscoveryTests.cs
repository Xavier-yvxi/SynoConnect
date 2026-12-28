using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class IpSyncAndPcDiscoveryTests
{
    [Fact]
    public void IpSyncProtocol_PcIpPacket_RoundTripsAndRejectsTampering()
    {
        var key = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var pcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        var ip = IPAddress.Parse("192.168.1.42");

        var pkt = IpSyncProtocol.BuildPcIpPacket(key, pcId, ip);
        Assert.Equal(IpSyncProtocol.PcIpPacketLen, pkt.Length);
        Assert.True(IpSyncProtocol.TryParsePcIpPacket(pkt, key, pcId, out var parsed));
        Assert.Equal(ip, parsed);

        // Tamper IP byte -> rejected
        var bad = (byte[])pkt.Clone();
        bad[7 + ChallengeProtocol.PcIdLen] ^= 0x01;
        Assert.False(IpSyncProtocol.TryParsePcIpPacket(bad, key, pcId, out _));

        // Wrong pcId -> rejected
        var otherPcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        Assert.False(IpSyncProtocol.TryParsePcIpPacket(pkt, key, otherPcId, out _));
    }

    [Fact]
    public void IpSyncProtocol_PhoneIpPacket_RoundTripsAndRejectsTampering()
    {
        var key = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var pcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        var ip = IPAddress.Parse("10.0.0.88");

        var pkt = IpSyncProtocol.BuildPhoneIpPacket(key, pcId, ip);
        Assert.Equal(IpSyncProtocol.PhoneIpPacketLen, pkt.Length);
        Assert.True(IpSyncProtocol.TryParsePhoneIpPacket(pkt, key, pcId, out var parsed));
        Assert.Equal(ip, parsed);

        // Tamper MAC -> rejected
        var bad = (byte[])pkt.Clone();
        bad[^1] ^= 0xFF;
        Assert.False(IpSyncProtocol.TryParsePhoneIpPacket(bad, key, pcId, out _));
    }

    [Fact]
    public void P2pDiscovery_PcDiscAndPcHere_RoundTripsAndRejectsTampering()
    {
        var key = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var pcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        var nonce = RandomNumberGenerator.GetBytes(P2pDiscovery.NonceLen);

        var req = P2pDiscovery.BuildPcRequest(key, pcId, nonce, DateTimeOffset.UtcNow);
        Assert.Equal(P2pDiscovery.PcRequestLen, req.Length);
        Assert.True(P2pDiscovery.TryParseAndVerifyPcRequest(req, pcId, key, out var parsedNonce));
        Assert.Equal(nonce, parsedNonce);

        // Tamper req -> rejected
        var badReq = (byte[])req.Clone();
        badReq[^1] ^= 0x01;
        Assert.False(P2pDiscovery.TryParseAndVerifyPcRequest(badReq, pcId, key, out _));

        var resp = P2pDiscovery.BuildPcResponse(key, pcId, parsedNonce, 47822);
        Assert.Equal(P2pDiscovery.PcResponseLen, resp.Length);
        Assert.True(P2pDiscovery.TryParsePcResponse(resp, key, pcId, nonce, out var port));
        Assert.Equal((ushort)47822, port);

        // Wrong nonce -> rejected
        var otherNonce = RandomNumberGenerator.GetBytes(P2pDiscovery.NonceLen);
        Assert.False(P2pDiscovery.TryParsePcResponse(resp, key, pcId, otherNonce, out _));
    }

    [Fact]
    public void IpSyncProtocol_PcStatePacket_RoundTripsAndRejectsTampering()
    {
        var key = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var pcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);

        foreach (byte expectedState in new[] { IpSyncProtocol.PcStateUnknown, IpSyncProtocol.PcStateUnlocked, IpSyncProtocol.PcStateLocked })
        {
            var pkt = IpSyncProtocol.BuildPcState(key, pcId, expectedState);
            Assert.Equal(IpSyncProtocol.PcStatePacketLen, pkt.Length);
            Assert.True(IpSyncProtocol.TryParseAndVerifyPcState(pkt, key, pcId, out var parsedState));
            Assert.Equal(expectedState, parsedState);
        }

        var lockedPkt = IpSyncProtocol.BuildPcState(key, pcId, IpSyncProtocol.PcStateLocked);

        // Tamper state byte -> rejected
        var badState = (byte[])lockedPkt.Clone();
        badState[9 + ChallengeProtocol.PcIdLen] = IpSyncProtocol.PcStateUnlocked;
        Assert.False(IpSyncProtocol.TryParseAndVerifyPcState(badState, key, pcId, out _));

        // Tamper MAC -> rejected
        var badMac = (byte[])lockedPkt.Clone();
        badMac[^1] ^= 0x01;
        Assert.False(IpSyncProtocol.TryParseAndVerifyPcState(badMac, key, pcId, out _));

        // Wrong pcId -> rejected
        var otherPcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        Assert.False(IpSyncProtocol.TryParseAndVerifyPcState(lockedPkt, key, otherPcId, out _));
    }

    [Fact]
    public async Task RemoteControlHost_RepliesToUdpPcDiscoveryAndIgnoresBadMac()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var pcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);

        using var host = new RemoteControlHost(
            IPAddress.Loopback,
            port: 0,
            key,
            pcId,
            _ => new RemoteStatusSnapshot("Present", false, "ble", -50, 0, true, null));
        host.Start();

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var nonce = RandomNumberGenerator.GetBytes(P2pDiscovery.NonceLen);

        // Bad MAC should not get a reply
        var badReq = P2pDiscovery.BuildPcRequest(key, pcId, nonce, DateTimeOffset.UtcNow);
        badReq[^1] ^= 0x55;
        await udp.SendAsync(badReq, new IPEndPoint(IPAddress.Loopback, host.Port), ct);

        // Valid request should get BTP1-PCHERE
        var req = P2pDiscovery.BuildPcRequest(key, pcId, nonce, DateTimeOffset.UtcNow);
        await udp.SendAsync(req, new IPEndPoint(IPAddress.Loopback, host.Port), ct);

        var rx = await udp.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.True(P2pDiscovery.TryParsePcResponse(rx.Buffer, key, pcId, nonce, out var port));
        Assert.Equal((ushort)host.Port, port);
    }

    [Fact]
    public async Task RemoteControlHost_RetriesUdpBindingWithoutRestartingTcp()
    {
        var ct = TestContext.Current.CancellationToken;
        using var udpBlocker = new UdpClient(AddressFamily.InterNetwork);
        udpBlocker.ExclusiveAddressUse = true;
        udpBlocker.Client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)udpBlocker.Client.LocalEndPoint!).Port;
        var key = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var pcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        using var host = new RemoteControlHost(IPAddress.Loopback, port, key, pcId,
            _ => new RemoteStatusSnapshot("Present", false, "ble", -50, 0, true, null));

        host.Start();
        Assert.NotNull(host.DiscoveryError);
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port, ct);

        udpBlocker.Close();
        host.Start();
        Assert.Null(host.DiscoveryError);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var nonce = RandomNumberGenerator.GetBytes(P2pDiscovery.NonceLen);
        var request = P2pDiscovery.BuildPcRequest(key, pcId, nonce, DateTimeOffset.UtcNow);
        await udp.SendAsync(request, new IPEndPoint(IPAddress.Loopback, port), ct);
        var reply = await udp.ReceiveAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.True(P2pDiscovery.TryParsePcResponse(reply.Buffer, key, pcId, nonce, out var replyPort));
        Assert.Equal((ushort)port, replyPort);
    }

    [Fact]
    public void IpSyncProtocol_UnbindNotice_RoundTripsAndTruncatesLongName()
    {
        var pcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        var pkt = IpSyncProtocol.BuildUnbindNotice(pcId, "HomePC-台式机");
        Assert.True(IpSyncProtocol.TryParseUnbindNotice(pkt, out var parsedPcId, out var parsedName));
        Assert.Equal(pcId, parsedPcId);
        Assert.Equal("HomePC-台式机", parsedName);

        // Long UTF-8 machine name is safely truncated to <= 32 bytes without invalid surrogate/UTF-8
        var longName = "非常长的办公室主机名称ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890";
        var longPkt = IpSyncProtocol.BuildUnbindNotice(pcId, longName);
        Assert.True(longPkt.Length <= 9 + ChallengeProtocol.PcIdLen + 32);
        Assert.True(IpSyncProtocol.TryParseUnbindNotice(longPkt, out var parsedPcId2, out var parsedName2));
        Assert.Equal(pcId, parsedPcId2);
        Assert.False(string.IsNullOrWhiteSpace(parsedName2));
        Assert.DoesNotContain('\uFFFD', parsedName2);

        // Bad label -> rejected
        var bad = (byte[])pkt.Clone();
        bad[0] = (byte)'X';
        Assert.False(IpSyncProtocol.TryParseUnbindNotice(bad, out _, out _));
    }
}
