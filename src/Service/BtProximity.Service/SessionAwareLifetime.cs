using System.ServiceProcess;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;

namespace BtProximity.Service;

internal sealed class SessionAwareLifetime : WindowsServiceLifetime
{
    static long _sessionGeneration;
    static long _consoleLocks;
    internal static bool TracksSessionEvents { get; private set; }
    internal static long ConsoleLocks => Interlocked.Read(ref _consoleLocks);
    internal static long SessionGeneration => Interlocked.Read(ref _sessionGeneration);

    public SessionAwareLifetime(IHostEnvironment environment, IHostApplicationLifetime lifetime,
        ILoggerFactory loggerFactory, IOptions<HostOptions> hostOptions,
        IOptions<WindowsServiceLifetimeOptions> serviceOptions)
        : base(environment, lifetime, loggerFactory, hostOptions, serviceOptions)
    {
        CanHandleSessionChangeEvent = true;
        TracksSessionEvents = true;
    }

    protected override void OnSessionChange(SessionChangeDescription change)
    {
        Interlocked.Increment(ref _sessionGeneration);
        if (change.Reason == SessionChangeReason.SessionLock && (uint)change.SessionId == SessionState.ActiveConsoleId)
            Interlocked.Increment(ref _consoleLocks);
        base.OnSessionChange(change);
    }
}
