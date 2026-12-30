using System.ServiceProcess;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;

namespace BtProximity.Service;

internal sealed class SessionAwareLifetime : WindowsServiceLifetime
{
    static long _sessionGeneration;
    internal static long SessionGeneration => Interlocked.Read(ref _sessionGeneration);

    public SessionAwareLifetime(IHostEnvironment environment, IHostApplicationLifetime lifetime,
        ILoggerFactory loggerFactory, IOptions<HostOptions> hostOptions,
        IOptions<WindowsServiceLifetimeOptions> serviceOptions)
        : base(environment, lifetime, loggerFactory, hostOptions, serviceOptions)
    {
        CanHandleSessionChangeEvent = true;
    }

    protected override void OnSessionChange(SessionChangeDescription change)
    {
        Interlocked.Increment(ref _sessionGeneration);
        base.OnSessionChange(change);
    }
}
