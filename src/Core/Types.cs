namespace BtProximity.Core;

public enum PresenceState { Unknown, Present, Away }

/// <summary>底层链路状态。Unavailable = 适配器被禁用/睡眠/无法判断。</summary>
public enum LinkStatus { Connected, Disconnected, Unavailable }

public sealed record PresenceChange(PresenceState From, PresenceState To, DateTimeOffset At);
