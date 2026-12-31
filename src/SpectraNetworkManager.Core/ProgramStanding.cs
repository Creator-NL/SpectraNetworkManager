namespace SpectraNetworkManager.Core;

/// <summary>Everything we know about whether a program may use the network: your decision, its signature, trusted publishers, and any active temporary session allow.</summary>
public sealed record ProgramStanding(
    ProgramRule? Rule,
    SignatureInfo? Signature,
    bool PublisherTrusted,
    SessionAllowEntry? SessionAllow = null)
{
    /// <summary>A verified signature from a publisher you chose to trust.</summary>
    public bool IsTrusted => PublisherTrusted && Signature is { Status: SignatureStatus.Valid };

    /// <summary>Temporarily allowed for the current session or countdown window.</summary>
    public bool IsSessionAllowed => SessionAllow is not null;

    /// <summary>Nothing left to ask: either you decided permanently, granted a session allow, or a trusted publisher vouches for it.</summary>
    public bool IsDecided => Rule is not null || IsTrusted || IsSessionAllowed;
}
